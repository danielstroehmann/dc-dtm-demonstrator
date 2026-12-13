"""Evergreen device IDs for factory provisioning – UC-1 (DTM generates the keys) and UC-2 (the
factory generates keys and CSRs). Same flow: single or batch, via API or in the DTM web UI."""

import asyncio
import io
import re
import time
import zipfile
from dataclasses import dataclass, replace
from pathlib import Path

from . import certs, dtm
from .apicalls import ApiCalls
from .dtm import DTMClient, DTMError
from .store import Store, now


@dataclass(frozen=True)
class UseCase:
    title: str
    summary: str
    key_generation: str  # "server_side" (DTM creates the key pairs) or "client_side" (factory CSRs)
    tags: tuple[str, ...] = ()
    license: str = "essentials"  # "advanced": needs DTM's Advanced license (device management)
    tip: str = ""  # 2–3 high-level sentences – the tooltip of the tile's icon
    platform: str = ""  # only this DTM host (UC-8: the TrustEdge agent flow works on US only so far)


USE_CASES = {
    "uc01": UseCase(
        "Evergreen Device IDs for Factory Provisioning",
        "The manufacturer generates keys and certificates in advance, so nothing can go wrong on the production "
        "line and no connection to the CA is needed during manufacturing. DTM generates the key pairs server-side "
        "and issues long-lived device certificates – individually or as a batch, via API (with time measurement) "
        "or in the DTM web UI. The demonstrator shows what DTM returns and rolls everything back afterwards.",
        "server_side", ("Server-side keys", "Single · Batch", "API · Web UI")),
    "uc02": UseCase(
        "Evergreen Device IDs with Factory-Generated Keys",
        "Like server-side key generation, but the factory generates each key pair itself and sends only a CSR – the private key never "
        "leaves the factory. DTM signs long-lived device certificates individually or as a batch, via API (with "
        "time measurement) or in the DTM web UI.",
        "client_side", ("Factory CSR", "Single · Batch", "API · Web UI")),
    "uc03": UseCase(
        "Evergreen Device IDs via Enrollment Protocols",
        "The factory station enrolls a device itself over EST, CMPv2, SCEP or the REST API and authenticates "
        "with a passcode or its own client certificate. The request is timed and extrapolated to a production run.",
        "client_side", ("EST · CMPv2 · SCEP · REST", "Passcode · Factory certificate", "Single device")),
    "uc04": UseCase(
        "Renewable device certificates",
        "Factory enrollment of one device via EST or CMPv2, field renewal per click – authenticated by the "
        "certificate the device already holds. No device group, so the Essentials license is enough.",
        "client_side", ("EST · CMPv2", "Single device", "Renewal per click"),
        tip="A device gets a six-month certificate in the factory and renews it itself (field renewal). The certificate "
            "it already holds authenticates the renewal – no passcode."),
    "uc05": UseCase(
        "Passcode-bound device certificates",
        "The factory only writes a one-time passcode to the device, bound to its common name. Field enrollment "
        "via EST or CMPv2 – DTM checks the request against the passcode and accepts it once.",
        "client_side", ("EST · CMPv2", "Single · Batch", "One-time passcode"),
        tip="The factory writes only a one-time passcode to the device, bound to its name. In the field the device "
            "enrolls with it – DTM accepts the passcode once, and only for that name."),
    "uc06": UseCase(
        "Managed devices",
        "The factory creates each device in DTM and requests its certificate for it – the common name is a serial "
        "number or MAC address, DTM files the certificate under the device. Field renewal per click via EST, CMPv2 "
        "or REST; the new certificate lands under the same device. Needs the Advanced license.",
        "client_side", ("Advanced license", "Single · Batch", "Renewal per click"), license="advanced",
        tip="Every device is created in DTM and its certificate is filed under it – identified by a serial number "
            "or MAC address. Each device renews individually. Advanced license."),
    "uc07": UseCase(
        "Retrofit managed devices",
        "Devices leave the factory with a device-ID certificate from the manufacturer's own CA (CN = serial number) "
        "and are registered in DTM by name. The manufacturer's ICA is the trust anchor in DTM. Field enrollment via "
        "EST or CMPv2: each device gets a managed certificate with its device name, renewable per click. "
        "Needs the Advanced license.",
        "client_side", ("Advanced license", "EST · CMPv2", "Device-ID certificate"), license="advanced",
        tip="Devices already carry a device-ID certificate from the manufacturer's own CA. DTM trusts that CA and "
            "gives each device a managed, renewable certificate with its name by field enrollment. Advanced license."),
    "uc08": UseCase(
        "TrustEdge managed devices",
        "IoT minions – real Docker containers – run DigiCert TrustEdge. The factory registers each device and gives it only a "
        "one-time passcode; at field enrollment the agent enrolls its bootstrap certificate (serial number) and then "
        "fetches its operational certificate (device name) over MQTT. Needs the Advanced license.",
        "client_side", ("Advanced license", "TrustEdge agent", "IoT minions"), license="advanced",
        tip="IoT minions – containers – run the real TrustEdge agent. With only a one-time passcode from the factory, each "
            "IoT minion gets its bootstrap certificate and then its operational certificate from DTM. Advanced license."),
}
# The home page offers UC-1..UC-3 as one guided entry; the answers resolve to one of them.
GUIDE = UseCase(
    "Evergreen device certificates",
    "Long-lived device certificates for the factory – answer a few questions and the run shows the matching "
    "flow end to end.",
    "client_side", ("REST · EST · CMPv2 · SCEP", "Single · Batch"),
    tip="Long-lived device certificates issued in the factory for the device's whole life. The keys come from DTM "
        "or the factory; the certificates one by one or as a batch.")
CATALOG = {"evergreen": GUIDE, "uc04": USE_CASES["uc04"], "uc05": USE_CASES["uc05"], "uc06": USE_CASES["uc06"],
           "uc07": USE_CASES["uc07"], "uc08": USE_CASES["uc08"]}
# What the UI calls a run's use case: the catalog entry it was started from (no internal UC numbers).
DISPLAY_NAMES = {uc: (GUIDE if uc in ("uc01", "uc02", "uc03") else use_case).title for uc, use_case in USE_CASES.items()}


def resolve_guide(key_location: str, mode: str, protocol: str, auth: str) -> tuple[str, str, str]:
    """Guide answers → (use case, protocol, auth). Single always means one certificate."""
    if mode == "batch":
        return ("uc01" if key_location == "server" else "uc02"), "", ""
    if key_location == "server":
        return "uc01", "", ""
    if protocol == "rest" and auth == "apikey":  # the factory calls the management API itself
        return "uc02", "", ""
    return "uc03", protocol, auth


DIVISION_DESCRIPTION = "dc-dtm-demonstrator run – safe to delete"
# Verified up to 1000 (≈2 min issuance); every certificate consumes a license and slows cleanup.
MAX_BATCH = 2_000
POLL_INTERVAL = 0.5
# DTM reported "failed" mid-processing once and then completed the job (2026-10-26, NL) – a failed
# status counts only once it persists this many polls (≈15 s).
FAILED_CONFIRM_POLLS = 30
STORY_INTERVAL = 5.0
# DTM key type for the policy, derived from the issuing CA's algorithm.
KEY_TYPES = {"ecdsa": "P_256", "rsa": "RSA_2048", "mldsa": "MLDSA-65"}  # ML-DSA-65: NIST category 3
KEY_LABELS = {"ecdsa": "ECDSA P-256", "rsa": "RSA 2048", "mldsa": "ML-DSA-65"}  # the leaf keys a CA issues
# UC-8: policy key type → the TrustEdge policy's key_algorithm (verified on US: "mldsa-65" accepted, "mldsa_65" not)
TRUSTEDGE_KEYS = {"P_256": "p_256", "MLDSA-65": "mldsa-65"}


def usable_cas(cas: list[dict], use_case: str) -> list[dict]:
    """The issuing CAs a use case can issue with, ordered by root then name. UC-8: only the key types the
    TrustEdge agent and the minion are set up for (TRUSTEDGE_KEYS)."""
    usable = [ca for ca in cas if ca["key_type"] in KEY_TYPES
              and (use_case != "uc08" or KEY_TYPES[ca["key_type"]] in TRUSTEDGE_KEYS)]
    return sorted(usable, key=lambda ca: (ca.get("root") or ca["name"], ca["name"]))

# Shown one after another while DTM works on a batch – the wait is part of the story.
WAIT_STORY = {
    "server_side": (
        "DTM generates a {key_type} key pair per device on the server side",
        "Each certificate is signed by the issuing CA {ca_name}",
        "DTM registers every certificate for its lifecycle (renewal, revocation, audit)",
        "The result is packed and encrypted to our one-time RSA key (CMS envelope)",
    ),
    "client_side": (
        "DTM checks each CSR's signature – proof that the factory holds the private key",
        "Each certificate is signed by the issuing CA {ca_name}",
        "DTM registers every certificate for its lifecycle (renewal, revocation, audit)",
        "No private key travels – the result contains certificates only",
    ),
}

DIVISION_PATH = "/devicetrustmanager/api/v4/division"
RZONE_PATH = "/devicetrustmanager/api/v4/rendezvous-zone"
POLICY_PATH = "/devicetrustmanager/certificate-configuration-service/api/v2/certificate-policy"
SINGLE_PATH = "/devicetrustmanager/certificate-issuance-service/api/v2/certificate"
JOBS_PATH = "/devicetrustmanager/certificate-batch-service/api/v1/jobs"
ENC_CERT_COMMAND = ('openssl req -x509 -newkey rsa:3072 -nodes -keyout enc.key -out enc.crt -days 30 '
                    '-subj "/CN=batch-encryption"')
DECRYPT_COMMAND = "openssl cms -decrypt -inform DER -in result.p7m -recip enc.crt -inkey enc.key -out result.zip"


def prefix(run_id: str, use_case: str) -> str:
    return f"robot-{run_id}-{use_case}"


def common_names(run_id: str, mode: str, count: int, use_case: str) -> list[str]:
    return [f"{prefix(run_id, use_case)}-{mode}-{i:04d}" for i in range(1, count + 1)]


def batch_zip(names: list[str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("batch.csv", "subject.common_name\n" + "".join(f"{n}\n" for n in names))
    return buffer.getvalue()


def csr_zip(csrs: dict[str, str]) -> bytes:
    """One <common name>.csr file per device – what the factory uploads."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for cn, csr in csrs.items():
            archive.writestr(f"{cn}.csr", csr)
    return buffer.getvalue()


def _make_csrs(names: list[str], key_type: str) -> tuple[dict[str, str], float]:
    start = time.monotonic()
    return {cn: certs.factory_csr(cn, key_type) for cn in names}, time.monotonic() - start


async def factory_csrs(names: list[str], key_type: str, log) -> tuple[dict[str, str], float]:
    """The factory's key pairs and CSRs. CPU-bound (RSA ≈ 25 ms per key), so it runs in a thread –
    the event loop keeps serving the UI meanwhile."""
    log(f"Factory generates {len(names)} key pair(s) and CSR(s)")
    csrs, seconds = await asyncio.to_thread(_make_csrs, names, key_type)
    log(f"{len(names)} CSR(s) ready in {seconds:.2f}s", "success")
    return csrs, seconds


def csv_batch_command(count: int, mode: str = "batch") -> dict:
    """The batch CSV as the run built it: one name per device, derived from RUN_NAME (see common_names)."""
    if mode not in ("batch", "single"):
        raise ValueError(f"unexpected mode {mode!r}")
    return {"bash": ZIP_NOTE + '{ echo subject.common_name; for i in $(seq 1 %d); do printf "%%s-%s-%%04d\\n" '
                                 '"$RUN_NAME" "$i"; done; } > batch.csv\nrm -f batch.zip && zip -q -j batch.zip batch.csv' % (count, mode),
            # LF line endings like the run's CSV (Set-Content would write CRLF on Windows)
            "powershell": '$lines = @("subject.common_name") + (1..%d | ForEach-Object { "{0}-%s-{1:d4}" -f $env:RUN_NAME, $_ })\n'
                          '[IO.File]::WriteAllText("$PWD/batch.csv", ($lines -join "`n") + "`n")\n'
                          "Compress-Archive -Force batch.csv batch.zip" % (count, mode)}


def csr_batch_command(count: int, key_type: str, mode: str = "batch") -> dict:
    """Key + CSR per device as the factory creates them; the keys stay in csrs/, only CSRs are packed."""
    if mode not in ("batch", "single"):
        raise ValueError(f"unexpected mode {mode!r}")
    new_key = certs.openssl_newkey(key_type)
    req = f'openssl req -new -newkey {new_key} -nodes -keyout "csrs/$cn.key" -out "csrs/$cn.csr" -subj "/CN=$cn"'
    return {"bash": ZIP_NOTE + "rm -rf csrs csrs.zip && mkdir csrs\n"
                    f'for i in $(seq 1 {count}); do cn="$(printf "%s-{mode}-%04d" "$RUN_NAME" "$i")"\n  {req}\ndone\n'
                    "(cd csrs && zip -q ../csrs.zip *.csr)",
            "powershell": "Remove-Item -Recurse -Force csrs -ErrorAction Ignore\nNew-Item -ItemType Directory csrs | Out-Null\n"
                          f'1..{count} | ForEach-Object {{ $cn = "{{0}}-{mode}-{{1:d4}}" -f $env:RUN_NAME, $_\n  {req} }}\n'
                          "Compress-Archive -Force csrs/*.csr csrs.zip"}


def keygen_command(cn: str, key_type: str) -> dict:
    """Per-dialect local step: key + CSR, and the CSR as a JSON-ready variable for the request body."""
    new_key = certs.openssl_newkey(key_type)
    openssl = f'openssl req -new -newkey {new_key} -nodes -keyout device.key -out device.csr -subj "/CN={cn}"'
    return {
        "bash": openssl + "\nexport CSR=\"$(awk '{printf \"%s\\\\n\", $0}' device.csr)\"",
        "powershell": openssl + '\n$env:CSR = (Get-Content device.csr -Raw).Replace("`r", "").Replace("`n", "\\n")',
    }


def rates(seconds: float, count: int) -> dict:
    if seconds <= 0 or count <= 0:
        return {}
    return {"per_certificate_s": round(seconds / count, 3), "per_minute": round(count / seconds * 60)}


# Reproducible steps carry what DTM answers into the next step (snippets.render: capture / until).
LIST = "limit=100"  # list endpoints page – the snippets ask for one large page


def one_record(var: str, name: str, jq: str, ps: str, **extra) -> dict:
    """Capture the ID of the single list record with this name that also matches jq / ps – none or
    several matches leave the variable empty, so the step stops instead of using the wrong object."""
    if not re.fullmatch(r"[\w{}.-]+", name):  # it lands in shell code – names are ours, keep it that way
        raise ValueError(f"unexpected record name {name!r}")
    return {"var": var, "arg": name,
            "jq": f"[.records[] | select(.name == $a and {jq})] | if length == 1 then .[0].id else empty end",
            "ps": f'$(if (($m = @($r.records | Where-Object {{ $_.name -ceq "{name}" -and {ps} }})).Count -eq 1) '
                  "{ $m[0].id })", **extra}


def by_name(var: str, name: str) -> dict:
    """The record the step before just created – soft-deleted records keep their names, they don't count.
    retry: DTM lists lag a few seconds behind a create."""
    return one_record(var, name, '((.status // "") | ascii_downcase) != "deleted"', '$_.status -ne "DELETED"',
                      retry=True)


ZIP_NOTE = "# needs zip and unzip (Ubuntu: apt install zip unzip)\n"


async def create_division(client: DTMClient, api: ApiCalls, store: Store, run_id: str, use_case: str,
                          variables: dict, log) -> str:
    """The run's own division – every DTM object of the run lives in it (shared by all use cases)."""
    division_name = f"{prefix(run_id, use_case)}-division"
    log(f"Creating division {division_name}")
    # Every object name of the run starts with RUN_NAME; the recorded steps use the variable instead.
    api.run_name = variables["RUN_NAME"] = prefix(run_id, use_case)
    rzone_id = await api.timed(
        "Find a rendezvous zone for the division", "GET", RZONE_PATH, client.rendezvous_zone(),
        spec={"method": "GET", "path": RZONE_PATH, "query": LIST, "capture": {
            "var": "RZONE_ID", "jq": '[.records[] | select(.status == "ENABLED")] | sort_by(.name) | .[0].id',
            "ps": "($r.records | Where-Object status -eq 'ENABLED' | Sort-Object name | Select-Object -First 1).id"}},
        phase="setup")
    variables["RZONE_ID"] = rzone_id
    division_id = await api.timed(
        "Create a division for this run", "POST", DIVISION_PATH,
        client.create_division(division_name, DIVISION_DESCRIPTION, rzone_id),
        spec={"method": "POST", "path": DIVISION_PATH, "body_file": "division.json",
              "json": dtm.division_body("{RUN_NAME}-division", DIVISION_DESCRIPTION, "{DTM_ACCOUNT_ID}", "{RZONE_ID}")},
        phase="setup")
    api.add("Look up the division ID by its name", "GET", DIVISION_PATH, None,
            spec={"method": "GET", "path": DIVISION_PATH, "query": LIST,
                  "capture": by_name("DIVISION_ID", "{RUN_NAME}-division")}, phase="setup")
    variables["DIVISION_ID"] = division_id
    store.add_object(run_id, "division", division_id, division_name)
    return division_id


async def use_profile(client: DTMClient, api: ApiCalls, store: Store, run_id: str, use_case: str,
                      spec: dtm.ProfileSpec, variables: dict, log, part: str = "") -> str:
    """The run's certificate profile – its own per run (the full rollback deletes it), or the shared one where
    DTM refuses to delete a profile a deleted policy used. See dtm.PLATFORMS. part names a run's second
    profile (UC-8: -op-profile next to -profile) – DTM refuses two profiles of one name."""
    if dtm.profile_mode(client.config.host) == "shared":
        return await use_shared_profile(client, api, spec, variables, log)
    name = f"{prefix(run_id, use_case)}-{part + '-' if part else ''}profile"
    own = replace(spec, name=name)
    validity = f"{spec.value} {spec.unit}"
    log(f"Creating certificate profile {name} ({validity})")
    body = await client.run_profile_body(own)
    profile_id = await api.timed(
        f"Create the certificate profile for this run ({validity})",
        "POST", dtm.PROFILES, client.create_run_profile(own, body),
        spec={"method": "POST", "path": dtm.PROFILES, "body_file": "profile.json",
              "json": body | {"account_id": "{DTM_ACCOUNT_ID}"},
              "capture": {"var": "PROFILE_ID", "jq": ".id", "ps": "$r.id"}},
        phase="setup")
    store.add_object(run_id, "profile", profile_id, name)
    variables["PROFILE_ID"] = profile_id
    return profile_id


async def use_shared_profile(client: DTMClient, api: ApiCalls, spec: dtm.ProfileSpec, variables: dict, log) -> str:
    """The purpose's shared profile (validity etc.) – created by the first run, reused afterwards."""
    validity = f"{spec.value} {spec.unit}"
    profile_id, how, body = await api.timed(
        f"Find the shared profile {spec.name} ({validity})", "GET",
        dtm.PROFILES, client.shared_profile(spec),
        # The profile list spans every account the key sees – the account filter is essential.
        spec={"method": "GET", "path": dtm.PROFILES, "query": LIST, "capture": one_record(
            "PROFILE_ID", spec.name, '.account_id == $ENV.DTM_ACCOUNT_ID and .status == "ACTIVE"',
            '$_.account_id -eq $env:DTM_ACCOUNT_ID -and $_.status -eq "ACTIVE"',
            missing="not found or retired – run this use case once in the demonstrator, it creates or enables "
                    "the shared profile")},
        phase="setup")
    # The create call shows in the one-time setup whether this run made it or found the profile – the
    # script leaves it out, the lookup above already captures the ID (a second create would be refused)
    create = {"method": "POST", "path": dtm.PROFILES, "body_file": "profile.json", "json": body | {"account_id": "{DTM_ACCOUNT_ID}"}} if body else None
    api.add(f"Create the shared profile {spec.name} – only if it is missing", "POST", dtm.PROFILES, None,
            "ok" if how == "created" else "exists", spec=create and create | {"script": False}, phase="setup")
    log({"created": "Created", "enabled": "Enabled again", "restored": "Restored"}.get(how, "Using")
        + f" the shared certificate profile {spec.name} ({validity}) – DTM keeps it permanently")
    variables["PROFILE_ID"] = profile_id
    return profile_id


async def run(store: Store, client: DTMClient, run_id: str, run_dir: Path) -> None:
    run_ = store.get_run(run_id)
    p = run_["params"] | {"use_case": run_["use_case"],
                          "key_generation": USE_CASES[run_["use_case"]].key_generation}
    log = lambda msg, level="step": store.add_event(run_id, msg, level)  # noqa: E731
    api = ApiCalls()
    # Variables for the copyable command-line snippets; IDs are added as DTM hands them out.
    variables = {"DTM_HOST": p["dtm_host"], "DTM_ACCOUNT_ID": p["account_id"], "ICA_ID": p["ca_id"]}
    result: dict = {"api_calls": api.calls, "api_variables": variables}
    store.update_run(run_id, status="running")
    try:
        division_id = await create_division(client, api, store, run_id, p["use_case"], variables, log)

        profile_id = await use_profile(client, api, store, run_id, p["use_case"], dtm.PROFILE_EVERGREEN, variables, log)
        policy_name = f"{prefix(run_id, p['use_case'])}-policy"
        log(f"Creating certificate policy {policy_name} ({p['key_type']}, issuing CA {p['ca_name']})")
        policy_args = {"profile_id": profile_id, "ica_id": p["ca_id"], "key_type": p["key_type"],
                       "require_approval": bool(p.get("approval")), "key_generation": p["key_generation"]}
        keys_by = "server-side keys" if p["key_generation"] == "server_side" else "client-side keys (CSR)"
        policy_id = await api.timed(
            f"Create the certificate policy (single + batch, {keys_by})", "POST", POLICY_PATH,
            client.create_policy(name=policy_name, division_id=division_id, **policy_args),
            spec={"method": "POST", "path": POLICY_PATH, "body_file": "policy.json",
                  "json": dtm.policy_body(name="{RUN_NAME}-policy", division_id="{DIVISION_ID}", **policy_args
                                          | {"profile_id": "{PROFILE_ID}", "ica_id": "{ICA_ID}"})},
            phase="setup")
        api.add("Look up the policy ID by its name", "GET", POLICY_PATH, None,
                spec={"method": "GET", "path": POLICY_PATH, "query": LIST,
                      "capture": by_name("POLICY_ID", "{RUN_NAME}-policy")}, phase="setup")
        variables["POLICY_ID"] = policy_id
        store.add_object(run_id, "policy", policy_id, policy_name)
        log("DTM is configured for this run", "success")

        result |= {"division": f"{prefix(run_id, p['use_case'])}-division", "policy": policy_name}
        if p["variant"] == "webui":
            result |= await _prepare_portal(api, run_id, p, run_dir, log)
            store.update_run(run_id, status="waiting", result=result)
            log("Setup done – continue in the DTM web UI", "success")
            return
        if p["mode"] == "single":
            result |= await _single(client, api, store, run_id, policy_id, p, log)
        else:
            result |= await _batch(client, api, store, run_id, policy_id, p, run_dir, variables, log)
        certs.save_certificates(run_dir, result.get("certificates") or [])
        store.update_run(run_id, status="completed", result=result, progress=None, finished_at=now())
        log("Run completed", "success")
    except (DTMError, ValueError) as exc:
        log(f"Run failed: {exc}", "error")
        store.update_run(run_id, status="failed", error=str(exc), progress=None, finished_at=now(), result=result)
    except Exception as exc:  # keep the run visible as failed instead of silently dying
        log(f"Run failed unexpectedly: {type(exc).__name__}", "error")
        store.update_run(run_id, status="failed", error=type(exc).__name__, progress=None, finished_at=now(),
                         result=result)
        raise


async def _single(client: DTMClient, api: ApiCalls, store: Store, run_id: str, policy_id: str, p: dict,
                  log) -> dict:
    """Individual requests, one after another – the statistics cover all of them."""
    names = common_names(run_id, "single", p["count"], p["use_case"])
    client_side = p["key_generation"] == "client_side"
    csrs, keygen_s = {}, None
    if client_side:
        csrs, keygen_s = await factory_csrs(names, p["key_type"], log)
        api.add("Generate the device key and CSR", "LOCAL", "openssl", None,
                spec={"command": keygen_command(names[0], p["key_type"])})
    log(f"Requesting {len(names)} certificate(s) one by one – "
        + ("DTM signs each CSR" if client_side else "DTM generates each key pair"))
    started_wall, start = time.time(), time.monotonic()
    issued, private_keys, shown = [], 0, None
    next_note = start + STORY_INTERVAL
    outcome = "error"
    try:
        for done, cn in enumerate(names, 1):
            response = await client.issue_single(policy_id, cn, csrs.get(cn))
            pem = response.get("pem") if isinstance(response, dict) else None
            if not pem:
                raise ValueError(f"DTM response for {cn} contains no certificate")
            issued.append(certs.parse_pem_certificate(pem))
            private_keys += bool(response.get("private_key"))
            if shown is None:  # DTM's answer for the first request, never the private key
                shown = {k: v for k, v in response.items()
                         if k in ("certificate_id", "certificate_request_id", "status", "result", "certificate_status",
                                  "serial_number", "common_name", "valid_from", "valid_to")}
            store.update_run(run_id, progress={"label": f"Requesting {len(names)} certificates one by one",
                                               "started": started_wall, "total": len(names), "done": done})
            if time.monotonic() >= next_note and done < len(names):
                elapsed = time.monotonic() - start
                log(f"{done} of {len(names)} issued – {done / elapsed * 60:.0f} per minute so far", "wait")
                next_note = time.monotonic() + STORY_INTERVAL
        outcome = "ok"
    finally:
        purpose = ("Send the CSR, receive the certificate (once per device)" if client_side
                   else "Request a certificate with a server-generated key (once per certificate)")
        api.add(purpose, "POST", SINGLE_PATH, time.monotonic() - start, outcome,
                count=len(issued) + (outcome != "ok"),
                spec={"method": "POST", "path": SINGLE_PATH, "body_file": "certificate.json",
                      "json": dtm.single_body("{POLICY_ID}", names[0], "{CSR}" if client_side else None),
                      "output": "certificate.json.out"})
        api.add("Extract the certificate" + ("" if client_side else " and the server-generated key")
                + " from the JSON answer (local)", "LOCAL", "jq", None, spec={"command": {
                    "bash": "jq -r .pem certificate.json.out > device.crt"
                            + ("" if client_side else "\njq -r .private_key certificate.json.out > device.key"),
                    "powershell": "$r = Get-Content certificate.json.out -Raw | ConvertFrom-Json\n"
                                  "Set-Content device.crt $r.pem" + ("" if client_side else "\nSet-Content device.key $r.private_key")}})
    duration = time.monotonic() - start
    log(f"{len(issued)} certificate(s) issued in {duration:.1f}s", "success")
    return {"duration_s": round(duration, 2), **rates(duration, len(issued)), "response": shown,
            "keygen_s": None if keygen_s is None else round(keygen_s, 2),
            "private_keys_returned": private_keys, "certificates": issued, "certificate_total": len(issued)}


async def _batch(client: DTMClient, api: ApiCalls, store: Store, run_id: str, policy_id: str, p: dict,
                 run_dir: Path, variables: dict, log) -> dict:
    pre = prefix(run_id, p["use_case"])
    names = common_names(run_id, "batch", p["count"], p["use_case"])
    client_side = p["key_generation"] == "client_side"
    run_dir.mkdir(parents=True, exist_ok=True)
    keygen_s = cert_pem = key_pem = None
    upload = {"method": "POST", "path": f"{JOBS_PATH}/certificate-enroll"}
    if client_side:
        store.update_run(run_id, progress={"label": f"Factory generates {len(names)} key pairs", "started": time.time()})
        csrs, keygen_s = await factory_csrs(names, p["key_type"], log)
        payload, artifact = csr_zip(csrs), "csrs.zip"
        api.add(f"Generate key + CSR for each of the {len(names)} devices and pack the CSRs", "LOCAL",
                "openssl", None, spec={"command": csr_batch_command(len(names), p["key_type"])})
        upload |= {"form": dtm.csr_batch_fields("{RUN_NAME}-batch", "{POLICY_ID}"),
                   "files": {"data": "@csrs.zip;type=application/zip"}}
    else:
        payload, artifact = batch_zip(names), "batch.zip"
        cert_pem, key_pem = certs.encryption_keypair(f"{pre}-encryption")
        api.add(f"Write the CSV with the {len(names)} device names and pack it", "LOCAL", "zip", None,
                spec={"command": csv_batch_command(len(names))})
        api.add("Create a one-time key pair for the encrypted result", "LOCAL", "openssl", None,
                spec={"command": ENC_CERT_COMMAND})
        upload |= {"form": dtm.batch_fields("{RUN_NAME}-batch", "{POLICY_ID}", p["key_type"]),
                   "files": {"encryption_certificate": "<enc.crt", "data": "@batch.zip;type=application/zip"}}
    (run_dir / artifact).write_bytes(payload)  # offered for download, to replay the call manually
    log(f"Uploading a ZIP with {len(names)} " + ("CSRs" if client_side else "certificate requests (CSV)"))
    store.update_run(run_id, progress={"label": f"Uploading {len(names)} certificate requests", "started": time.time()})
    job = await api.timed(
        "Upload the batch (multipart: " + ("CSR files" if client_side else "CSV") + " in a ZIP)", "POST",
        f"{JOBS_PATH}/certificate-enroll",
        client.submit_batch(name=f"{pre}-batch", policy_id=policy_id, payload=payload, key_type=p["key_type"],
                            encryption_cert_pem=None if client_side else cert_pem.decode()),
        spec=upload | {"capture": {"var": "JOB_ID", "jq": ".id", "ps": "$r.id"}})
    upload_done = time.monotonic()  # measurement starts when the upload call has returned
    job_id = job["id"]
    variables["JOB_ID"] = job_id
    store.add_object(run_id, "batch_job", job_id, f"{pre}-batch")
    log(f"Batch job {job_id} accepted", "success")

    approval_s = None
    deadline = upload_done + max(600, len(names) * 2)
    status, done, polls, poll_seconds, failed_polls = None, None, 0, 0.0, 0
    stories, story, next_story = WAIT_STORY[p["key_generation"]], 0, upload_done + STORY_INTERVAL
    started_wall = time.time()
    try:
        while True:
            poll_start = time.monotonic()
            job = await client.batch_job(job_id, quiet=True)
            polls += 1
            poll_seconds += time.monotonic() - poll_start
            if (job.get("status"), job.get("success_items")) != (status, done):
                if job.get("status") != status:
                    log(f"Job status: {job.get('status')}")
                status, done = job.get("status"), job.get("success_items")
                store.update_run(run_id, progress={
                    "label": f"DTM is issuing {len(names)} certificates", "status": status,
                    "started": started_wall, "total": len(names), "done": done})
            failed_polls = failed_polls + 1 if status == "failed" else 0
            if failed_polls == 1:
                log("DTM reports the job as failed – checking that it stays failed", "wait")
            if status in ("completed", "rejected") or failed_polls >= FAILED_CONFIRM_POLLS:
                break
            if p.get("approval") and approval_s is None and status == "pending_approval":  # verified live
                log("Approval required – approving via API")
                api.add("Wait until the job awaits approval", "GET", f"{JOBS_PATH}/{{JOB_ID}}", None,
                        spec={"method": "GET", "path": f"{JOBS_PATH}/{{JOB_ID}}",
                              "until": {"status": "pending_approval", "stop": ["completed", "failed", "rejected"]}})
                await api.timed("Approve the batch job", "PUT", f"{JOBS_PATH}/{{JOB_ID}}/approve",
                                client.approve_batch(job_id),
                                spec={"method": "PUT", "path": f"{JOBS_PATH}/{{JOB_ID}}/approve", "json": {},
                                      "body_file": "empty.json"})
                approval_s = round(time.monotonic() - upload_done, 2)
                log(f"Approved after {approval_s}s", "success")
            if time.monotonic() >= next_story and status not in ("pending_approval", "failed"):
                progress = f" – {done} of {len(names)} issued so far" if done else ""
                log(stories[story % len(stories)].format(**p) + progress, "wait")
                story += 1
                next_story = time.monotonic() + STORY_INTERVAL
            if time.monotonic() > deadline and not failed_polls:  # a failed status gets its confirmation
                raise ValueError(f"batch job did not complete within {deadline - upload_done:.0f}s")
            await asyncio.sleep(POLL_INTERVAL)
    finally:  # also shown when the job failed or timed out
        api.add("Poll the job status until it is completed", "GET",
                f"{JOBS_PATH}/{{JOB_ID}}", poll_seconds, count=polls,
                spec={"method": "GET", "path": f"{JOBS_PATH}/{{JOB_ID}}", "until": {"status": "completed"}})
    measured = time.monotonic() - upload_done
    if status != "completed":
        if status == "failed":
            log(f"DTM job record: {job.get('success_items')} issued, {job.get('failed_items')} failed, "
                f"error report {'available' if job.get('error_report_available') else 'not available'}", "error")
        raise ValueError(f"batch job ended with status {status}")
    log(f"Batch completed after {measured:.2f}s – {len(names)} certificates", "success")

    result_path = f"{JOBS_PATH}/{{JOB_ID}}/download/result"
    if client_side:  # certificates only – nothing secret, so DTM sends a plain ZIP
        store.update_run(run_id, progress={"label": "Downloading the result", "started": time.time()})
        inner = await api.timed("Download the result", "GET", result_path,
                                client.batch_result(job_id),
                                spec={"method": "GET", "path": result_path, "output": "result.zip"})
        api.add("Unpack the certificates", "LOCAL", "unzip", None,
                spec={"command": {"bash": "rm -rf result && unzip -q result.zip -d result && ls result",
                                  "powershell": "Expand-Archive -Force result.zip result; Get-ChildItem result"}})
    else:
        store.update_run(run_id, progress={"label": "Downloading and decrypting the result", "started": time.time()})
        envelope = await api.timed("Download the encrypted result", "GET", result_path,
                                   client.batch_result(job_id),
                                   spec={"method": "GET", "path": result_path, "output": "result.p7m"})
        api.add("Decrypt and unpack the result", "LOCAL", "openssl", None,
                spec={"command": {"bash": DECRYPT_COMMAND + "\nrm -rf result && unzip -q result.zip -d result && ls result",
                                  "powershell": DECRYPT_COMMAND + "\nExpand-Archive -Force result.zip result; Get-ChildItem result"}})
        inner = certs.decrypt_result(envelope, cert_pem, key_pem)
    issued, keys = certs.parse_batch_zip(inner)
    log(f"Result: {len(issued)} certificates" + (f", {keys} private keys (not displayed)" if keys else ""), "success")
    # Rates exclude the approval round trip – they describe DTM's issuing speed.
    issuing = measured - (approval_s or 0)
    return {"duration_s": round(measured, 2), **rates(issuing, len(issued)), "approval_s": approval_s,
            "server_processing_ms": job.get("processing_time"),
            "success_items": job.get("success_items"), "failed_items": job.get("failed_items"),
            "certificates": issued, "certificate_total": len(issued),
            "keygen_s": None if keygen_s is None else round(keygen_s, 2),
            "private_keys_returned": keys, "artifact": artifact}


async def _prepare_portal(api: ApiCalls, run_id: str, p: dict, run_dir: Path, log) -> dict:
    """The web UI variant: the factory's local steps run here; the order itself is placed in the DTM web
    UI – the reproducible steps say so as a manual step."""
    names = common_names(run_id, p["mode"], p["count"], p["use_case"])
    result, artifact = {}, None
    if p["mode"] == "single":
        result["portal_values"] = ({"Common name": names[0]} if len(names) == 1
                                   else {"Common names": f"{names[0]} … {names[-1]}"})
    run_dir.mkdir(parents=True, exist_ok=True)
    if p["key_generation"] == "client_side":  # the portal needs the factory's CSRs
        csrs, keygen_s = await factory_csrs(names, p["key_type"], log)
        (run_dir / "csrs.zip").write_bytes(csr_zip(csrs))
        artifact = "csrs.zip"
        devices = f"each of the {len(names)} devices" if len(names) > 1 else "the device"
        api.add(f"Generate key + CSR for {devices} and pack the CSRs", "LOCAL",
                "openssl", keygen_s, spec={"command": csr_batch_command(len(names), p["key_type"], p["mode"])})
    elif p["mode"] == "batch":
        (run_dir / "batch.zip").write_bytes(batch_zip(names))
        log(f"Batch upload file with {p['count']} entries ready for download", "success")
        artifact = "batch.zip"
        api.add(f"Write the CSV with the {len(names)} device names and pack it", "LOCAL", "zip", None,
                spec={"command": csv_batch_command(len(names))})
    task = (f"upload {artifact} as a batch request" if p["mode"] == "batch"
            else ("request the certificates one by one" if len(names) > 1 else "request the certificate")
                 + (" with the CSRs from csrs.zip" if artifact else ""))
    note = "# Certificate policy: {RUN_NAME}-policy – no API call, the portal places the order"
    api.add(f"Order in the DTM web UI – {task}", "MANUAL", "DTM web UI", None,
            spec={"command": note})
    return result | ({"artifact": artifact} if artifact else {})
