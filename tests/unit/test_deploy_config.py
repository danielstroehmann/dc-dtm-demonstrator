"""Contract of the deploy files (no Docker): the HTTP → HTTPS redirect and TLS of the Caddyfile, the ports and
environment compose hands the proxy, and the proxy entrypoint snippet – executed for real with /bin/sh
and a stub `caddy`, not re-implemented."""

import os
import re
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
CADDYFILE = DEPLOY / "Caddyfile"


def site_block(text: str, address: str) -> list[str]:
    """Directive lines of the top-level site block that starts with `address {`."""
    match = re.search(rf"^{re.escape(address)} \{{\n(.*?)^\}}", text, re.M | re.S)
    assert match, f"no '{address} {{' site block"
    return [line.strip() for line in match.group(1).splitlines() if line.strip() and not line.strip().startswith("#")]


def proxy_service() -> dict:
    return yaml.safe_load((DEPLOY / "docker-compose.yml").read_text())["services"]["proxy"]


def entrypoint_script() -> str:
    """The `sh -c` script as the container receives it: compose turns `$$` into a literal `$`."""
    entrypoint = proxy_service()["entrypoint"]
    assert entrypoint[:2] == ["/bin/sh", "-c"]
    return entrypoint[2].replace("$$", "$")


REDIR = "redir @known https://{host}{$HTTPS_SUFFIX}{uri} 302"
NOT_FOUND = 'respond "Unknown host name – use one of the configured addresses." 404'


def test_http_block_redirects_known_hosts_only():
    lines = site_block(CADDYFILE.read_text(), "http://")
    assert "@known host {$SITE_HOSTS}" in lines
    assert "header -Server" in lines
    # Every redirect is bound to the host matcher – an unguarded redir would be an open redirect.
    # 302, not a cached permanent redirect: the HTTPS port can change.
    assert [line for line in lines if line.startswith("redir")] == [REDIR]
    # The fallback is a fixed text; a {host} placeholder would reflect the attacker's Host header.
    assert [line for line in lines if line.startswith("respond")] == [NOT_FOUND]
    assert lines.index(NOT_FOUND) > lines.index(REDIR)


def test_one_caddyfile_only():
    assert sorted(p.name for p in DEPLOY.glob("Caddyfile*")) == ["Caddyfile"]


def test_https_block_serves_the_prepared_pem_pair():
    text = CADDYFILE.read_text()
    lines = site_block(text, "{$SITE_ADDRESSES}")
    assert "reverse_proxy app:8000" in lines and "header -Server" in lines
    assert [line for line in lines if line.startswith("tls")] == ["tls /tls/cert.pem /tls/key.pem {"]
    # no ACME and no internal CA: Caddy only serves what the tls service prepared
    globals_ = re.search(r"^\{\n(.*?)^\}", text, re.M | re.S).group(1)
    assert "auto_https off" in globals_ and "default_sni {$DEFAULT_SNI}" in globals_
    code = "\n".join(line for line in text.splitlines() if not line.strip().startswith("#"))
    assert "internal" not in code and "acme" not in code.lower()


def test_https_block_is_tls13_only_with_post_quantum_key_exchange_first():
    lines = site_block(CADDYFILE.read_text(), "{$SITE_ADDRESSES}")
    assert "protocols tls1.3" in lines  # a range "tls1.2 tls1.3" or a missing line would allow TLS 1.2
    curves = next(line for line in lines if line.startswith("curves ")).split()[1:]
    assert curves[0] == "x25519mlkem768" and set(curves) <= {"x25519mlkem768", "x25519", "secp256r1", "secp384r1"}


def test_compose_tls_service_contract():
    services = yaml.safe_load((DEPLOY / "docker-compose.yml").read_text())["services"]
    tls = services["tls"]
    assert tls["image"] == "${DEMONSTRATOR_IMAGE}" and tls["restart"] == "no" and tls["user"] == "0"
    assert tls["command"] == ["python", "-m", "app.tls_setup"]
    assert tls["environment"] == {"TLS_PKCS12_PASSWORD": "${TLS_PKCS12_PASSWORD:-}", "TLS_HOST_DIR": "${TLS_HOST_DIR:-}"}
    binds = [v for v in tls["volumes"] if isinstance(v, dict)]
    assert [(b["source"], b["target"]) for b in binds] == [
        ("${TLS_CERT_FILE:-/dev/null}", "/tls-in/cert.pem"), ("${TLS_KEY_FILE:-/dev/null}", "/tls-in/key.pem"),
        ("${TLS_PKCS12_FILE:-/dev/null}", "/tls-in/keystore.p12"), HOST_DIR_MOUNT]
    for b in binds:  # read-only, and a missing file is an error instead of a created directory
        assert b["type"] == "bind" and b["read_only"] is True
        # a vanished TLS_HOST_DIR is created (empty) instead of stopping the stack
        assert b["bind"] == {"create_host_path": (b["source"], b["target"]) == HOST_DIR_MOUNT}
    assert "./tls-live:/tls" in tls["volumes"]
    assert tls["network_mode"] == "none" and tls["read_only"] is True and tls["cap_drop"] == ["ALL"]
    assert tls["security_opt"] == ["no-new-privileges:true"] and "ports" not in tls
    proxy = services["proxy"]
    assert proxy["depends_on"] == {"app": {"condition": "service_started"},
                                   "tls": {"condition": "service_completed_successfully"}}
    assert "./tls-live:/tls:ro" in proxy["volumes"] and "./Caddyfile:/etc/caddy/Caddyfile:ro" in proxy["volumes"]
    assert not any(str(v).startswith("./tls:") for v in proxy["volumes"])  # the proxy never reads the sources


HOST_DIR_MOUNT = ("${TLS_HOST_DIR:-./tls-host}", "${TLS_HOST_DIR:-/tls-host}")


def test_tls_watch_service_contract():
    """Root reads root-only keys below TLS_HOST_DIR – read-only, at the same path (symlinks), nothing else."""
    services = yaml.safe_load((DEPLOY / "docker-compose.yml").read_text())["services"]
    watch = services["tls-watch"]
    assert watch["image"] == "${DEMONSTRATOR_IMAGE}" and watch["restart"] == "unless-stopped" and watch["user"] == "0"
    assert watch["command"] == ["python", "-m", "app.tls_watch"] and watch["group_add"] == ["10001"]
    assert watch["environment"] == {"TLS_HOST_DIR": "${TLS_HOST_DIR:-}"}  # no other secret
    assert watch["network_mode"] == "none" and watch["read_only"] is True and watch["cap_drop"] == ["ALL"]
    assert watch["security_opt"] == ["no-new-privileges:true"] and "ports" not in watch and "cap_add" not in watch
    assert watch["healthcheck"] == {"disable": True}
    host = [v for v in watch["volumes"] if isinstance(v, dict)]
    assert [(b["source"], b["target"]) for b in host] == [HOST_DIR_MOUNT]
    assert host[0]["read_only"] is True and host[0]["bind"] == {"create_host_path": True}
    assert sorted(v for v in watch["volumes"] if isinstance(v, str)) == ["./tls-live:/tls-live",
                                                                         "caddy-admin:/run/caddy-admin"]
    # the one-shot service keeps gating the proxy at start
    assert services["proxy"]["depends_on"]["tls"] == {"condition": "service_completed_successfully"}


def test_settings_certificate_wiring():
    """Settings → HTTPS certificate: the app writes into ./tls-live and reloads Caddy over a unix socket only."""
    compose = yaml.safe_load((DEPLOY / "docker-compose.yml").read_text())
    services = compose["services"]
    app, proxy, tls = services["app"], services["proxy"], services["tls"]
    assert "./tls-live:/tls-live" in app["volumes"] and "caddy-admin:/run/caddy-admin:ro" in app["volumes"]
    assert app["read_only"] is True and app["cap_drop"] == ["ALL"]  # unchanged hardening
    assert "caddy-admin:/run/caddy-admin" in proxy["volumes"] and "./tls-live:/tls:ro" in proxy["volumes"]
    # the app's fixed gid (Dockerfile) – keys are 0640 for it, the directory 0770
    assert proxy["group_add"] == ["10001"] and tls["group_add"] == ["10001"]
    assert "groupadd --system --gid 10001 app" in (DEPLOY.parent / "Dockerfile").read_text()
    assert "caddy-admin" in compose["volumes"]
    users = [name for name, s in services.items() if any(str(v).startswith("caddy-admin:") for v in s.get("volumes", []))]
    assert sorted(users) == ["app", "proxy", "tls-watch"]
    # the app checks host paths against TLS_HOST_DIR as text but never mounts it
    assert app["environment"]["TLS_HOST_DIR"] == "${TLS_HOST_DIR:-}"
    assert not any(isinstance(v, dict) or "TLS_HOST_DIR" in str(v) or "tls-host" in str(v) for v in app["volumes"])
    # no TCP admin listener: not in the Caddyfile, not as a port
    globals_ = re.search(r"^\{\n(.*?)^\}", CADDYFILE.read_text(), re.M | re.S).group(1)
    assert "\tadmin unix//run/caddy-admin/admin.sock|0666\n" in globals_
    assert not any("2019" in str(p) for s in services.values() for p in s.get("ports", []))


def test_compose_publishes_http_and_https_ports():
    proxy = proxy_service()
    assert "${HTTP_PORT:-80}:80" in proxy["ports"]
    assert "${HTTPS_PORT:-443}:443" in proxy["ports"]
    assert proxy["environment"]["HTTPS_PORT"] == "${HTTPS_PORT:-443}"
    assert proxy["environment"]["SITE_HOSTS"] == "${SITE_HOSTS}"


def test_compose_app_is_not_published():
    """Only the proxy is reachable from outside – the redirect must not open a path around it."""
    app = yaml.safe_load((DEPLOY / "docker-compose.yml").read_text())["services"]["app"]
    assert "ports" not in app


@pytest.fixture
def run_entrypoint(tmp_path):
    """Run the real entrypoint with /bin/sh; a stub caddy prints the environment it was exec'd with."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    caddy = bin_dir / "caddy"
    caddy.write_text('#!/bin/sh\nprintf "SITE_ADDRESSES=[%s]\\nHTTPS_SUFFIX=[%s]\\nARGS=[%s]\\n" '
                     '"$SITE_ADDRESSES" "$HTTPS_SUFFIX" "$*"\n')
    caddy.chmod(caddy.stat().st_mode | stat.S_IEXEC)

    def run(**env) -> dict[str, str]:
        result = subprocess.run(["/bin/sh", "-c", entrypoint_script()], capture_output=True, text=True, timeout=10,
                                env={"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", **env}, check=True)
        return dict(re.findall(r"^(\w+)=\[(.*)\]$", result.stdout, re.M))

    return run


def test_entrypoint_https_suffix_empty_for_443(run_entrypoint):
    out = run_entrypoint(SITE_HOSTS="demo.local 192.0.2.10", HTTPS_PORT="443")
    assert out["HTTPS_SUFFIX"] == ""
    assert out["SITE_ADDRESSES"] == "https://demo.local:443, https://192.0.2.10:443"
    assert out["ARGS"] == "run --config /etc/caddy/Caddyfile --adapter caddyfile"


def test_entrypoint_https_suffix_carries_non_default_port(run_entrypoint):
    out = run_entrypoint(SITE_HOSTS="demo.local", HTTPS_PORT="8443")
    assert out["HTTPS_SUFFIX"] == ":8443"
    # The container always listens on 443 internally; only the published port changes.
    assert out["SITE_ADDRESSES"] == "https://demo.local:443"


def test_dockerfile_installs_scepclient_in_its_own_cached_layer():
    """apt in its own RUN before the requirements (a requirements change keeps the apt layer cached);
    only the client – the bundled SCEP server is removed from the image."""
    text = (DEPLOY.parent / "Dockerfile").read_text()
    lines = [line.strip() for line in text.splitlines()]
    apt = next(i for i, line in enumerate(lines) if line.startswith("RUN apt-get update"))
    copy_req = lines.index("COPY requirements.txt .")
    assert apt < copy_req
    assert "apt-get install -y --no-install-recommends scep" in lines[apt]
    assert "rm -rf /var/lib/apt/lists/*" in lines[apt]
    apt_block = " ".join(lines[apt:copy_req])
    assert "rm -f /usr/bin/scepserver" in apt_block and "pip install" not in apt_block
