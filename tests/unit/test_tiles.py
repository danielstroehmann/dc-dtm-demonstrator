"""app/tiles.py: the device wall's pure logic (serial spelling, states, sizes, derived devices)."""

import pytest

from app import store, tiles


def _run(use_case="uc01", status="done", result=None, progress=None, **extra):
    return {"id": "r1", "use_case": use_case, "status": status, "params": {"protocol": "est", "count": 2},
            "result": result, "progress": progress} | extra


def _dev(name="d1", certs=(), busy=False):
    return {"name": name, "certificates": list(certs), "busy": busy}


def test_serial_key_one_spelling():
    assert tiles.serial_key("00ab0C") == "AB0C"
    assert tiles.serial_key("0000") == "0"
    assert tiles.serial_key("") == ""
    assert tiles.serial_key(None) == ""


def test_short_only_for_long_serials():
    assert tiles.short("abcdef12345678") == "ABC…678"
    assert tiles.short("abcdef12") == "ABCDEF12"  # 8 digits: unchanged
    assert tiles.short(None) == ""


@pytest.mark.parametrize("cert,expected", [
    ({"status": "issued"}, "active"), ({"status": "issued", "renewed": True}, "renewed"),
    ({"status": "revoked"}, "revoked"), ({}, "unknown")])
def test_cert_state(cert, expected):
    assert tiles.cert_state(cert) == expected


def test_state_priority_and_failures():
    issued = {"status": "issued", "serial": "A1"}
    assert tiles.state(_run(), _dev(certs=[issued], busy=True)) == "busy"
    assert tiles.state(_run(cleanup_status="done"), _dev(certs=[issued])) == "revoked"
    assert tiles.state(_run(), _dev(certs=[{"status": "revoked"}])) == "revoked"
    assert tiles.state(_run(), _dev(certs=[issued])) == "issued"
    assert tiles.state(_run(), _dev(certs=[issued | {"renewed_from": True}])) == "renewed"
    assert tiles.state(_run(status="failed"), _dev()) == "failed"
    assert tiles.state(_run(status="running"), _dev()) == "pending"
    failed_renewal = _run(result={"renewals": [{"device": "d1", "failed": True}]})
    assert tiles.state(failed_renewal, _dev(certs=[issued])) == "failed"
    other_device = _run(result={"renewals": [{"device": "other", "failed": True}]})
    assert tiles.state(other_device, _dev(certs=[issued])) == "issued"


def test_placeholder_turns_green_as_batch_fills():
    run = _run(status="running", progress={"done": 2, "total": 4})
    assert [tiles.state(run, {"name": None, "certificates": []}, i) for i in range(4)] == [
        "issued", "issued", "pending", "pending"]


def test_devices_placeholders_while_running_and_not_for_advanced():
    run = _run(status="running", progress={"done": 1, "total": 3},
               result={"certificates": [{"common_name": "a", "serial": "1"}]})
    found = tiles.devices(run)
    assert [d["name"] for d in found] == ["a", None, None]
    adv = _run("uc06", "running", {"devices": [{"name": "m1", "certificates": []}]}, {"done": 0, "total": 5})
    assert [d["name"] for d in tiles.devices(adv)] == ["m1"]


def test_devices_uc04_one_device_with_renewal_chain():
    certs = [{"common_name": "dev", "serial": "A", "not_after": "2030-01-01T00:00"},
             {"common_name": "dev", "serial": "B", "not_after": "2031-01-01T00:00"}]
    run = _run("uc04", "renewing", {"certificates": certs, "renewals": [{"seconds": 1.5}]})
    (d,) = tiles.devices(run)
    assert d["issued"] == 2 and d["busy"] is True and d["last"] == {"action": "Renewed", "seconds": 1.5}
    assert [c["renewed"] for c in d["certificates"]] == [True, False]
    assert [c["renewed_from"] for c in d["certificates"]] == [False, True]
    assert d["certificates"][0]["valid_to"] == "2030-01-01"


def test_devices_returns_copies_for_advanced():
    stored = {"name": "m1", "certificates": []}
    run = _run("uc06", result={"devices": [stored]})
    tiles.devices(run)[0]["name"] = "changed"
    assert stored["name"] == "m1"


def test_wall_sizes_step_down_above_1000():
    def cells(n):
        return [{"name": f"d{i}", "certificates": []} for i in range(n)]
    big = tiles.wall(_run(), cells(1000))
    assert (big["size"], big["columns"], big["pitch"]) == (14, 60, 18)
    assert big["height"] == 17 * 18 - 4 and big["width"] == 60 * 18 - 4
    small = tiles.wall(_run(), cells(1001))
    assert (small["size"], small["columns"], small["pitch"]) == (10, 80, 13)
    few = tiles.wall(_run(), cells(3))
    assert few["columns"] == 3 and few["counts"] == {"pending": 3}


def test_certificates_order_newest_first_and_uc08_by_role():
    a, b = {"serial": "AAAAAAAAAA", "status": "issued"}, {"serial": "BBBBBBBBBB", "status": "issued"}
    assert [c["serial"] for c in tiles.certificates(_run(), {"certificates": [a, b]})] == [b["serial"], a["serial"]]
    boot, op = a | {"role": "bootstrap"}, b | {"role": "operational"}
    out = tiles.certificates(_run("uc08"), {"certificates": [op, boot]})
    assert [c["role"] for c in out] == ["bootstrap", "operational"]
    assert out[0]["label"] == "Bootstrap · AAA…AAA · active"


def test_log_entries_unknown_activity_reads_as_words():
    rows = tiles.log_entries([
        {"type": "DEPLOYMENT", "activity": "ROLLED_BACK", "created_on": "2026-01-02T03:04:05Z"},
        {"type": "CONNECTION_STATUS", "activity": "DISCONNECTED", "created_on": "2026-01-02T03:04:06Z"}])
    assert rows[0]["text"] == "Update rolled back" and rows[0]["kind"] == "deployment"
    assert rows[1]["kind"] == "offline" and rows[1]["time"] == "03:04:06"


def test_startable_trustedge():
    from app import trustedge
    ok = {"name": "m1", "busy": False}
    assert trustedge.startable(ok)
    for bad in ({"name": None, "busy": False}, ok | {"container": "c"}, ok | {"issued": 1}, ok | {"busy": True}):
        assert not trustedge.startable(bad)


def test_store_active():
    assert store.active({"status": "running"})
    assert store.active({"status": "done", "cleanup_status": "running"})
    assert store.active({"status": "done", "result": {"busy": ["m1"]}})
    assert not store.active({"status": "done", "cleanup_status": "done", "result": None})
