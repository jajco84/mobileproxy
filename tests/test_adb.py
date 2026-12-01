import asyncio

import pytest

from mobileproxy import adb


def fake_run(reverse_result):
    calls = []

    async def run(*args, timeout=20):
        calls.append(args)
        return reverse_result if "reverse" in args else (0, "")
    return run, calls


def test_set_proxy_device_reverse_ok(monkeypatch):
    run, calls = fake_run((0, ""))
    monkeypatch.setattr(adb, "_run", run)
    msg = asyncio.run(adb.set_proxy("R5CX123", 8080))
    assert "http_proxy=127.0.0.1:8080" in msg
    assert ("-s", "R5CX123", "shell", "settings", "put", "global", "http_proxy", "127.0.0.1:8080") in calls


def test_set_proxy_device_reverse_failed_leaves_proxy_unchanged(monkeypatch):
    run, calls = fake_run((1, "adb.exe: error: cannot bind listener: Address already in use"))
    monkeypatch.setattr(adb, "_run", run)
    with pytest.raises(adb.ReverseFailed, match="Address already in use"):
        asyncio.run(adb.set_proxy("R5CX123", 8080))
    assert not any("http_proxy" in c for c in calls)


def test_set_proxy_all_reports_reverse_failure(monkeypatch):
    run, _ = fake_run((1, "cannot bind listener"))
    monkeypatch.setattr(adb, "_run", run)

    async def devices():
        return {"devices": [{"serial": "R5CX123", "state": "device", "emulator": False}]}
    monkeypatch.setattr(adb, "devices", devices)
    res = asyncio.run(adb.set_proxy_all(8080, True, emulators_only=False))
    assert res[0]["error"] is True and "NOT set" in res[0]["message"]


def fake_settings(values):
    calls = []

    async def run(*args, timeout=20):
        calls.append(args)
        if args[2] == "shell" and args[3].startswith("settings get"):
            keys = [cmd.split()[-1] for cmd in args[3].split(";")]
            return 0, "\n".join(values.get(k, "null") for k in keys)
        return 0, ""
    return run, calls


def test_clear_proxy_removes_mirrored_global_keys_and_reverse(monkeypatch):
    run, calls = fake_settings({})
    monkeypatch.setattr(adb, "_run", run)
    assert asyncio.run(adb.clear_proxy("R5CX123", 8080)) == "proxy cleared"
    shell = [c for c in calls if c[2] == "shell"]
    assert len(shell) == 1
    script = shell[0][3]
    for key in adb.GLOBAL_PROXY_KEYS:
        assert key in script.split("; settings put")[0]
    # http_proxy must be deleted before the put, otherwise ":0" over ":0" does not re-apply the proxy.
    assert script.index("http_proxy;") < script.index("settings put global http_proxy :0")
    assert ("-s", "R5CX123", "reverse", "--remove", "tcp:8080") in calls


def test_clear_proxy_reports_failed_delete_and_keeps_reverse(monkeypatch):
    calls = []

    async def run(*args, timeout=20):
        calls.append(args)
        return (0, "delete global_http_proxy_host failed") if "shell" in args else (0, "")
    monkeypatch.setattr(adb, "_run", run)
    assert "global_http_proxy_host failed" in asyncio.run(adb.clear_proxy("R5CX123", 8080))
    assert not any("reverse" in c for c in calls)


def test_clear_proxy_timeout_keeps_reverse(monkeypatch):
    calls = []

    async def run(*args, timeout=20):
        calls.append(args)
        return (124, "adb timeout") if "shell" in args else (0, "")
    monkeypatch.setattr(adb, "_run", run)
    assert asyncio.run(adb.clear_proxy("R5CX123", 8080)) == "adb timeout"
    assert not any("reverse" in c for c in calls)


def test_clear_proxy_emulator_skips_reverse(monkeypatch):
    run, calls = fake_settings({})
    monkeypatch.setattr(adb, "_run", run)
    asyncio.run(adb.clear_proxy("emulator-5554", 8080))
    assert not any("reverse" in c for c in calls)


def test_get_proxy_reports_leftover_global_proxy(monkeypatch):
    run, calls = fake_settings({"http_proxy": ":0", "global_http_proxy_host": "127.0.0.1", "global_http_proxy_port": "8080"})
    monkeypatch.setattr(adb, "_run", run)
    assert asyncio.run(adb.get_proxy("R5CX123")) == "127.0.0.1:8080"
    assert len(calls) == 1


def test_get_proxy_prefers_http_proxy(monkeypatch):
    run, _ = fake_settings({"http_proxy": "10.0.2.2:8080", "global_http_proxy_host": "10.0.2.2"})
    monkeypatch.setattr(adb, "_run", run)
    assert asyncio.run(adb.get_proxy("emulator-5554")) == "10.0.2.2:8080"


def test_get_proxy_none_when_fully_cleared(monkeypatch):
    run, _ = fake_settings({"http_proxy": ":0", "global_http_proxy_host": "", "global_http_proxy_port": "0"})
    monkeypatch.setattr(adb, "_run", run)
    assert adb._norm_proxy(asyncio.run(adb.get_proxy("R5CX123"))) == ""
