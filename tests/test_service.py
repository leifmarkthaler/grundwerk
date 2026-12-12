"""The service's process side and managed-mode commands (A3): one data directory, one service;
commands use the running service's Redis or start it themselves; restore -> recover; doctor."""
import json
import os
import shutil
import tempfile
import threading

import pytest

from grundwerk import service
from grundwerk.cli import main

pytestmark = pytest.mark.skipif(not shutil.which("redis-server"), reason="redis-server not on the PATH")


@pytest.fixture
def base():
    d = tempfile.mkdtemp(prefix="gw-")
    yield d
    shutil.rmtree(d, ignore_errors=True)


def run(capsys, *args):
    code = main(list(args))
    return code, capsys.readouterr().out


def test_one_service_per_data_directory_and_commands_beside_it(base, capsys):
    d = os.path.join(base, "d")
    service.init(d)
    stop, ready, errors = threading.Event(), threading.Event(), []

    def serve():
        try:
            service.serve(d, ready=lambda info: ready.set(), stop=stop)
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    t = threading.Thread(target=serve)
    t.start()
    try:
        assert ready.wait(20), errors
        info = service.instance(d)
        assert info["pid"] == os.getpid() and info["instance_id"].startswith("ins_")
        with pytest.raises(service.Busy):
            service.serve(d)                                           # a second service is refused
        token = json.loads(run(capsys, "--data-dir", d, "bootstrap", "root")[1])["token"]   # uses the running Redis
        os.environ["GRUNDWERK_TOKEN"] = token
        assert run(capsys, "--data-dir", d, "check", "--namespace", "x", "--role", "grundwerk.admin")[0] == 0
    finally:
        os.environ.pop("GRUNDWERK_TOKEN", None)
        stop.set()
        t.join(20)
    assert not errors and service.instance(d) is None                  # instance.json removed on stop


def test_managed_backup_restore_recover_and_doctor(base, capsys, monkeypatch):
    d, d2 = os.path.join(base, "d"), os.path.join(base, "d2")
    aid = json.loads(run(capsys, "--data-dir", d, "init")[1])["authority_id"]
    token = json.loads(run(capsys, "--data-dir", d, "bootstrap", "root")[1])["token"]
    monkeypatch.setenv("GRUNDWERK_TOKEN", token)
    code, out = run(capsys, "--data-dir", d, "doctor")
    findings = {f["check"]: f for f in json.loads(out)}
    assert findings["appendfsync"]["severity"] == "ok" and findings["backup"]["severity"] == "warn"
    archive_path = os.path.join(base, "b.tar.gz")
    assert json.loads(run(capsys, "--data-dir", d, "backup", "--output", archive_path)[1])["verified"] == "full"
    findings = {f["check"]: f for f in json.loads(run(capsys, "--data-dir", d, "doctor")[1])}
    assert findings["backup"]["severity"] == "ok"
    assert json.loads(run(capsys, "--data-dir", d2, "restore", "--input", archive_path)[1])["authority_id"] == aid
    code, out = run(capsys, "--data-dir", d2, "doctor")
    assert code == 2 and any(f["check"] == "recovery" for f in json.loads(out))
    handover = os.path.join(base, "h.json")
    json.loads(run(capsys, "--data-dir", d2, "recover", "--handover", handover, "--acknowledge-grants-as-of-backup")[1])
    monkeypatch.setenv("GRUNDWERK_TOKEN", json.load(open(handover))["credentials"][0]["token"])
    assert run(capsys, "--data-dir", d2, "check", "--namespace", "x", "--role", "grundwerk.admin")[0] == 0
    monkeypatch.setenv("GRUNDWERK_TOKEN", token)                          # the old token: rotated away
    assert run(capsys, "--data-dir", d2, "check", "--namespace", "x", "--role", "grundwerk.admin")[0] == 1


def test_a_data_directory_with_a_lost_store_does_not_start(base):
    d = os.path.join(base, "d")
    service.init(d)
    shutil.rmtree(os.path.join(d, "redis"))
    from grundwerk.store import Missing
    with pytest.raises(Missing):
        service.serve(d)
    assert service.instance(d) is None and os.path.exists(os.path.join(d, "authority.json"))   # nothing re-initialized


def test_serve_offers_the_api_on_a_private_socket(base, capsys):
    pytest.importorskip("fastapi")
    import httpx2 as httpx
    d = os.path.join(base, "d")
    service.init(d)
    token = json.loads(run(capsys, "--data-dir", d, "bootstrap", "root")[1])["token"]
    stop, ready, errors = threading.Event(), threading.Event(), []

    def serve():
        try:
            service.serve(d, ready=lambda info: ready.set(), stop=stop)
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    t = threading.Thread(target=serve)
    t.start()
    try:
        assert ready.wait(30), errors
        sock = service.instance(d)["socket"]
        assert oct(os.stat(sock).st_mode & 0o777) == "0o600"
        with httpx.Client(transport=httpx.HTTPTransport(uds=sock), base_url="http://grundwerk") as c:
            assert c.get("/v1/health").json() == {"status": "ok"}
            info = c.get("/v1/authority", headers={"Authorization": f"Bearer {token}"}).json()
            assert info["policies"] == {"grundwerk": info["policies"]["grundwerk"]}        # infrastructure-only
            assert c.get("/v1/authority").status_code == 401
    finally:
        stop.set()
        t.join(30)
    assert not errors and not os.path.exists(os.path.join(d, "instance.json"))
