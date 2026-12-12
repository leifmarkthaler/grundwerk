"""Milestone B end to end: a controller (managed Redis, the local API and the TLS node listener) and
two node agents in separate processes enroll, report and are discovered - over real TLS with the
controller's local CA and hostname verification."""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading

import pytest

pytest.importorskip("cryptography")
pytestmark = pytest.mark.skipif(not shutil.which("redis-server"), reason="redis-server not on the PATH")

from grundwerk import service  # noqa: E402
from grundwerk.cli import main  # noqa: E402
from grundwerk.client import Client  # noqa: E402

GPU = {"kind": "gpu", "id": "gpu-0", "model": "H200", "memory_mb": 143000, "index": 0}
DB = {"kind": "database", "id": "imedone", "engine": "oracle", "name": "imedone"}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def agent(*args) -> dict:
    """The node agent as its own process."""
    r = subprocess.run([sys.executable, "-m", "grundwerk.cli", "node", *args], capture_output=True, text=True,
                       timeout=60)
    if r.returncode:
        raise AssertionError(f"agent {args[0]} failed: {r.stderr[-800:]}")
    return json.loads(r.stdout)


@pytest.fixture
def controller(capsys):
    base = tempfile.mkdtemp(prefix="gw-")
    d = os.path.join(base, "ctl")
    service.init(d)
    main(["--data-dir", d, "bootstrap", "root"])
    admin = json.loads(capsys.readouterr().out)["token"]
    port = free_port()
    stop, ready, errors = threading.Event(), threading.Event(), []

    def run():
        try:
            service.serve(d, ready=lambda info: ready.set(), stop=stop, listen=f"127.0.0.1:{port}",
                          tls_hostnames=["localhost"])
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    t = threading.Thread(target=run)
    t.start()
    assert ready.wait(30), errors
    yield {"dir": d, "base": base, "admin": admin, "port": port, "url": f"https://localhost:{port}",
           "socket": service.instance(d)["socket"]}
    stop.set()
    t.join(30)
    shutil.rmtree(base, ignore_errors=True)


def bundle(c, label, url=None, capsys=None):
    with Client(socket=c["socket"], token=c["admin"]) as gw:
        out = gw.create_enrollment(label, url=url or c["url"])
    path = os.path.join(c["base"], f"{label}.bundle.json")
    with open(path, "w") as f:
        json.dump(out["bundle"], f)
    return path


def test_two_nodes_enroll_report_and_are_discovered(controller):
    c = controller
    nodes = {}
    for label, res in (("h200", [GPU]), ("kis", [DB])):
        rpath = os.path.join(c["base"], f"{label}.resources.json")
        json.dump(res, open(rpath, "w"))
        ndir = os.path.join(c["base"], label)
        nodes[label] = agent("enroll", "--bundle", bundle(c, label), "--data-dir", ndir, "--label", label,
                             "--resources", rpath)["node"]
        assert oct(os.stat(os.path.join(ndir, "token")).st_mode & 0o777) == "0o600"
        assert agent("run", "--data-dir", ndir, "--once", "--interval", "5")["heartbeats"] == 1
    with Client(socket=c["socket"], token=c["admin"]) as gw:
        seen = {n["label"]: n for n in gw.nodes()}
        assert set(seen) == {"h200", "kis"} and all(n["liveness"]["state"] == "fresh" for n in seen.values())
        assert [r["id"] for r in gw.resources(kind="gpu")] == ["gpu-0"]
        assert gw.node(nodes["kis"])["resources"][0]["engine"] == "oracle"
        # rotation by the agent: the old token stops working
        old = open(os.path.join(c["base"], "h200", "token")).read()
        agent("rotate", "--data-dir", os.path.join(c["base"], "h200"))
        assert open(os.path.join(c["base"], "h200", "token")).read() != old
        agent("run", "--data-dir", os.path.join(c["base"], "h200"), "--once", "--interval", "5")
        gw.change_node(nodes["kis"], "disabled")
        assert gw.node(nodes["kis"])["liveness"]["state"] == "disabled"
    with pytest.raises(AssertionError, match="401|403"):
        agent("run", "--data-dir", os.path.join(c["base"], "kis"), "--once", "--interval", "5")


def test_tls_trust_and_hostname_are_verified(controller):
    c = controller
    import httpx2
    import ssl
    from grundwerk import tls
    ca = os.path.join(c["dir"], "tls", "ca.pem")
    ctx = ssl.create_default_context(cafile=ca)
    ctx.verify_flags |= ssl.VERIFY_X509_STRICT | ssl.VERIFY_X509_PARTIAL_CHAIN   # Python 3.13's defaults, on any version
    with httpx2.Client(verify=ctx) as h:
        assert h.get(f"{c['url']}/v1/health").json() == {"status": "ok"}
        with pytest.raises(httpx2.ConnectError):                        # not a name in the certificate
            h.get(f"https://127.0.0.1:{c['port']}/v1/health")
    other = os.path.join(c["base"], "other")
    tls.ensure_ca(other, "another CA")
    with httpx2.Client(verify=ssl.create_default_context(cafile=os.path.join(other, "tls", "ca.pem"))) as h:
        with pytest.raises(httpx2.ConnectError):                        # another CA: refused
            h.get(f"{c['url']}/v1/health")
    with httpx2.Client() as h:                                           # the system trust store: refused
        with pytest.raises(httpx2.ConnectError):
            h.get(f"{c['url']}/v1/health")


def test_the_remote_listener_offers_only_node_endpoints_and_limits_size(controller):
    c = controller
    import httpx2
    import ssl
    ctx = ssl.create_default_context(cafile=os.path.join(c["dir"], "tls", "ca.pem"))
    with httpx2.Client(base_url=c["url"], verify=ctx, headers={"Authorization": f"Bearer {c['admin']}"}) as h:
        for method, path in (("GET", "/v1/principals"), ("GET", "/v1/export"), ("POST", "/v1/decisions"),
                             ("GET", "/v1/nodes"), ("POST", "/v1/nodes/enrollments"), ("GET", "/v1/authority")):
            assert h.request(method, path, json={}).status_code in (404, 405), path
        assert h.post("/v1/nodes/enroll", json={"code": "x" * 100, "label": "y" * 100_000}).status_code == 413
        assert h.post("/v1/nodes/enroll", json={"code": "gwe.enr_0000000000000000.x", "label": "n"}).status_code == 401
