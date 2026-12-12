"""The client (A6): sync and async against the real API on a unix socket; errors fail closed;
rollback detection; plain http refused for remote use."""
import asyncio
import os
import shutil
import tempfile

import pytest

pytest.importorskip("fastapi")

from grundwerk import INSTALLATION, NotAuthorized, Scope  # noqa: E402
from grundwerk.client import AsyncClient, Client, Conflict, RollbackDetected  # noqa: E402
from grundwerk.service import _start_api  # noqa: E402
from grundwerk.store import Unavailable  # noqa: E402

NS_A = Scope(namespace="ns-a")


@pytest.fixture
def served(auth):
    d = tempfile.mkdtemp(prefix="gw-")
    sock = os.path.join(d, "api.sock")
    server, thread = _start_api(auth, sock)
    yield sock, auth
    server.should_exit = True
    thread.join(10)
    shutil.rmtree(d, ignore_errors=True)


def test_sync_client_decisions_and_user_management(served):
    sock, auth = served
    with Client(socket=sock, token=auth.admin) as admin:
        assert admin.health() == {"status": "ok"}
        svc = admin.create_principal("service", "gleitzeit")
        admin.grant(svc, "grundwerk.decide.test")
        svc_token = admin.issue_credential(svc)["token"]
        alice = admin.create_principal("human", "alice", "ns-a")
        admin.grant(alice, "test.runner", NS_A)
        alice_token = admin.issue_credential(alice)["token"]
        group = admin.create_group("readers", "ns-a")
        admin.add_member(group, alice)
        assert admin.principal(alice)["groups"] == [group]
        with pytest.raises(Conflict):
            admin.create_group("readers", "ns-a")
        with pytest.raises(ValueError):
            admin.grant(alice, "test.runner", {"namespace": "Bad Name"})
    with Client(socket=sock, token=svc_token) as gz:
        d = gz.decide(alice_token, NS_A, {"test.runner"})
        assert d.allowed and d.principal["id"] == alice and d.requester["principal"]["id"] == svc
        assert gz.decide("nonsense-token-of-someone", NS_A, {"test.runner"}).outcome == "unauthenticated"
        assert gz.whoami(alice_token)["id"] == alice
    with Client(socket=sock, token=alice_token) as nosy:
        with pytest.raises(NotAuthorized) as e:
            nosy.decide(auth.admin, NS_A, {"test.runner"})
        assert e.value.decision.principal["id"] == alice                  # only about the caller


def test_async_client(served):
    sock, auth = served

    async def go():
        async with AsyncClient(socket=sock, token=auth.admin) as admin:
            svc = await admin.create_principal("service", "gleitzeit")
            await admin.grant(svc, "grundwerk.decide.test")
            svc_token = (await admin.issue_credential(svc))["token"]
            info = await admin.authority()
        async with AsyncClient(socket=sock, token=svc_token) as gz:
            d = await gz.decide(auth.admin, INSTALLATION, {"test.admin"})
        return info, d
    info, d = asyncio.run(go())
    assert info["authority_id"] == auth.authority_id and d.allowed


def test_failures_fail_closed():
    with Client(socket="/nonexistent/api.sock", token="x") as gone:
        with pytest.raises(Unavailable, match="unreachable"):
            gone.decide("t", NS_A, {"test.runner"})
    with Client(socket="/nonexistent/api.sock", token="x") as gone:
        with pytest.raises(Unavailable):
            gone.health()
    with pytest.raises(ValueError, match="https only"):
        Client(url="http://grundwerk.example", token="x")
    with pytest.raises(ValueError, match="either"):
        Client(token="x")


def test_a_rolled_back_store_is_detected(served):
    sock, auth = served
    with Client(socket=sock, token=auth.admin) as admin:
        svc = admin.create_principal("service", "gleitzeit")
        admin.grant(svc, "grundwerk.decide.test")
        svc_token = admin.issue_credential(svc)["token"]
    with Client(socket=sock, token=svc_token) as gz:
        first = gz.decide(auth.admin, INSTALLATION, {"test.admin"})
        # simulate the store going back to an older revision of the same generation
        key = (first.store["authority_id"], first.store["store_id"], first.store["generation"])
        gz._seen[key] = first.store["revision"] + 5
        with pytest.raises(RollbackDetected, match="rolled back"):
            gz.decide(auth.admin, INSTALLATION, {"test.admin"})
        # a new generation (after a proper recovery) is a new sequence - accepted
        gz._seen.clear()
        assert gz.decide(auth.admin, INSTALLATION, {"test.admin"}).allowed


@pytest.mark.skipif(not shutil.which("openssl"), reason="openssl not available")
def test_remote_https_validates_the_server_certificate(auth, tmp_path):
    """TLS to a remote Grundwerk: a server certificate from an internal CA is accepted when that CA is
    trusted (verify=CA file) and refused otherwise - failing closed, never falling back to plain."""
    import socket
    import subprocess
    import threading
    import time
    import uvicorn
    from grundwerk.server import create_app
    ca_key, ca, key, csr, crt, ext = (str(tmp_path / n) for n in ("ca.key", "ca.pem", "srv.key", "srv.csr", "srv.pem", "ext.cnf"))
    run = lambda *a: subprocess.run(a, check=True, capture_output=True)            # noqa: E731
    # a CA as a hospital PKI would issue it - with the extensions strict verification (Python 3.13) needs
    open(ext + ".ca", "w").write("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
                                 "subjectKeyIdentifier=hash\n")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key, "-out", csr + ".ca",
        "-subj", "/CN=test hospital CA")
    run("openssl", "x509", "-req", "-in", csr + ".ca", "-signkey", ca_key, "-out", ca, "-days", "1",
        "-extfile", ext + ".ca")
    run("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr, "-subj", "/CN=localhost")
    open(ext, "w").write("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
                         "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
                         "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
    run("openssl", "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-out", crt,
        "-days", "1", "-extfile", ext)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(create_app(auth), host="127.0.0.1", port=port, log_level="warning",
                                           ssl_certfile=crt, ssl_keyfile=key, lifespan="off"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    deadline = time.monotonic() + 10
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    try:
        with Client(url=f"https://localhost:{port}", token=auth.admin, verify=ca) as gw:
            assert gw.authority()["authority_id"] == auth.authority_id      # the internal CA trusted
        with Client(url=f"https://localhost:{port}", token=auth.admin) as gw:
            with pytest.raises(Unavailable):
                gw.authority()                                             # unknown CA: refused, not downgraded
    finally:
        server.should_exit = True
        t.join(10)
