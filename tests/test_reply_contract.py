"""Audit of the error boundary (GW-017-GPT-01, -02) - the second auditor's test, adopted from
gpt-auditor-1 evidence/grundwerk-0.1.7-dc0f705/test_reply_contract.py; only the vector path changed (relative to
this file). Transport is entirely in memory. All state is synthetic."""
import asyncio
import json
from pathlib import Path

import httpx2
import pytest

from grundwerk import agent
from grundwerk.authority import NotAuthorized
from grundwerk.client import AsyncClient, Client
from grundwerk.store import Unavailable


def nested(n):
    return b"[" * n + b"0" + b"]" * n


def padded(body, size):
    assert len(body) <= size
    return body.ljust(size, b" ")


@pytest.mark.parametrize("case,content", [
    ("syntax", b"{"),
    ("retry_unavailable", b"{"),
    ("depth33", nested(33)),
    ("oversize", padded(b'{"error":"expired"}', 1024**2 + 1)),
    ("valid_at_limit", padded(b'{"error":"expired"}', 1024**2)),
], ids=["syntax", "retry_unavailable", "depth33", "oversize", "valid_at_limit"])
def test_resume_rotation(tmp_path, monkeypatch, case, content):
    node = agent.Agent(str(tmp_path))
    (tmp_path / "node.json").write_text(json.dumps({"url": "https://fixture.invalid", "node": "local"}))
    (tmp_path / "token").write_text("current")
    (tmp_path / "token.new").write_text("pending")

    def snapshot():
        return {p.name: p.read_bytes() for p in tmp_path.iterdir()}

    before = snapshot()
    rotate = "/v1/nodes/self/rotate"
    confirm = rotate + "/confirm"
    calls = []

    def answer(request):
        calls.append(request.url.path)
        if len(calls) == 1:
            assert calls == [confirm]
            return httpx2.Response(401, content=content)
        if len(calls) == 2:
            assert calls[-1] == rotate
            if case == "retry_unavailable":
                return httpx2.Response(503, json={"error": "temporarily unavailable"})
            return httpx2.Response(200, json={"token": "replacement"})
        assert len(calls) == 3 and calls[-1] == confirm
        return httpx2.Response(200, json={"ok": True})

    def fake_client(url, ca_path, token):
        return httpx2.Client(base_url=url, transport=httpx2.MockTransport(answer))

    monkeypatch.setattr(agent, "_client", fake_client)
    try:
        result = node.rotate()
    except agent.AgentError:
        result = "AgentError"
    after = snapshot()
    observed = (result, calls, after.get("token", b"").strip(), after.get("token.new"))
    print("resume", case, observed)
    if case == "valid_at_limit":
        assert observed == ({"ok": True}, [confirm, rotate, confirm], b"replacement", None)
    else:
        assert observed == ("AgentError", [confirm], b"current", b"pending")
        assert after == before


ALLOW = json.loads((Path(__file__).parent / "vectors" / "decision-hash-v4.json").read_text())["vectors"][0]["body"]
assert ALLOW["outcome"] == "allowed"


async def call(mode, status, content, *, bound=False, **kwargs):
    def answer(request):
        if bound:
            data = json.loads(request.content)
            assert all(data[k] == ALLOW[k] for k in ("nonce", "context"))
        return httpx2.Response(status, content=content)

    def invoke(client):
        if not bound:
            return client.principals()
        return client.decide("subject", ALLOW["scope"], ALLOW["roles_asked"],
                             context=ALLOW["context"], nonce=ALLOW["nonce"])

    opts = dict(base_url="http://fixture.invalid", transport=httpx2.MockTransport(answer))
    if mode == "sync":
        with Client("fixture", socket="unused", **kwargs) as client:
            client.close()
            client._http = httpx2.Client(**opts)
            return invoke(client)
    async with AsyncClient("fixture", socket="unused", **kwargs) as client:
        await client.aclose()
        client._http = httpx2.AsyncClient(**opts)
        return await invoke(client)


@pytest.fixture(params=["sync", "async"])
def mode(request):
    return request.param


@pytest.mark.parametrize("status", [200, 401, 403, 503])
@pytest.mark.parametrize("content", [b"{", nested(33)], ids=["syntax", "depth33"])
def test_unparseable_bound_answer(mode, status, content):
    with pytest.raises(Unavailable):
        asyncio.run(call(mode, status, content, bound=True))


@pytest.mark.parametrize("status", [400, 404, 409, 422])
def test_unparseable_admin_answer(mode, status):
    with pytest.raises(Unavailable):
        asyncio.run(call(mode, status, b"{"))


@pytest.mark.parametrize("status", [401, 403, 503])
def test_parsed_contradiction(mode, status):
    body = json.dumps({"error": "refused", "decision": ALLOW}).encode()
    with pytest.raises(Unavailable if status == 503 else NotAuthorized) as error:
        asyncio.run(call(mode, status, body, bound=True))
    evidence = error.value.decision
    assert evidence.received is None and evidence.decision_hash is None
    assert "evidence rejected" in evidence.reason


@pytest.mark.parametrize("size", [128, 16 * 1024**2])
def test_byte_boundary(mode, size):
    kwargs = {"max_response_bytes": size} if size == 128 else {}
    assert asyncio.run(call(mode, 200, padded(b"[]", size), **kwargs)) == []
    with pytest.raises(Unavailable):
        asyncio.run(call(mode, 401, padded(b"{}", size + 1), **kwargs))


def test_depth_boundary(mode):
    assert asyncio.run(call(mode, 200, nested(32))) == json.loads(nested(32))
    with pytest.raises(Unavailable):
        asyncio.run(call(mode, 200, nested(33)))
