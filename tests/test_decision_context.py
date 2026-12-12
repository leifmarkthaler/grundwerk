"""Operation-bound decisions (0.1.5): context and nonce, decision hash v4 - criteria GW-C1 to GW-C8
(claude-auditor-1 reviews/2026-12-12-grundwerk-0.1.5-acceptance-criteria.md), conditions A-J.

`test_defect_*` reproduce what 0.1.4 cannot do and fail there; `test_kept_*` hold on both;
`test_compat_*` run the 0.1.4 client or server (from the tag) against this version."""
import asyncio
import json
import os
import shutil
import tempfile

import pytest

from grundwerk import Scope, hashing
from grundwerk.authority import NotAuthorized
from grundwerk.store import Unavailable

NS = Scope(namespace="ns-a")
NONCE = "nonce-AAAAAAAAAAAAAAAAAAAAAA"          # 28 base64url characters
MARK = "marker-7f3a9c"                          # a context value that must not leak into diagnostics
CTX = {"action": "task.attempt", "run": "Run-ABC_123", "attempt": 2,
       "input": {"digest": "sha256:" + "ab" * 32}, "tags": ["a", MARK], "dry": False, "parent": None}


@pytest.fixture
def world(auth):
    """A decider service and alice (test.runner on ns-a)."""
    svc = auth.create_principal(auth.admin, "service", "gleitzeit")
    auth.grant(auth.admin, svc, "grundwerk.decide.test", Scope())
    _, auth.svc_token = issue(auth, svc)
    alice = auth.create_principal(auth.admin, "human", "alice", "ns-a")
    auth.grant(auth.admin, alice, "test.runner", NS)
    _, auth.alice_token = issue(auth, alice)
    auth.alice = alice
    return auth


def issue(auth, pid):
    c = auth.issue_credential(auth.admin, pid)
    return (c["id"], c["token"]) if isinstance(c, dict) else c


def canon(v):
    import rfc8785
    return rfc8785.dumps(v)


def nested(kind, depth):
    """A context whose depth (top-level object = 1, every object and array one level) is `depth`."""
    inner = {} if kind in ("objects", "mixed") else []
    for level in range(depth - 1, 1, -1):
        if kind == "objects":
            inner = {"k": inner}
        elif kind == "arrays":
            inner = [inner]
        else:
            inner = {"k": inner} if level % 2 else [inner]
    return {"k": inner} if depth > 1 else {}


def sized(n):
    """A context of exactly n canonical bytes, ASCII strings of at most 512 code points."""
    ctx, i = {}, 0
    while len(canon(ctx)) < n:
        key = f"k{i}"
        ctx[key] = ""
        room = n - len(canon(ctx))
        ctx[key] = "x" * min(512, room)
        i += 1
    assert len(canon(ctx)) == n, (n, len(canon(ctx)))
    return ctx


# ------------------------------------------------------------------ GW-C2: the bounds (A, B, J)

def keys(n, prefix="k"):
    return {f"{prefix}{i}": 0 for i in range(n)}


VALID_CONTEXTS = {
    "empty object": {},
    "nested, all types": CTX,
    "depth 4 objects": nested("objects", 4),
    "depth 4 arrays": nested("arrays", 4),
    "depth 4 mixed": nested("mixed", 4),
    "keys at the bounds of the set": {"a" * 64: 1, ".": 2, "-": 3, "_": 4, "0": 5, "a.b_c-d9": 6},
    "32 keys in one object": keys(32),
    "64 keys in the whole context": {**keys(31), "n": keys(32, "m")},
    "32 array elements": {"a": list(range(32))},
    "512 code points, non-BMP": {"s": "\U0001F600" * 512},
    "integer bounds": {"max": 2 ** 53 - 1, "min": -(2 ** 53 - 1), "zero": 0},
    "4096 canonical bytes": sized(4096),
    "characters just outside the refused ranges": {"s": " ~ ​‮﻿\U0010FFFD"},
}

INVALID_CONTEXTS = {
    "not an object (array)": [1],
    "not an object (string)": "x",
    "float": {"a": 0.5},
    "integral float": {"a": 1.0},
    "negative zero float": {"a": -0.0},
    "integer 2^53": {"a": 2 ** 53},
    "integer -2^53": {"a": -(2 ** 53)},
    "depth 5 objects": nested("objects", 5),
    "depth 5 arrays": nested("arrays", 5),
    "depth 5 mixed": nested("mixed", 5),
    "upper-case key": {"A": 1},
    "empty key": {"": 1},
    "65-character key": {"a" * 65: 1},
    "key with a space": {"a b": 1},
    "non-ASCII key": {"é": 1},
    "key with a slash": {"a/b": 1},
    "33 keys in one object": keys(33),
    "65 keys in the whole context": {**keys(30), "n": keys(32, "m"), "o": {"p": 0}},
    "33 array elements": {"a": list(range(33))},
    "513 code points": {"s": "x" * 513},
    "U+0000": {"s": "a\x00"},
    "U+001F": {"s": "a\x1f"},
    "U+007F": {"s": "a\x7f"},
    "U+0080": {"s": "a\x80"},
    "U+009F": {"s": "a\x9f"},
    "newline": {"s": "a\n"},
    "lone surrogate": {"s": "a\ud800"},
    "4097 canonical bytes": sized(4097),
    "tuple": {"a": (1, 2)},
    "bytes": {"a": b"x"},
    "non-string key": {1: "a"},
}

VALID_NONCES = ["A" * 22, "a-b_c" * 12 + "abcd", "x" * 64]
INVALID_NONCES = {"21 characters": "A" * 21, "65 characters": "A" * 65, "plus": "A" * 21 + "+",
                  "padding": "A" * 22 + "=", "space": "A" * 21 + " ", "slash": "A" * 21 + "/",
                  "non-ASCII": "é" * 22, "newline": "A" * 22 + "\n", "integer": 12345678901234567890123,
                  "empty": ""}


def test_kept_the_test_contexts_are_what_they_claim():
    assert len(canon(VALID_CONTEXTS["4096 canonical bytes"])) == 4096
    assert len(canon(INVALID_CONTEXTS["4097 canonical bytes"])) == 4097
    assert all(len(v) <= 512 for v in INVALID_CONTEXTS["4097 canonical bytes"].values())


@pytest.mark.parametrize("name", sorted(VALID_CONTEXTS))
def test_defect_valid_contexts_are_accepted_and_echoed(world, name):
    ctx = VALID_CONTEXTS[name]
    d = world.check(world.alice_token, NS, ["test.runner"], context=ctx, nonce=NONCE)
    assert d.allowed and canon(d.to_dict()["context"]) == canon(ctx) and d.nonce == NONCE
    assert hashing.verify_decision(d.to_dict())


@pytest.mark.parametrize("nonce", VALID_NONCES)
def test_defect_valid_nonces_are_accepted(world, nonce):
    assert world.check(world.alice_token, NS, ["test.runner"], nonce=nonce).nonce == nonce


@pytest.fixture
def no_transaction(world, monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("a transaction ran")
    monkeypatch.setattr(world.store, "run", refuse)
    return world


@pytest.mark.parametrize("name", sorted(INVALID_CONTEXTS))
def test_defect_invalid_contexts_are_refused_before_any_transaction(world, no_transaction, name):
    ctx = INVALID_CONTEXTS[name]
    for call in (lambda: world.check(world.alice_token, NS, ["test.runner"], context=ctx, nonce=NONCE),
                 lambda: world.decide_for(world.svc_token, world.alice_token, NS, ["test.runner"], context=ctx,
                                          nonce=NONCE)):
        with pytest.raises(ValueError) as e:
            call()
        assert MARK not in str(e.value) and NONCE not in str(e.value)


@pytest.mark.parametrize("name", sorted(INVALID_NONCES))
def test_defect_invalid_nonces_are_refused_before_any_transaction(world, no_transaction, name):
    nonce = INVALID_NONCES[name]
    for call in (lambda: world.check(world.alice_token, NS, ["test.runner"], nonce=nonce),
                 lambda: world.decide_for(world.svc_token, world.alice_token, NS, ["test.runner"], nonce=nonce)):
        with pytest.raises(ValueError) as e:
            call()
        assert (not isinstance(nonce, str) or not nonce) or nonce not in str(e.value)


# ------------------------------------------------------------------ GW-C1: the request and the snapshot (G)

def test_defect_check_and_decide_for_take_context_and_nonce(world):
    for d in (world.check(world.alice_token, NS, ["test.runner"], context=CTX, nonce=NONCE),
              world.decide_for(world.svc_token, world.alice_token, NS, ["test.runner"], context=CTX, nonce=NONCE)):
        assert d.allowed and d.to_dict()["context"] == CTX and d.nonce == NONCE
        assert d.decision_hash.startswith("grundwerk:decision:v4:sha256:") and hashing.verify_decision(d.to_dict())


def test_defect_absent_context_and_nonce_are_null_in_v4(world):
    for d in (world.check(world.alice_token, NS, ["test.runner"]),
              world.decide_for(world.svc_token, world.alice_token, NS, ["test.runner"]),
              world.check(world.alice_token, NS, ["test.runner"], nonce=NONCE),
              world.check(world.alice_token, NS, ["test.runner"], context=CTX)):
        body = d.to_dict()
        assert "context" in body and "nonce" in body
        assert hashing.decision_hash_version(d.decision_hash) == "v4" and hashing.verify_decision(body)
    assert world.check(world.alice_token, NS, ["test.runner"]).to_dict()["context"] is None


def test_defect_the_decision_holds_a_snapshot_of_the_context(world):
    ctx = {"a": {"b": [1, {"c": "x"}]}, "l": [[1], [2]]}
    d = world.check(world.alice_token, NS, ["test.runner"], context=ctx, nonce=NONCE)
    before, h = d.to_dict(), d.decision_hash
    ctx["a"]["b"][1]["c"] = "changed"                 # the caller's objects, at every level
    ctx["a"]["b"].append(3)
    ctx["l"][0].append(9)
    ctx["new"] = 1
    assert d.to_dict() == before and d.decision_hash == h and hashing.verify_decision(d.to_dict())
    out = d.to_dict()                                 # what the decision returns
    out["context"]["a"]["b"][1]["c"] = "changed"
    out["context"]["l"][1].append(9)
    assert d.to_dict() == before
    with pytest.raises(TypeError):                    # its own state is read-only
        d.context["a"] = 1
    with pytest.raises((TypeError, AttributeError)):
        d.context["a"]["b"].append(1)


# ------------------------------------------------------------------ GW-C3: echo on every outcome (C, D)

def test_defect_every_outcome_echoes_context_and_nonce(world, monkeypatch):
    def bound(d):
        b = d.to_dict()
        assert canon(b["context"]) == canon(CTX) and b["nonce"] == NONCE, b
        assert hashing.decision_hash_version(d.decision_hash) == "v4" and hashing.verify_decision(b)
        return d.outcome
    seen = {bound(world.check(world.alice_token, NS, ["test.runner"], context=CTX, nonce=NONCE)),
            bound(world.check(world.alice_token, Scope(namespace="ns-b"), ["test.runner"], context=CTX, nonce=NONCE)),
            bound(world.check("gwt.nonsense.token", NS, ["test.runner"], context=CTX, nonce=NONCE)),
            bound(world.decide_for(world.svc_token, world.alice_token, NS, ["test.runner"], context=CTX, nonce=NONCE)),
            bound(world.decide_for(world.svc_token, "gwt.nonsense.token", NS, ["test.runner"], context=CTX,
                                   nonce=NONCE))}
    for requester in (world.alice_token, "gwt.nonsense.token"):          # requester refusals
        with pytest.raises(NotAuthorized) as e:
            world.decide_for(requester, world.alice_token, NS, ["test.runner"], context=CTX, nonce=NONCE)
        seen.add(bound(e.value.decision))

    def down(*a, **k):
        raise Unavailable("redis: down")
    monkeypatch.setattr(world.store, "run", down)
    seen.add(bound(world.check(world.alice_token, NS, ["test.runner"], context=CTX, nonce=NONCE)))
    assert seen == {"allowed", "denied", "unauthenticated", "unavailable"}


def test_defect_policy_evaluation_ignores_context_and_nonce(world):
    for scope in (NS, Scope(namespace="ns-b")):
        plain = world.check(world.alice_token, scope, ["test.runner"]).to_dict()
        bound = world.check(world.alice_token, scope, ["test.runner"], context=CTX, nonce=NONCE).to_dict()
        for k in ("outcome", "reason", "matched_grants", "matched_roles", "principal", "scope", "domain"):
            assert plain[k] == bound[k], k


def test_defect_swapping_context_or_nonce_between_decisions_breaks_verification(world):
    a = world.check(world.alice_token, NS, ["test.runner"], context={"run": "a"}, nonce="A" * 22).to_dict()
    b = world.check(world.alice_token, NS, ["test.runner"], context={"run": "b"}, nonce="B" * 22).to_dict()
    assert hashing.verify_decision(a) and hashing.verify_decision(b)
    assert not hashing.verify_decision({**a, "context": b["context"]})
    assert not hashing.verify_decision({**a, "nonce": b["nonce"]})


# ------------------------------------------------------------------ GW-C4: the version (A, F)

def test_defect_decision_hash_defaults_to_v4_and_versions_cannot_be_confused(world):
    d = world.check(world.alice_token, NS, ["test.runner"], context=CTX, nonce=NONCE).to_dict()
    body = {k: v for k, v in d.items() if k != "decision_hash"}
    assert hashing.decision_hash(body) == hashing.decision_hash(body, "v4") == d["decision_hash"]
    hexpart = d["decision_hash"].rsplit(":", 1)[1]
    assert not hashing.verify_decision({**d, "decision_hash": "grundwerk:decision:v3:sha256:" + hexpart})
    assert not hashing.verify_decision({**d, "decision_hash": hashing.decision_hash(body, "v3")}) or \
        hashing.decision_hash_version(hashing.decision_hash(body, "v3")) == "v3"
    v3 = json.load(open(os.path.join(os.path.dirname(__file__), "vectors", "decision-hash-v3.json")))["vectors"][0]["body"]
    assert hashing.verify_decision(v3)
    assert not hashing.verify_decision({**v3, "decision_hash": "grundwerk:decision:v4:sha256:" + v3["decision_hash"][-64:]})
    assert not hashing.verify_decision({**v3, "context": None, "nonce": None,
                                        "decision_hash": "grundwerk:decision:v4:sha256:" + v3["decision_hash"][-64:]})


def _v4(body):
    import hashlib
    import rfc8785
    rest = {k: v for k, v in body.items() if k != "decision_hash"}
    return "grundwerk:decision:v4:sha256:" + hashlib.sha256(b"grundwerk:decision:v4\x00" + rfc8785.dumps(rest)).hexdigest()


def test_defect_a_v4_decision_needs_both_fields_and_a_valid_context(world):
    d = world.check(world.alice_token, NS, ["test.runner"], context=CTX, nonce=NONCE).to_dict()
    body = {k: v for k, v in d.items() if k != "decision_hash"}
    assert hashing.verify_decision({**body, "decision_hash": _v4(body)})
    for change in ({"context": {"a": 0.5}}, {"context": nested("arrays", 5)}, {"nonce": "short"}, {"context": [1]}):
        b = {**body, **change}
        assert not hashing.verify_decision({**b, "decision_hash": _v4(b)}), change
    for missing in ("context", "nonce"):
        b = {k: v for k, v in body.items() if k != missing}
        assert not hashing.verify_decision({**b, "decision_hash": _v4(b)}), missing


def test_kept_v2_and_v3_vectors_still_verify():
    here = os.path.join(os.path.dirname(__file__), "vectors")
    for name in ("decision-hash-v2.json", "decision-hash-v3.json"):
        data = json.load(open(os.path.join(here, name)))
        for v in data["vectors"]:
            body = v.get("body") or v.get("decision")
            assert hashing.verify_decision(body), (name, v["name"])


# ------------------------------------------------------------------ HTTP (GW-C1, C2, C3; H)

@pytest.fixture
def api(world):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from grundwerk.server import create_app
    client = TestClient(create_app(world), raise_server_exceptions=False)

    def post(json_body=None, raw=None, token=None):
        headers = {"Authorization": f"Bearer {token or world.svc_token}", "content-type": "application/json"}
        content = raw if raw is not None else json.dumps(json_body)
        return client.post("/v1/decisions", headers=headers, content=content)
    post.world = world
    return post


def _req(world, **kw):
    return {"credential": world.alice_token, "scope": {"namespace": "ns-a"}, "roles": ["test.runner"], **kw}


def test_defect_http_echoes_context_and_nonce_canonically(api):
    w = api.world
    r = api(raw='{"credential": "%s", "scope": {"namespace": "ns-a"}, "roles": ["test.runner"], '
                '"context": {"b": 1,   "a": -0, "c": {"y": [true, null], "x": "\\u00e9"}}, "nonce": "%s"}'
            % (w.alice_token, NONCE))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["outcome"] == "allowed" and body["nonce"] == NONCE
    assert canon(body["context"]) == canon({"a": 0, "b": 1, "c": {"x": "é", "y": [True, None]}})
    assert hashing.decision_hash_version(body["decision_hash"]) == "v4" and hashing.verify_decision(body)


def test_defect_http_requester_refusals_echo(api):
    w = api.world
    r = api(_req(w, context=CTX, nonce=NONCE), token=w.alice_token)
    assert r.status_code == 403
    d = r.json()["decision"]
    assert canon(d["context"]) == canon(CTX) and d["nonce"] == NONCE and hashing.verify_decision(d)


@pytest.mark.parametrize("name", ["float", "depth 5 arrays", "upper-case key", "4097 canonical bytes", "U+0080",
                                  "65 keys in the whole context"])
def test_defect_http_refuses_invalid_context_as_an_error(api, name):
    w = api.world
    ctx = INVALID_CONTEXTS[name]
    r = api(raw=json.dumps(_req(w, nonce=NONCE)).replace('"nonce"', '"context": %s, "nonce"' % json.dumps(ctx)))
    assert r.status_code in (400, 422), (r.status_code, r.text)
    assert "decision" not in r.json() and MARK not in r.text and NONCE not in r.text


def test_defect_http_parses_the_request_strictly(api):
    """Duplicate keys - in the context and in fields 0.1.4 knew (it took the last value)."""
    w = api.world
    for raw in ('{"credential": "%s", "credential": "%s", "scope": {}, "roles": ["test.runner"]}' % ("x", w.alice_token),
                '{"credential": "%s", "scope": {}, "roles": ["test.runner"], "context": {"a": 1, "a": 2}}' % w.alice_token,
                '{"credential": "%s", "scope": {}, "roles": ["test.runner"], "nonce": "%s", "nonce": "%s"}'
                % (w.alice_token, "A" * 22, "B" * 22)):
        r = api(raw=raw)
        assert r.status_code == 400, (r.status_code, r.text)


@pytest.mark.parametrize("raw", ['{"credential": "x", "scope": {}, "roles": ["test.runner"], "context": {"a": NaN}}',
                                 '{"credential": "x", "scope": {}, "roles": ["test.runner"], "context": {"a": 1e400}}',
                                 '{"credential": "x", "scope": {"namespace": NaN}, "roles": ["test.runner"]}'])
def test_kept_http_refuses_nan_and_overflow(api, raw):
    assert api(raw=raw).status_code in (400, 422)


@pytest.mark.parametrize("where", ["context", "scope", "credential", "top"])
@pytest.mark.parametrize("shape", ["deep arrays", "deep objects"])
def test_kept_http_refuses_excessive_nesting_safely(api, where, shape):
    """0.1.4 refused these too (its JSON reader's recursion failure became a 400); 0.1.5 refuses them
    before parsing (H)."""
    n = 100_000
    deep = "[" * n + "]" * n if shape == "deep arrays" else '{"a":' * n + "1" + "}" * n
    w = api.world
    req = json.dumps(_req(w))
    raw = {"context": req[:-1] + ', "context": {"x": %s}}' % deep,
           "scope": req.replace('"scope": {"namespace": "ns-a"}', '"scope": %s' % deep),
           "credential": req.replace('"credential": "%s"' % w.alice_token, '"credential": %s' % deep),
           "top": deep}[where]
    r = api(raw=raw)
    assert r.status_code in (400, 413, 422), (r.status_code, r.text[:200])


@pytest.mark.parametrize("what", ["many keys outside the context", "large array outside the context",
                                  "large array in the context", "many keys in the context"])
def test_defect_http_refuses_large_requests_safely_without_repeating_them(api, what):
    """0.1.4 refused them with a 422 that repeated the request's values (E: diagnostics)."""
    _large(api, what)


def test_kept_http_refuses_an_oversized_body(api):
    _large(api, "oversized body")


def _large(api, what):
    w = api.world
    req = _req(w)
    if what == "many keys outside the context":
        req.update({f"x{i}": 0 for i in range(20_000)})
    elif what == "large array outside the context":
        req["roles"] = ["test.runner"] * 50_000
    elif what == "large array in the context":
        req["context"] = {"a": list(range(50_000))}
    elif what == "many keys in the context":
        req["context"] = {f"k{i}": 0 for i in range(20_000)}
    else:
        req["credential"] = "x" * (2 * 1024 * 1024)
    r = api(req)
    assert r.status_code in (400, 413, 422), (r.status_code, r.text[:200])
    assert len(r.content) < 4096                       # the refusal does not repeat the request


# ------------------------------------------------------------------ clients against the real API (GW-C1)

@pytest.fixture
def served(world):
    pytest.importorskip("fastapi")
    from grundwerk.service import _start_api
    d = tempfile.mkdtemp(prefix="gw-")
    sock = os.path.join(d, "api.sock")
    server, thread = _start_api(world, sock)
    yield sock, world
    server.should_exit = True
    thread.join(10)
    shutil.rmtree(d, ignore_errors=True)


def test_defect_both_clients_send_and_verify_context_and_nonce(served):
    from grundwerk.client import AsyncClient, Client
    sock, w = served
    reordered = {k: CTX[k] for k in reversed(list(CTX))}
    with Client(socket=sock, token=w.svc_token) as c:
        d = c.decide(w.alice_token, NS, {"test.runner"}, context=reordered, nonce=NONCE)
        assert d.allowed and canon(d.received["context"]) == canon(CTX) and d.received["nonce"] == NONCE
        assert hashing.verify_decision(d.received)
        with pytest.raises(ValueError):                # refused locally, before sending
            c.decide(w.alice_token, NS, {"test.runner"}, context={"a": 0.5}, nonce=NONCE)
        plain = c.decide(w.alice_token, NS, {"test.runner"})
        assert plain.received["context"] is None and plain.received["nonce"] is None

    async def go():
        async with AsyncClient(socket=sock, token=w.svc_token) as c:
            return await c.decide(w.alice_token, NS, {"test.runner"}, context=CTX, nonce=NONCE)
    d = asyncio.run(go())
    assert d.allowed and d.received["nonce"] == NONCE and hashing.verify_decision(d.received)


def test_defect_the_client_snapshot_is_not_shared(served):
    from grundwerk.client import Client
    sock, w = served
    ctx = {"a": {"b": [1]}}
    with Client(socket=sock, token=w.svc_token) as c:
        d = c.decide(w.alice_token, NS, {"test.runner"}, context=ctx, nonce=NONCE)
    before = d.to_dict()
    ctx["a"]["b"].append(2)
    d.received["context"]["a"]["b"].append(3)          # the received body is the caller's copy
    assert d.to_dict() == before


# ------------------------------------------------------------------ bound-decision verification in the client (I)

def _stub(handler, async_=False):
    import httpx2
    from grundwerk.client import AsyncClient, Client
    if async_:
        c = AsyncClient(token="gwt.svc.token", url="https://grundwerk.test")
        c._http = httpx2.AsyncClient(base_url="https://grundwerk.test", transport=httpx2.MockTransport(handler))
    else:
        c = Client(token="gwt.svc.token", url="https://grundwerk.test")
        c._http = httpx2.Client(base_url="https://grundwerk.test", transport=httpx2.MockTransport(handler))
    return c


def _answer(world, **change):
    d = world.check(world.alice_token, NS, ["test.runner"], context=CTX, nonce=NONCE).to_dict()
    body = {**d, **change}
    if change and "decision_hash" not in change:
        b = {k: v for k, v in body.items() if k != "decision_hash"}
        body["decision_hash"] = _v4(b)                 # a consistent hash over the changed body
    return body


def _cases(world):
    good = _answer(world)
    base = {k: v for k, v in good.items() if k != "decision_hash"}
    v3 = {**{k: v for k, v in base.items() if k not in ("context", "nonce")}}
    v3["decision_hash"] = hashing.decision_hash(v3, "v3")
    no_nonce = {k: v for k, v in base.items() if k != "nonce"}
    no_nonce["decision_hash"] = _v4(no_nonce)
    return {"forged hash": {**good, "decision_hash": "grundwerk:decision:v4:sha256:" + "0" * 64},
            "v3 answer": v3,
            "changed context": _answer(world, context={**CTX, "attempt": 3}),
            "changed nonce": _answer(world, nonce="B" * 22),
            "missing field": no_nonce,
            "no hash": {k: v for k, v in good.items() if k != "decision_hash"}}


@pytest.mark.parametrize("async_", [False, True])
@pytest.mark.parametrize("status", [200, 503, 401, 403])
def test_defect_the_client_accepts_only_a_bound_answer(world, async_, status):
    import httpx2
    ClientNotAuthorized = NotAuthorized
    cases = _cases(world)
    # valid evidence is a decision whose outcome belongs to the status (0.1.7, OUT-F3)
    valid = {200: {}, 401: {"outcome": "unauthenticated", "principal": None}, 403: {"outcome": "denied"},
             503: {"outcome": "unavailable"}}[status]
    for name, body in list(cases.items()) + [("valid", _answer(world, **valid))]:
        payload = body if status == 200 else {"error": "refused", "decision": body}

        def handler(request, payload=payload):
            return httpx2.Response(status, json=payload)
        c = _stub(handler, async_)
        try:
            if async_:
                result = asyncio.run(c.decide(world.alice_token, NS, {"test.runner"}, context=CTX, nonce=NONCE))
            else:
                result = c.decide(world.alice_token, NS, {"test.runner"}, context=CTX, nonce=NONCE)
            raised = None
        except (Unavailable, ClientNotAuthorized, NotAuthorized) as e:
            raised = e
        valid = name == "valid"
        if status == 200:
            if valid:
                assert raised is None and hashing.verify_decision(result.received)
            else:
                assert isinstance(raised, Unavailable), (name, raised)
            continue
        expected = Unavailable if status == 503 else (ClientNotAuthorized, NotAuthorized)
        assert isinstance(raised, expected), (name, status, raised)
        ev = raised.decision
        if valid:
            assert ev is not None and ev.decision_hash == body["decision_hash"] and ev.received == body
        else:                                           # never attached as if valid
            assert ev is None or (ev.decision_hash is None and ev.received is None
                                  and ev.reason.startswith("evidence rejected")), (name, status, ev)


def test_kept_an_unbound_request_behaves_as_before(world):
    import httpx2
    body = {"outcome": "allowed", "reason": "granted", "scope": {"namespace": "ns-a"}, "roles_asked": ["test.runner"],
            "principal": {"authority_id": "aut_1", "id": "hum_1", "kind": "human"},
            "store": {"authority_id": "aut_1", "store_id": "sto_1", "generation": "gen_1", "revision": 3},
            "matched_grants": ["grt_1"], "matched_roles": ["test.runner"],
            "decision_hash": "sha256:" + "0" * 64}
    c = _stub(lambda r: httpx2.Response(200, json=body))
    d = c.decide("gwt.x.y", NS, {"test.runner"})
    assert d.allowed and d.received == body


# ------------------------------------------------------------------ nothing stored, nothing logged (E)

def _everything(client):
    """Every key of the test Redis database with its value, read by type (not DUMP: compressed)."""
    out = {}
    for k in client.scan_iter("*"):
        t = client.type(k).decode()
        out[k] = (t, client.hgetall(k) if t == "hash" else sorted(client.smembers(k)) if t == "set"
                  else client.lrange(k, 0, -1) if t == "list" else client.zrange(k, 0, -1, withscores=True)
                  if t == "zset" else client.get(k) if t == "string" else None)
    return out


def test_defect_decisions_context_and_nonce_are_neither_stored_nor_logged(api, client, caplog, capfd):
    import logging
    caplog.set_level(logging.DEBUG)
    w = api.world
    keys_before = _everything(client)
    rev = w.store.run(lambda t: t.base_revision)
    assert api(_req(w, context=CTX, nonce=NONCE)).status_code == 200                       # allowed
    assert api({**_req(w, context=CTX, nonce=NONCE), "scope": {"namespace": "ns-b"}}).status_code == 200  # denied
    assert api(_req(w, context=CTX, nonce=NONCE), token=w.alice_token).status_code == 403  # refused requester
    assert api(_req(w, context={**CTX, "f": 0.5}, nonce=NONCE)).status_code in (400, 422)  # invalid
    assert api(raw='{"credential": "x", "context": {"m": "%s"}, "nonce": "%s"' % (MARK, NONCE)).status_code == 400
    w.check(w.alice_token, NS, ["test.runner"], context=CTX, nonce=NONCE)
    assert w.store.run(lambda t: t.base_revision) == rev                                   # no write
    keys_after = _everything(client)
    assert keys_after == keys_before
    flat = repr(keys_after).encode()
    assert MARK.encode() not in flat and NONCE.encode() not in flat
    out, err = capfd.readouterr()
    for text in (caplog.text, out, err):
        assert MARK not in text and NONCE not in text


# ------------------------------------------------------------------ vectors (GW-C5; A, J)

V4_PATH = os.path.join(os.path.dirname(__file__), "vectors", "decision-hash-v4.json")


def _v4_vectors():
    with open(V4_PATH, encoding="utf-8") as f:
        return json.load(f)


def test_kept_the_v4_vector_file_covers_what_the_criteria_name():
    data = _v4_vectors()
    names = {v["name"] for v in data["vectors"]}
    for needed in ("depth 4, objects", "depth 4, arrays", "depth 4, mixed", "null context and nonce",
                   "4096 canonical bytes", "integer boundaries", "negative zero integer literal", "allowed, an operation's context",
                   "denied", "unauthenticated", "unavailable", "requester refusal"):
        assert needed in names, needed
    bad = {b["name"] for b in data["invalid"]}
    for needed in ("depth 5, objects", "depth 5, arrays", "depth 5, mixed", "float", "4097 canonical bytes", "lone surrogate"):
        assert needed in bad, needed


@pytest.mark.parametrize("v", _v4_vectors()["vectors"], ids=[v["name"] for v in _v4_vectors()["vectors"]])
def test_defect_v4_vectors(v):
    body = v["body"]
    assert hashing.decision_hash_version(body["decision_hash"]) == "v4"
    assert hashing.decision_hash(body, "v4") == v["decision_hash"] == _v4(body)
    assert hashing.decision_canonical(body, "v4").decode("utf-8") == v["canonical_utf8"]
    assert hashing.verify_decision(body)
    assert hashing.verify_decision(hashing.strict_loads(json.dumps(body, ensure_ascii=True).encode()))
    if "context_source_json" in v:                     # -0 read as an integer literal is 0
        assert canon(hashing.strict_loads(v["context_source_json"].encode())) == canon(body["context"])


@pytest.mark.parametrize("bad", _v4_vectors()["invalid"], ids=[b["name"] for b in _v4_vectors()["invalid"]])
def test_defect_invalid_v4_vectors_do_not_verify_and_break_their_rule(bad):
    import base64
    body = hashing.strict_loads(base64.b64decode(bad["json_base64"]))
    assert hashing.decision_hash_version(body["decision_hash"]) == "v4"   # a v4 decision - invalid by its rule
    assert not hashing.verify_decision(body)
    if bad["rule"] == "field missing":
        assert "context" not in body or "nonce" not in body
    elif bad["rule"].startswith("nonce"):
        with pytest.raises(ValueError):
            hashing.check_nonce(body["nonce"])
    else:
        with pytest.raises(ValueError):
            hashing.check_context(body["context"])
    with pytest.raises(ValueError):
        hashing.decision_hash(body, "v4")


def test_kept_the_v4_vectors_agree_with_the_rfc_authors_javascript():
    """The valid v4 vectors under the vendored canonicalize in Node (required in CI) - no grundwerk code
    involved, so it holds on any version."""
    import subprocess
    node = shutil.which("node")
    version = subprocess.run([node, "--version"], capture_output=True, text=True).stdout if node else ""
    if not node or int(version.lstrip("v").split(".")[0] or 0) < 20:
        pytest.skip("cross-language check: needs Node 20+")
    script = os.path.join(os.path.dirname(__file__), "js", "check_vectors.mjs")
    r = subprocess.run([node, script, V4_PATH], capture_output=True, text=True, timeout=60)
    result = json.loads(r.stdout.strip().splitlines()[-1])
    assert r.returncode == 0 and not result["failures"], result
    assert result["checked"] == len(_v4_vectors()["vectors"]) and result["refused"] == 1
    data = _v4_vectors()                                # and it is a real check
    data["vectors"][0]["canonical_utf8"] = data["vectors"][0]["canonical_utf8"].replace("task.attempt", "task.attemps")
    d = tempfile.mkdtemp(prefix="gw-v4-")
    try:
        tmp = os.path.join(d, "v.json")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        bad = subprocess.run([node, script, tmp], capture_output=True, text=True, timeout=60)
        assert bad.returncode == 1 and json.loads(bad.stdout.strip().splitlines()[-1])["failures"]
    finally:
        shutil.rmtree(d, ignore_errors=True)


def test_defect_the_running_service_logs_no_context_or_nonce(served, caplog, capfd):
    """Through uvicorn on the unix socket (the service's own server, access log off): allowed, denied,
    refused requester, invalid context, malformed body - nothing of the context or nonce in any log
    record or on stdout/stderr."""
    import logging
    import httpx2
    from grundwerk.client import Client
    caplog.set_level(logging.DEBUG)
    sock, w = served
    with Client(socket=sock, token=w.svc_token) as c:
        c.decide(w.alice_token, NS, {"test.runner"}, context=CTX, nonce=NONCE)
        c.decide(w.alice_token, Scope(namespace="ns-b"), {"test.runner"}, context=CTX, nonce=NONCE)
    with Client(socket=sock, token=w.alice_token) as nosy:
        with pytest.raises(NotAuthorized):
            nosy.decide(w.alice_token, NS, {"test.runner"}, context=CTX, nonce=NONCE)
    raw = httpx2.Client(transport=httpx2.HTTPTransport(uds=sock), base_url="http://grundwerk")
    h = {"Authorization": f"Bearer {w.svc_token}"}
    assert raw.post("/v1/decisions", headers=h, json={**_req(w, nonce=NONCE), "context": {"m": MARK, "f": 0.5}}
                    ).status_code in (400, 422)
    assert raw.post("/v1/decisions", headers=h, content=b'{"context": {"m": "%s"}, "nonce": "%s"'
                    % (MARK.encode(), NONCE.encode())).status_code == 400
    raw.close()
    out, err = capfd.readouterr()
    for text in (caplog.text, out, err):
        assert MARK not in text and NONCE not in text


# ------------------------------------------------------------------ against 0.1.4 (GW-C8)

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="module")
def v014(tmp_path_factory):
    """grundwerk 0.1.4's source, from the repository's tag v0.1.4 (CI checks out with tags)."""
    import subprocess
    if not os.path.isdir(os.path.join(REPO, ".git")):
        pytest.skip("compatibility with 0.1.4: needs the git repository (tag v0.1.4)")
    d = tmp_path_factory.mktemp("v014")
    archive = subprocess.run(["git", "-C", REPO, "archive", "v0.1.4", "src/grundwerk"], capture_output=True)
    if archive.returncode:
        pytest.skip(f"compatibility with 0.1.4: no tag v0.1.4 ({archive.stderr.decode()[:80]})")
    subprocess.run(["tar", "-x", "-C", str(d)], input=archive.stdout, check=True)
    src = str(d / "src")
    out = subprocess.run([sys_executable(), "-c", "import grundwerk; print(grundwerk.__version__)"],
                         env={**os.environ, "PYTHONPATH": src}, capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "0.1.4"
    return src


def sys_executable():
    import sys
    return sys.executable


def test_compat_a_0_1_4_client_reads_0_1_5_decisions_and_cannot_verify_them(served, v014):
    import subprocess
    sock, w = served
    script = ("import json, sys\n"
              "from grundwerk.client import Client\nfrom grundwerk import hashing\n"
              "with Client(socket=sys.argv[1], token=sys.argv[2]) as c:\n"
              "    d = c.decide(sys.argv[3], {'namespace': 'ns-a'}, {'test.runner'})\n"
              "print(json.dumps({'allowed': d.allowed, 'verifies': hashing.verify_decision(d.received),\n"
              "                  'hash': d.received['decision_hash'], 'fields': sorted(d.received)}))\n")
    r = subprocess.run([sys_executable(), "-c", script, sock, w.svc_token, w.alice_token],
                       env={**os.environ, "PYTHONPATH": v014}, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-500:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["allowed"] is True and out["verifies"] is False                 # v4 is unknown to 0.1.4
    assert out["hash"].startswith("grundwerk:decision:v4:sha256:") and {"context", "nonce"} <= set(out["fields"])


def test_compat_a_0_1_5_client_refuses_a_bound_request_to_a_0_1_4_server(v014, client):
    import subprocess
    import time
    from grundwerk.client import Client
    from conftest import REDIS_URL
    d = tempfile.mkdtemp(prefix="gw-")
    sock = os.path.join(d, "api.sock")
    script = ("import json, sys, time\n"
              "import redis\n"
              "from grundwerk import Authority, Policy, RedisStore, Scope, ids\n"
              "from grundwerk.service import _start_api\n"
              "pol = Policy(domain='test', administers={'test.admin': {'test.admin', 'test.runner'}},\n"
              "             bootstrap_role='test.admin', version='test-roles/1')\n"
              "aid = ids.new_id('authority')\n"
              "a = Authority(RedisStore(redis.Redis.from_url(sys.argv[2]), aid, create=True), pol)\n"
              "admin_id, admin = a.bootstrap('root')\n"
              "svc = a.create_principal(admin, 'service', 'gleitzeit')\n"
              "a.grant(admin, svc, 'grundwerk.decide.test', Scope())\n"
              "alice = a.create_principal(admin, 'human', 'alice')\n"
              "a.grant(admin, alice, 'test.runner', Scope())\n"
              "svc_token = a.issue_credential(admin, svc)[1]\n"
              "alice_token = a.issue_credential(admin, alice)[1]\n"
              "_start_api(a, sys.argv[1])\n"
              "print(json.dumps({'aid': aid, 'svc': svc_token, 'alice': alice_token}), flush=True)\n"
              "sys.stdin.read()\n")
    p = subprocess.Popen([sys_executable(), "-c", script, sock, REDIS_URL], env={**os.environ, "PYTHONPATH": v014},
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    aid = None
    try:
        line = p.stdout.readline()
        assert line, p.stderr.read()[-500:]
        info = json.loads(line)
        aid = info["aid"]
        deadline = time.monotonic() + 10
        while not os.path.exists(sock) and time.monotonic() < deadline:
            time.sleep(0.05)
        with Client(socket=sock, token=info["svc"]) as c:
            plain = c.decide(info["alice"], Scope(), {"test.runner"})           # unbound: works as before
            assert plain.allowed and plain.decision_hash.startswith("grundwerk:decision:v3:sha256:")
            assert hashing.verify_decision(plain.received)
            with pytest.raises(Unavailable):
                c.decide(info["alice"], Scope(), {"test.runner"}, context=CTX, nonce=NONCE)
            with pytest.raises(Unavailable):
                c.decide(info["alice"], Scope(), {"test.runner"}, nonce=NONCE)
    finally:
        p.stdin.close()
        p.terminate()
        p.wait(10)
        shutil.rmtree(d, ignore_errors=True)
        if aid:
            for k in client.scan_iter("{gw:" + aid + "}*"):
                client.delete(k)


# ------------------------------------------------------------------ remediation of 9bd3f58 (F1, F2, F3)

MIB = 1024 * 1024
HOSTILE = {                                            # each 1 MiB, within the body limit
    "only quotes": b'"' * MIB,
    "only backslashes": b"\\" * MIB,
    "alternating backslash quote": b'\\"' * (MIB // 2),
    "escaped quotes, never closed (the auditor's F1)": b'{"a": "' + b'\\"' * ((MIB - 7) // 2),
    "quote backslash pairs": b'"\\' * (MIB // 2),
    "a string never closed": b'{"a": "' + b"x" * (MIB - 7),
    "bytes that are not UTF-8": bytes(range(128, 256)) * (MIB // 128),
    "balanced brackets, shallow": b"[]" * (MIB // 2),
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_defect_the_nesting_scan_is_linear_for_any_bytes(name):
    """F1: one pass, each byte once (structural, no clock), and 1 MiB in well under a second."""
    import time
    from grundwerk.server import MAX_REQUEST_NESTING, _scan_nesting
    raw = HOSTILE[name]
    start = time.perf_counter()
    within, examined = _scan_nesting(raw, MAX_REQUEST_NESTING)
    elapsed = time.perf_counter() - start
    assert within and examined == len(raw)
    assert elapsed < 1.0, elapsed


def test_defect_the_nesting_scan_stops_at_the_limit():
    from grundwerk.server import _scan_nesting
    assert _scan_nesting(b"[" * MIB, 8) == (False, 9)
    assert _scan_nesting(b'{"a": "[[[[[[[[[[[[" , "b": [[[]]]}', 4) == (True, 35)    # brackets in a string do not count
    assert _scan_nesting(b'{"a": "\\\\", "b": [[[[]]]]}', 4)[0] is False      # an escaped backslash ends no string
    assert _scan_nesting(b'{"a": "\\"[[[[[[[[[["}', 2)[0] is True               # an escaped quote does not end it


@pytest.mark.parametrize("name", ["escaped quotes, never closed (the auditor's F1)", "only backslashes",
                                  "a string never closed"])
def test_defect_a_hostile_body_is_refused_quickly_before_authentication(api, name):
    import time
    start = time.perf_counter()
    r = api(raw=HOSTILE[name][: MIB - 64], token="not-a-real-token")
    assert r.status_code in (400, 401, 413) and time.perf_counter() - start < 5.0


def test_defect_hostile_requests_do_not_monopolize_the_service(served):
    """F1 at the HTTP level, through the service's uvicorn: while hostile bodies are processed, a
    concurrent /v1/health is answered promptly."""
    import threading
    import time
    import httpx2
    sock, w = served
    body = HOSTILE["escaped quotes, never closed (the auditor's F1)"][: MIB - 64]
    done = []

    def hostile():
        with httpx2.Client(transport=httpx2.HTTPTransport(uds=sock), base_url="http://grundwerk", timeout=120) as c:
            done.append(c.post("/v1/decisions", content=body,
                               headers={"Authorization": "Bearer not-a-real-token"}).status_code)
    threads = [threading.Thread(target=hostile) for _ in range(4)]
    for t in threads:
        t.start()
    time.sleep(0.05)
    with httpx2.Client(transport=httpx2.HTTPTransport(uds=sock), base_url="http://grundwerk", timeout=10) as c:
        for _ in range(5):
            start = time.perf_counter()
            assert c.get("/v1/health").status_code == 200
            assert time.perf_counter() - start < 1.0
    for t in threads:
        t.join(60)
    assert len(done) == 4 and all(s in (400, 401, 413) for s in done), done


def test_defect_a_422_names_no_field_the_caller_chose(api):
    """F3: unknown top-level fields are counted, not named."""
    w = api.world
    r = api({**_req(w), MARK: 1, "x" + MARK: 2, "roles": "not-a-list"})
    assert r.status_code == 422 and MARK not in r.text and "unknown field" in r.text and "roles" in r.text


def _malformed(world):
    """Correctly hashed v4 bodies carrying the asked context and nonce, but not decisions (F2)."""
    good = _answer(world)
    base = {k: v for k, v in good.items() if k != "decision_hash"}
    cases = {"only context, nonce and hash (the auditor's F2)": {"context": CTX, "nonce": NONCE},
             "outcome not one of the four": {**base, "outcome": "maybe"},
             "outcome of the wrong type": {**base, "outcome": 1},
             "scope not an object": {**base, "scope": ["ns-a"]},
             "roles_asked a string": {**base, "roles_asked": "test.runner"},
             "reason missing": {k: v for k, v in base.items() if k != "reason"},
             "at a string": {**base, "at": "now"},
             "principal a list": {**base, "principal": ["x"]},
             "store a string": {**base, "store": "s"},
             "matched_grants with a number": {**base, "matched_grants": [1]}}
    return {name: {**body, "decision_hash": _v4(body)} for name, body in cases.items()}


@pytest.mark.parametrize("async_", [False, True])
@pytest.mark.parametrize("status", [200, 503, 401, 403])
def test_defect_a_correctly_hashed_malformed_decision_fails_closed(world, async_, status):
    import httpx2
    for name, body in _malformed(world).items():
        assert hashing.verify_decision(body), name          # the hash alone does not make a decision
        payload = body if status == 200 else {"error": "refused", "decision": body}
        c = _stub(lambda r, payload=payload: httpx2.Response(status, json=payload), async_)
        try:
            if async_:
                asyncio.run(c.decide(world.alice_token, NS, {"test.runner"}, context=CTX, nonce=NONCE))
            else:
                c.decide(world.alice_token, NS, {"test.runner"}, context=CTX, nonce=NONCE)
            raised = None
        except Exception as e:  # noqa: BLE001 - the point: which exception, never an unexpected one
            raised = e
        if status == 200:
            assert isinstance(raised, Unavailable), (name, repr(raised))
        else:
            assert isinstance(raised, Unavailable if status == 503 else NotAuthorized), (name, repr(raised))
            ev = raised.decision
            assert ev is None or (ev.decision_hash is None and ev.received is None
                                  and ev.reason.startswith("evidence rejected")), (name, status, ev)


@pytest.mark.parametrize("status", [200, 401, 403, 503])
def test_defect_an_unbound_request_fails_closed_on_a_malformed_decision(world, status):
    import httpx2
    for name, body in _malformed(world).items():
        payload = body if status == 200 else {"error": "refused", "decision": body}
        c = _stub(lambda r, payload=payload: httpx2.Response(status, json=payload))
        with pytest.raises(Unavailable if status in (200, 503) else NotAuthorized) as e:
            c.decide(world.alice_token, NS, {"test.runner"})
        if status != 200:
            ev = e.value.decision
            assert ev is None or ev.reason.startswith("evidence rejected"), (name, ev)
