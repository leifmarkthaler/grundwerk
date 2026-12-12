"""0.1.7 - client and agent hardening after the outside review of 0.1.6 (OUT-F1..F3).

OUT-F1: every answer the clients or the node agent parse is bounded - at most max_response_bytes
        (16 MiB by default; the agent 1 MiB), nested at most 32 deep by a linear scan before any parser
        runs. Over either, or invalid: Unavailable (clients) or AgentError (agent; nothing written) -
        never RecursionError or another exception.
OUT-F2: what each outcome must carry - allowed: principal, store, matched grants and roles; denied:
        principal, store; unauthenticated: store, no principal; unavailable: nothing.
OUT-F3: a decision attached to an error belongs to its status - 401 unauthenticated, 403 denied,
        503 unavailable - or it is the "evidence rejected" placeholder (the exception keeps its type).

Naming as before: test_defect_* fail at v0.1.6 and pass here; test_kept_* pass on both."""
import asyncio
import copy
import json
import os

import httpx2
import pytest

from grundwerk import hashing
from grundwerk.authority import NotAuthorized
from grundwerk.client import AsyncClient, Client
from grundwerk.scope import Scope
from grundwerk.store import Unavailable

from test_nested_structure import FULL, KINDS, SYNTHETIC, ALL_VALID, _rehash, _vectors

STATUS_OUTCOME = {401: "unauthenticated", 403: "denied", 503: "unavailable"}
DEPTH = 100_000
DEEP = {
    "arrays": b"[" * DEPTH + b"]" * DEPTH,
    "objects": b'{"a":' * DEPTH + b"1" + b"}" * DEPTH,
    "mixed": b'{"a":[' * (DEPTH // 2) + b"1" + b"]}" * (DEPTH // 2),
    "decision field": (b'{"outcome":"allowed","reason":"granted","scope":{},"roles_asked":[],"context":'
                       + b'{"a":' * DEPTH + b"1" + b"}" * DEPTH + b"}"),
}


def _client(handler, kind, **kw):
    if kind == "async":
        c = AsyncClient(token="gwt.svc.token", url="https://grundwerk.test", **kw)
        c._http = httpx2.AsyncClient(base_url="https://grundwerk.test", transport=httpx2.MockTransport(handler))
    else:
        c = Client(token="gwt.svc.token", url="https://grundwerk.test", **kw)
        c._http = httpx2.Client(base_url="https://grundwerk.test", transport=httpx2.MockTransport(handler))
    return c


def _call(c, kind, method, *args, **kw):
    out = getattr(c, method)(*args, **kw)
    return asyncio.run(out) if kind == "async" else out


def _raw(status, content):
    return lambda request: httpx2.Response(status, content=content, headers={"content-type": "application/json"})


def _json_answer(status, body):
    return lambda request: httpx2.Response(status, json=body)


CALLS = {"decide": ("decide", ("cred", {"namespace": "ns-a"}, ["test.runner"])),
         "decide bound": ("decide", ("cred", {"namespace": "ns-a"}, ["test.runner"])),
         "whoami": ("whoami", ("cred",)), "principals": ("principals", ()), "export": ("export", ())}
BOUND = {"context": {"action": "x"}, "nonce": "N" * 22}


def _invoke(c, kind, call):
    method, args = CALLS[call]
    return _call(c, kind, method, *args, **(BOUND if call == "decide bound" else {}))


def _fails_closed(status, call, run):
    """A body that cannot be read is Unavailable whatever the status (GW-017-GPT-02) - nothing else."""
    expected = Unavailable
    try:
        run()
    except expected:
        return
    except Exception as e:                                          # RecursionError, TypeError, ...
        pytest.fail(f"{type(e).__name__} instead of {expected.__name__}: {str(e)[:120]}")
    pytest.fail(f"accepted ({call}, {status})")


# ------------------------------------------------------------------ OUT-F1: bounded parsing, clients

@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("status", (200, 401, 403, 503))
@pytest.mark.parametrize("call", list(CALLS))
@pytest.mark.parametrize("shape", list(DEEP))
def test_defect_deeply_nested_answers_fail_closed(shape, call, status, kind):
    c = _client(_raw(status, DEEP[shape]), kind)
    _fails_closed(status, call, lambda: _invoke(c, kind, call))


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("status", (200, 401, 403, 503))
@pytest.mark.parametrize("call", ["decide", "whoami", "export"])
@pytest.mark.parametrize("framing", ["content-length", "chunked"])
def test_defect_oversized_answers_fail_closed(framing, call, status, kind):
    """Over max_response_bytes, declared or streamed - reading stops once over the cap."""
    body = json.dumps({"error": "x", "pad": "y" * 4096}).encode()
    read = []

    def chunks():
        for i in range(0, len(body), 256):
            read.append(i)
            yield body[i:i + 256]

    async def achunks():
        for part in chunks():
            yield part

    def handler(request):
        if framing == "content-length":
            return httpx2.Response(status, content=body)
        return httpx2.Response(status, content=achunks() if kind == "async" else chunks())
    c = _client(handler, kind, max_response_bytes=1024)
    # an answer cut off at the cap was never read: Unavailable whatever its status
    with pytest.raises(Unavailable, match="larger than 1024 bytes"):
        _invoke(c, kind, call)
    if framing == "chunked":
        assert len(read) <= 1024 // 256 + 1, "kept reading past the cap"


@pytest.mark.parametrize("kind", KINDS)
def test_defect_the_default_cap_is_16_mib(kind):
    from grundwerk.client import DEFAULT_MAX_RESPONSE_BYTES, MAX_RESPONSE_NESTING
    assert DEFAULT_MAX_RESPONSE_BYTES == 16 * 1024 * 1024 and MAX_RESPONSE_NESTING == 32
    big = json.dumps([{"id": "x" * 1000}] * (17 * 1024)).encode()
    c = _client(_raw(200, big), kind)
    assert c.max_response_bytes == 16 * 1024 * 1024
    with pytest.raises(Unavailable, match="larger than"):
        _call(c, kind, "principals")
    ok = json.dumps([{"id": "x" * 1000}] * (15 * 1024)).encode()
    assert len(_call(_client(_raw(200, ok), kind), kind, "principals")) == 15 * 1024


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "16"])
def test_defect_max_response_bytes_must_be_a_positive_integer(value):
    with pytest.raises(ValueError):
        Client(token="t", url="https://grundwerk.test", max_response_bytes=value)


@pytest.mark.parametrize("kind", KINDS)
def test_defect_nesting_at_and_beyond_the_limit(kind):
    """32 levels parse; 33 do not - before any parser runs."""
    def nested(depth):
        return b"[" * depth + b"]" * depth
    assert _call(_client(_raw(200, nested(32)), kind), kind, "principals") is not None
    with pytest.raises(Unavailable, match="nested deeper than 32"):
        _call(_client(_raw(200, nested(33)), kind), kind, "principals")


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("status", (200, 401, 403, 503))
@pytest.mark.parametrize("content", [b"{not json", b'{"a": 1, "a": 2}', b"[NaN]", b"\xff\xfe", b'{"x": 1e400}'])
def test_invalid_json_fails_closed(content, status, kind):
    c = _client(_raw(status, content), kind)
    _fails_closed(status, "decide", lambda: _invoke(c, kind, "decide"))


# ------------------------------------------------------------------ OUT-F1: the node agent

def _agent(tmp_path, monkeypatch, handler):
    from grundwerk import agent as agent_mod
    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps({"format": "grundwerk-enrollment/1", "ca_pem": "-----", "url": "https://c.test",
                                  "code": "code"}))
    monkeypatch.setattr(agent_mod, "_client", lambda url, ca, token=None: httpx2.Client(
        base_url=url, transport=httpx2.MockTransport(handler)))
    a = agent_mod.Agent(str(tmp_path / "node"))
    return a, lambda: a.enroll(str(bundle), "h200")


def _big_enroll_answer():
    return json.dumps({"node": "nod_1", "authority_id": "aut_1", "token": "t", "pad": "y" * (1024 * 1024)}).encode()


_AGENT_DEFECTS = [(shape, status) for shape in ("arrays", "objects", "mixed") for status in (201, 400, 401, 503)]
_AGENT_DEFECTS += [("over 1 MiB", 201)]
# refused already by 0.1.6 (invalid JSON at any status; any error status) - kept, not defects
_AGENT_KEPT = [("invalid", status) for status in (201, 400, 401, 503)]
_AGENT_KEPT += [("over 1 MiB", status) for status in (400, 401, 503)]


def _agent_content(shape):
    return {"invalid": b"{not json", "over 1 MiB": None}.get(shape, DEEP.get(shape)) or _big_enroll_answer()


@pytest.mark.parametrize("shape,status", _AGENT_DEFECTS, ids=[f"{a} {b}" for a, b in _AGENT_DEFECTS])
def test_defect_agent_bounded_answers_write_nothing(tmp_path, monkeypatch, shape, status):
    _agent_refuses(tmp_path, monkeypatch, _agent_content(shape), status)


@pytest.mark.parametrize("shape,status", _AGENT_KEPT, ids=[f"{a} {b}" for a, b in _AGENT_KEPT])
def test_kept_agent_refuses_invalid_and_oversized_error_answers(tmp_path, monkeypatch, shape, status):
    _agent_refuses(tmp_path, monkeypatch, _agent_content(shape), status)


def _agent_refuses(tmp_path, monkeypatch, content, status):
    from grundwerk.agent import AgentError
    a, enroll = _agent(tmp_path, monkeypatch, _raw(status, content))
    try:
        enroll()
    except AgentError:
        pass
    except Exception as e:
        pytest.fail(f"{type(e).__name__} instead of AgentError")
    else:
        pytest.fail("accepted")
    assert not os.path.exists(a._path("token")) and not os.path.exists(a._path("node.json"))


def test_kept_agent_small_answer_still_enrolls(tmp_path, monkeypatch):
    a, enroll = _agent(tmp_path, monkeypatch, _json_answer(201, {"node": "nod_1", "authority_id": "aut_1",
                                                                  "token": "tok"}))
    assert enroll() == {"node": "nod_1", "authority_id": "aut_1"} and a.token() == "tok"


# ------------------------------------------------------------------ OUT-F2: what each outcome carries

V4 = {v["name"]: v["body"] for v in _vectors("v4")}
BY_OUTCOME = {"allowed": V4["allowed, an operation's context"], "denied": V4["denied"],
              "unauthenticated": V4["unauthenticated"], "unavailable": V4["unavailable"]}
MISSING = object()


def _with(body, field, value):
    b = copy.deepcopy(body)
    if value is MISSING:
        b.pop(field, None)
    else:
        b[field] = value
    return _rehash(b)


_REQUIRED = [("allowed", f, n, v) for f in ("principal", "store") for n, v in (("missing", MISSING), ("null", None))]
_REQUIRED += [("allowed", f, n, v) for f in ("matched_grants", "matched_roles")
              for n, v in (("missing", MISSING), ("empty", []))]
_REQUIRED += [("denied", f, n, v) for f in ("principal", "store") for n, v in (("missing", MISSING), ("null", None))]
_REQUIRED += [("unauthenticated", "store", n, v) for n, v in (("missing", MISSING), ("null", None))]
_REQUIRED += [("unauthenticated", "principal", "present", FULL["principal"])]


def _status_for(outcome):
    return {v: k for k, v in STATUS_OUTCOME.items()}.get(outcome)


# as an answer (200), and as evidence under the status the outcome belongs to - an allowed decision
# has none (an allowed decision as evidence is OUT-F3, below)
_REQUIRED_CASES = [(*r, ev) for r in _REQUIRED for ev in (False, True) if not (ev and r[0] == "allowed")]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("outcome,field,how,value,as_evidence", _REQUIRED_CASES,
                         ids=[f"{o} {f} {h}{' evidence' if e else ''}" for o, f, h, _, e in _REQUIRED_CASES])
def test_defect_each_outcome_carries_its_fields(outcome, field, how, value, as_evidence, kind):
    body = _with(BY_OUTCOME[outcome], field, value)
    assert hashing.verify_decision(body)                       # correctly hashed - hashes are not signatures
    status = _status_for(outcome) if as_evidence else 200
    c = _client(_json_answer(status, body if status == 200 else {"error": "x", "decision": body}), kind)
    if status == 200:
        with pytest.raises(Unavailable) as caught:
            _call(c, kind, "decide", "cred", body["scope"], body["roles_asked"])
        assert type(caught.value).__name__ != "RollbackDetected"
    else:
        with pytest.raises(NotAuthorized if status in (401, 403) else Unavailable) as caught:
            _call(c, kind, "decide", "cred", body["scope"], body["roles_asked"])
        ev = caught.value.decision
        assert ev.reason.startswith("evidence rejected") and ev.decision_hash is None and ev.received is None


@pytest.mark.parametrize("kind", KINDS)
def test_defect_an_allowed_decision_without_a_store_never_skips_tracking(kind):
    good = _with(BY_OUTCOME["allowed"], "store", {**BY_OUTCOME["allowed"]["store"], "revision": 50})
    no_store = _with(BY_OUTCOME["allowed"], "store", None)
    answers = iter([good, no_store])
    c = _client(lambda r: httpx2.Response(200, json=next(answers)), kind)
    _call(c, kind, "decide", "cred", good["scope"], good["roles_asked"])
    before = dict(c._seen)
    with pytest.raises(Unavailable):
        _call(c, kind, "decide", "cred", good["scope"], good["roles_asked"])
    assert c._seen == before


SYNTH = [(n, b) for n, b in ALL_VALID if n in SYNTHETIC]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("name,body", SYNTH, ids=[n for n, _ in SYNTH])
def test_defect_synthetic_vectors_refused_by_the_client_still_verify(name, body, kind):
    """Hash examples no server emitted (an allowed decision without principal or store, unauthenticated
    ones without a store identity): hashing is unchanged - they verify - but no client accepts them."""
    assert len(SYNTH) == 3 and hashing.verify_decision(body)
    with pytest.raises(Unavailable, match="without"):
        _call(_client(_json_answer(200, body), kind), kind, "decide", "cred", body["scope"], body["roles_asked"])


@pytest.mark.parametrize("kind", KINDS)
def test_kept_a_200_unavailable_decision_is_accepted(kind):
    """The server sends an unavailable decision as 503; a 200 carrying one stays accepted - it fails
    closed anyway (documented)."""
    body = BY_OUTCOME["unavailable"]
    d = _call(_client(_json_answer(200, body), kind), kind, "decide", "cred", body["scope"], body["roles_asked"])
    assert d.outcome == "unavailable" and not d.allowed


# ------------------------------------------------------------------ OUT-F3: evidence agrees with the status

_MISMATCH = [(s, o) for s in STATUS_OUTCOME for o in BY_OUTCOME if o != STATUS_OUTCOME[s]]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("bound", [False, True])
@pytest.mark.parametrize("status,outcome", _MISMATCH, ids=[f"{s} {o}" for s, o in _MISMATCH])
def test_defect_evidence_must_belong_to_its_status(status, outcome, bound, kind):
    body = BY_OUTCOME[outcome]
    c = _client(_json_answer(status, {"error": "x", "decision": body}), kind)
    expected = NotAuthorized if status in (401, 403) else Unavailable
    with pytest.raises(expected) as caught:
        _call(c, kind, "decide", "cred", body["scope"], body["roles_asked"],
              **({"context": body["context"], "nonce": body["nonce"]} if bound else {}))
    ev = caught.value.decision
    assert type(caught.value) is expected or isinstance(caught.value, expected)
    assert ev.outcome == STATUS_OUTCOME[status] and ev.reason.startswith("evidence rejected")
    assert ev.decision_hash is None and ev.received is None and ev.principal is None


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("status", list(STATUS_OUTCOME))
def test_kept_evidence_that_belongs_to_its_status_is_kept(status, kind):
    body = BY_OUTCOME[STATUS_OUTCOME[status]]
    c = _client(_json_answer(status, {"error": "x", "decision": body}), kind)
    with pytest.raises(NotAuthorized if status in (401, 403) else Unavailable) as caught:
        _call(c, kind, "decide", "cred", body["scope"], body["roles_asked"])
    assert caught.value.decision.decision_hash == body["decision_hash"]


# ------------------------------------------------------------------ real answers of a live server

@pytest.fixture
def live(auth):
    """A served authority (in process) - its real answers recorded, then replayed to both clients."""
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from grundwerk.server import create_app
    svc = auth.create_principal(auth.admin, "service", "gleitzeit")
    auth.grant(auth.admin, svc, "grundwerk.decide.test", Scope())
    _, svc_token = auth.issue_credential(auth.admin, svc)
    alice = auth.create_principal(auth.admin, "human", "alice", "ns-a")
    auth.grant(auth.admin, alice, "test.runner", Scope(namespace="ns-a"))
    _, alice_token = auth.issue_credential(auth.admin, alice)
    http = TestClient(create_app(auth), raise_server_exceptions=False)

    def ask(token, method, path, body=None):
        r = http.request(method, path, headers={"Authorization": f"Bearer {token}"}, json=body)
        return r.status_code, r.content
    ask.auth, ask.svc, ask.alice = auth, svc_token, alice_token
    return ask


def _decision_cases(live):
    ns = {"namespace": "ns-a"}
    cases = {
        "allowed": (live.svc, {"credential": live.alice, "scope": ns, "roles": ["test.runner"]}),
        "denied, no grant": (live.svc, {"credential": live.alice, "scope": ns, "roles": ["test.viewer"]}),
        "denied, other namespace": (live.svc, {"credential": live.alice, "scope": {"namespace": "ns-b"},
                                               "roles": ["test.runner"]}),
        "unauthenticated subject": (live.svc, {"credential": "gwt.nobody.x", "scope": ns, "roles": ["test.runner"]}),
        "requester refused (403)": (live.alice, {"credential": live.alice, "scope": ns, "roles": ["test.runner"]}),
        "requester unauthenticated (401)": ("gwt.nobody.x", {"credential": live.alice, "scope": ns,
                                                             "roles": ["test.runner"]}),
    }
    out = []
    for name, (token, req) in cases.items():
        for bound in (False, True):
            body = {**req, **(BOUND if bound else {})}
            status, content = live(token, "POST", "/v1/decisions", body)
            out.append((f"{name}{' bound' if bound else ''}", status, content, req, bound))
    return out


@pytest.mark.parametrize("kind", KINDS)
def test_kept_every_real_decision_of_a_live_server_is_accepted(live, kind):
    """Each decision the server emits, at the status it emits it, is accepted - as an answer, or as
    evidence kept with its hash."""
    seen = set()
    for name, status, content, req, bound in _decision_cases(live):
        body = json.loads(content)
        d = body if status == 200 else body["decision"]
        seen.add((status, d["outcome"]))
        c = _client(lambda r, s=status, b=content: httpx2.Response(s, content=b), kind)
        args = ("cred", req["scope"], req["roles"])
        kw = BOUND if bound else {}
        if status == 200:
            assert _call(c, kind, "decide", *args, **kw).decision_hash == d["decision_hash"], name
        else:
            with pytest.raises(NotAuthorized) as caught:
                _call(c, kind, "decide", *args, **kw)
            assert caught.value.decision.decision_hash == d["decision_hash"], name
    assert seen == {(200, "allowed"), (200, "denied"), (200, "unauthenticated"), (401, "unauthenticated"),
                    (403, "denied")}


@pytest.mark.parametrize("kind", KINDS)
def test_kept_an_administrative_refusal_is_kept_as_evidence(live, kind):
    status, content = live(live.alice, "GET", "/v1/export")
    assert status == 403
    c = _client(lambda r: httpx2.Response(status, content=content), kind)
    with pytest.raises(NotAuthorized) as caught:
        _call(c, kind, "export")
    assert caught.value.decision.decision_hash == json.loads(content)["decision"]["decision_hash"]


def test_real_export_and_log_of_a_populated_authority_pass_both_limits(live):
    """A populated authority's real export and log - their size against 16 MiB, their nesting against
    32 - and both clients read them back unchanged."""
    from grundwerk.client import DEFAULT_MAX_RESPONSE_BYTES, MAX_RESPONSE_NESTING
    a = live.auth
    for i in range(60):
        ns = f"ns-{i % 6}"
        pid = a.create_principal(a.admin, "human", f"person {i}", ns)
        a.grant(a.admin, pid, "test.runner", Scope(namespace=ns))
        if i % 3 == 0:
            a.issue_credential(a.admin, pid)
        if i % 10 == 0:
            gid = a.create_group(a.admin, f"group {i}", ns)
            a.add_member(a.admin, gid, pid)
            a.grant(a.admin, gid, "test.viewer", Scope(namespace=ns))
    for path in ("/v1/export", "/v1/log?since_revision=0"):
        status, content = live(a.admin, "GET", path)
        assert status == 200 and len(content) > 10_000, path
        assert len(content) < DEFAULT_MAX_RESPONSE_BYTES
        within, _ = hashing.scan_nesting(content, MAX_RESPONSE_NESTING)
        assert within, path
        depth = max(_depth(json.loads(content)), 0)
        assert depth <= 8, (path, depth)                        # far below the limit
        for kind in KINDS:
            c = _client(lambda r, b=content: httpx2.Response(200, content=b), kind)
            got = _call(c, kind, "export" if "export" in path else "log")
            assert got == json.loads(content)


def _depth(v):
    if isinstance(v, dict):
        return 1 + max((_depth(x) for x in v.values()), default=0)
    if isinstance(v, list):
        return 1 + max((_depth(x) for x in v), default=0)
    return 0


# ------------------------------------------------------------------ remediation (GW-017-GPT-01, -02)

def _rotation(tmp_path, monkeypatch, answers):
    """A node with a current token and a pending one; the controller answers `answers` in order."""
    from grundwerk import agent as agent_mod
    (tmp_path / "node.json").write_text(json.dumps({"url": "https://c.test", "node": "nod_1"}))
    (tmp_path / "token").write_text("current")
    (tmp_path / "token.new").write_text("pending")
    calls = []

    def handler(request):
        calls.append(request.url.path)
        return answers[len(calls) - 1]
    monkeypatch.setattr(agent_mod, "_client", lambda url, ca, token=None: httpx2.Client(
        base_url=url, transport=httpx2.MockTransport(handler)))
    return agent_mod.Agent(str(tmp_path)), calls


def test_kept_a_well_formed_expiry_401_then_a_failing_rotation(tmp_path, monkeypatch):
    """The designed recovery, a control: a readable 401 deletes the pending token and starts over; the
    new rotation's 503 is an AgentError - the active token unchanged."""
    from grundwerk.agent import AgentError
    node, calls = _rotation(tmp_path, monkeypatch, [httpx2.Response(401, json={"error": "expired"}),
                                                    httpx2.Response(503, json={"error": "down"})])
    with pytest.raises(AgentError):
        node.rotate()
    assert calls == ["/v1/nodes/self/rotate/confirm", "/v1/nodes/self/rotate"]
    assert (tmp_path / "token").read_text() == "current" and not (tmp_path / "token.new").exists()


@pytest.mark.parametrize("content", [b"", b"[1]", b'"expired"'], ids=["empty", "array", "string"])
def test_defect_a_401_without_an_error_object_changes_nothing(tmp_path, monkeypatch, content):
    from grundwerk.agent import AgentError
    node, calls = _rotation(tmp_path, monkeypatch, [httpx2.Response(401, content=content),
                                                    httpx2.Response(200, json={"token": "replacement"}),
                                                    httpx2.Response(200, json={"ok": True})])
    with pytest.raises(AgentError):
        node.rotate()
    assert calls == ["/v1/nodes/self/rotate/confirm"]
    assert (tmp_path / "token").read_text() == "current" and (tmp_path / "token.new").read_text() == "pending"


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("status,error", [(400, ValueError), (401, NotAuthorized), (403, NotAuthorized),
                                          (409, Exception), (422, ValueError), (503, Unavailable)])
@pytest.mark.parametrize("content", [b"", b"[1]", b'{"error": "x"}'], ids=["no body", "not an object", "no decision"])
def test_kept_a_readable_error_body_keeps_its_status_mapping(content, status, error, kind):
    from grundwerk.client import Conflict
    expected = Conflict if status == 409 else error
    c = _client(_raw(status, content), kind)
    with pytest.raises(expected) as caught:
        _call(c, kind, "principals")
    if status != 503:
        assert not isinstance(caught.value, Unavailable)


@pytest.mark.parametrize("kind", KINDS)
def test_kept_a_404_keeps_not_found(kind):
    from grundwerk.nodes import NotFound
    for content in (b"", b'{"error": "not found"}'):
        with pytest.raises(NotFound):
            _call(_client(_raw(404, content), kind), kind, "node", "nod_1")
