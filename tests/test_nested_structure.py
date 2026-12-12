"""0.1.6 - GW-015-GPT-01 (second auditor, reproduced by both): a correctly hashed v4 decision whose
nested structures are wrong (store.revision "42" or true, a principal without its id, ...) must fail
closed - Unavailable for an answer, the "evidence rejected" placeholder in a 401/403/503 - and never
reach the client's revision tracking. Offline: mock transports, the published vectors; no Redis.

Naming as in test_decision_context: test_defect_* fail at c96f4b0 (0.1.5) and v0.1.4 and pass here;
test_kept_* pass on all three; the others pass from c96f4b0 on (0.1.5 behaviour, kept)."""
import asyncio
import copy
import hashlib
import json
import os

import httpx2
import pytest
import rfc8785

from grundwerk import hashing
from grundwerk.authority import Decision, NotAuthorized
from grundwerk.client import AsyncClient, Client
from grundwerk.store import Unavailable

HERE = os.path.dirname(__file__)


def _vectors(version):
    with open(os.path.join(HERE, "vectors", f"decision-hash-{version}.json"), encoding="utf-8") as f:
        return json.load(f)["vectors"]


V4 = _vectors("v4")
# a real v4 decision with all three nested structures: store, principal and requester
FULL = next(v["body"] for v in V4 if v["body"].get("requester") and v["body"].get("principal")
            and v["body"].get("store"))
MISSING = object()


def _rehash(body):
    """A correct v4 hash over the (changed) body - v4 hashes are not signatures."""
    rest = {k: v for k, v in body.items() if k != "decision_hash"}
    return {**rest, "decision_hash": "grundwerk:decision:v4:sha256:"
            + hashlib.sha256(b"grundwerk:decision:v4\x00" + rfc8785.dumps(rest)).hexdigest()}


def _set(body, path, value):
    b = copy.deepcopy(body)
    *parents, last = path
    target = b
    for p in parents:
        target = target[p]
    if value is MISSING:
        target.pop(last, None)
    else:
        target[last] = value
    return _rehash(b)


def _client(handler, kind):
    if kind == "async":
        c = AsyncClient(token="gwt.svc.token", url="https://grundwerk.test")
        c._http = httpx2.AsyncClient(base_url="https://grundwerk.test", transport=httpx2.MockTransport(handler))
    else:
        c = Client(token="gwt.svc.token", url="https://grundwerk.test")
        c._http = httpx2.Client(base_url="https://grundwerk.test", transport=httpx2.MockTransport(handler))
    return c


def _call(c, kind, method, *args, **kw):
    out = getattr(c, method)(*args, **kw)
    return asyncio.run(out) if kind == "async" else out


def _responder(status, body):
    def handler(request):
        return httpx2.Response(status, json=body if status == 200 else {"error": "fixture", "decision": body})
    return handler


def _decide(kind, status, body, bound=False, client=None):
    c = client or _client(_responder(status, body), kind)
    if bound:
        return _call(c, kind, "decide", "cred", body["scope"], body["roles_asked"],
                     context=body["context"], nonce=body["nonce"])
    return _call(c, kind, "decide", "cred", body["scope"], body["roles_asked"])


# ------------------------------------------------------------------ the nested cases

_NOT_A_STRING = [("int", 7), ("float", 7.5), ("bool", True), ("null", None), ("missing", MISSING),
                 ("list", ["x"]), ("object", {"x": "y"})]
_NOT_AN_INTEGER = [("string", "42"), ("float", 42.0), ("fraction", 42.5), ("bool", True), ("false", False),
                   ("null", None), ("missing", MISSING), ("list", [42]), ("object", {"v": 42})]


def _nested_cases():
    cases = []
    for f in ("authority_id", "store_id", "generation"):
        cases += [(f"store.{f} {n}", ("store", f), v) for n, v in _NOT_A_STRING]
    cases += [(f"store.revision {n}", ("store", "revision"), v) for n, v in _NOT_AN_INTEGER]
    for f in ("authority_id", "id", "kind"):
        cases += [(f"principal.{f} {n}", ("principal", f), v) for n, v in _NOT_A_STRING]
        cases += [(f"requester.principal.{f} {n}", ("requester", "principal", f), v) for n, v in _NOT_A_STRING]
    cases += [(f"requester.principal {n}", ("requester", "principal"), v)
              for n, v in (("null", None), ("missing", MISSING), ("string", "hum_1"), ("list", []))]
    cases += [(f"requester.matched_grants {n}", ("requester", "matched_grants"), v)
              for n, v in (("an int in it", ["grt_1", 2]), ("a bool in it", [True]), ("null in it", [None]),
                           ("a string", "grt_1"), ("null", None), ("missing", MISSING), ("object", {"a": "b"}))]
    return cases


NESTED = _nested_cases()
STATUSES = (200, 401, 403, 503)
KINDS = ("sync", "async")


_STATUS_OUTCOME = {200: None, 401: "unauthenticated", 403: "denied", 503: "unavailable"}


def _for_status(body, status, path=()):
    """A decision whose outcome agrees with the status (0.1.7, OUT-F3) - so that the nested defect, not
    the status, is what an evidence case refuses. A 401's decision names no principal, unless the
    case is about the principal."""
    outcome = _STATUS_OUTCOME[status]
    if outcome is None:
        return body
    b = {**copy.deepcopy(body), "outcome": outcome}
    if outcome == "unauthenticated" and (not path or path[0] != "principal"):
        b["principal"] = None
    return _rehash(b)


def _assert_fails_closed(kind, status, body, bound):
    expected = NotAuthorized if status in (401, 403) else Unavailable
    with pytest.raises(expected) as caught:
        _decide(kind, status, body, bound)
    if status != 200:
        ev = caught.value.decision
        assert ev is not None and ev.reason.startswith("evidence rejected"), ev
        assert ev.received is None and ev.decision_hash is None and ev.store is None, "malformed evidence kept"
    assert type(caught.value) in (expected, Unavailable) and type(caught.value).__name__ != "RollbackDetected"


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("status", STATUSES)
@pytest.mark.parametrize("name,path,value", NESTED, ids=[c[0] for c in NESTED])
def test_defect_nested_structure_unbound(name, path, value, status, kind):
    _assert_fails_closed(kind, status, _for_status(_set(FULL, path, value), status, path), bound=False)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("status", STATUSES)
@pytest.mark.parametrize("name,path,value", NESTED, ids=[c[0] for c in NESTED])
def test_defect_nested_structure_bound(name, path, value, status, kind):
    _assert_fails_closed(kind, status, _for_status(_set(FULL, path, value), status, path), bound=True)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("status", STATUSES)
@pytest.mark.parametrize("field,value", [("store", ["sto_1"]), ("store", "sto_1"), ("principal", ["hum_1"]),
                                         ("principal", 7), ("requester", "svc_1"), ("requester", [])])
def test_wrong_container_for_a_nested_structure(field, value, status, kind):
    """The outer container type was checked from c96f4b0 on - kept."""
    _assert_fails_closed(kind, status, _for_status(_set(FULL, (field,), value), status, (field,)), bound=False)


# ------------------------------------------------------------------ the second auditor's matrix (client_contract.py)

REFERENCE = V4[0]["body"]
FIXTURES = {200: 0, 401: 2, 403: 4, 503: 3}


def _contract_body(status, case):
    original = V4[FIXTURES[status]]["body"]
    body = dict(original)
    assert body["store"]["revision"] == 42
    assert body["context"] == REFERENCE["context"] and body["nonce"] == REFERENCE["nonce"]
    body.pop("decision_hash")
    if case == "no_reason":
        body.pop("reason")
    elif case == "wrong_nonce":
        body["nonce"] = "N" * 22
    elif case == "wrong_context":
        body["context"] = {**body["context"], "dry_run": 0}
    elif case == "text_revision":
        body["store"] = {**body["store"], "revision": "42"}
    elif case == "bool_revision":
        body["store"] = {**body["store"], "revision": True}
    body = _rehash(body)
    assert hashing.verify_decision(body)
    if case == "control":
        assert body == original
    return body


def _contract_request(kind, status, body):
    def respond(message):
        sent = json.loads(message.content)
        assert rfc8785.dumps(sent["context"]) == rfc8785.dumps(REFERENCE["context"])
        assert sent["nonce"] == REFERENCE["nonce"]
        return httpx2.Response(status, json=body if status == 200 else {"error": "fixture", "decision": body})
    c = _client(respond, kind)
    return _call(c, kind, "decide", "fixture", REFERENCE["scope"], REFERENCE["roles_asked"],
                 context=REFERENCE["context"], nonce=REFERENCE["nonce"])


def _contract(case, status, kind):
    body = _contract_body(status, case)
    if case == "control" and status == 200:
        result = _contract_request(kind, status, body)
        assert result.allowed and result.received == body
        return
    expected = NotAuthorized if status in (401, 403) else Unavailable
    with pytest.raises(expected) as caught:
        _contract_request(kind, status, body)
    evidence = caught.value.decision
    if case == "control":
        assert evidence.received == body
    elif evidence is not None:
        assert evidence.received is None and evidence.decision_hash is None, "malformed evidence retained"


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("status", STATUSES)
@pytest.mark.parametrize("case", ["text_revision", "bool_revision"])
def test_defect_contract_matrix(case, status, kind):
    _contract(case, status, kind)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("status", STATUSES)
@pytest.mark.parametrize("case", ["control", "no_reason", "wrong_nonce", "wrong_context"])
def test_contract_matrix_controls(case, status, kind):
    """The valid controls stay accepted; the F2 cases of remediation 1 stay refused."""
    _contract(case, status, kind)


# ------------------------------------------------------------------ legitimate decisions stay accepted

ALL_VALID = [(f"{ver} {v['name']}", v["body"]) for ver in ("v2", "v3", "v4") for v in _vectors(ver)]
# hash examples no server has emitted: an allowed decision without principal or store, unauthenticated
# ones without a store identity - they verify (hashing is unchanged) but the client refuses them (0.1.7,
# OUT-F2): test_answer_bounds.test_defect_synthetic_vectors_refused_by_the_client_still_verify
SYNTHETIC = ("v2 a field this version does not know", "v2 unauthenticated, nulls",
             "v3 unauthenticated, nulls, zero time")
LEGITIMATE = [(n, b) for n, b in ALL_VALID if n not in SYNTHETIC]
assert len(LEGITIMATE) == len(ALL_VALID) - len(SYNTHETIC)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("name,body", LEGITIMATE, ids=[n for n, _ in LEGITIMATE])
def test_kept_every_published_vector_is_accepted(name, body, kind):
    """v2, v3 and v4 decisions as servers emit them - store, principal and requester absent, null or
    complete where the outcome allows, matched_grants empty or not - none is refused (all but the
    three synthetic hash examples)."""
    d = _decide(kind, 200, body)
    assert d.outcome == body["outcome"] and d.store == body.get("store") and d.principal == body.get("principal")


_EVIDENCE = [(n, b, s) for n, b in LEGITIMATE for s, o in _STATUS_OUTCOME.items() if o == b["outcome"]]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("name,body,status", _EVIDENCE, ids=[f"{n} {s}" for n, _, s in _EVIDENCE])
def test_every_published_vector_is_kept_as_evidence(name, body, status, kind):
    """Under the status its outcome belongs to (401 unauthenticated, 403 denied, 503 unavailable)."""
    expected = NotAuthorized if status in (401, 403) else Unavailable
    with pytest.raises(expected) as caught:
        _decide(kind, status, body)
    assert caught.value.decision.decision_hash == body["decision_hash"]


@pytest.mark.parametrize("kind", KINDS)
def test_kept_optional_structures_and_unknown_fields(kind):
    """Absent or null store/principal/requester where the outcome allows it, an empty
    requester.matched_grants and fields a newer server adds inside the nested objects are accepted."""
    b = copy.deepcopy(FULL)
    b["store"]["shard"] = "a"
    b["principal"]["display"] = "Alice"
    b["requester"]["principal"]["note"] = 1
    b["requester"]["matched_grants"] = []
    for body in (b, {**b, "requester": None}, {k: v for k, v in b.items() if k != "requester"}):
        assert _decide(kind, 200, _rehash(body)).outcome == FULL["outcome"]
    u = {**b, "outcome": "unavailable", "matched_grants": [], "matched_roles": []}
    for body in ({**u, "store": None, "principal": None, "requester": None},
                 {k: v for k, v in u.items() if k not in ("store", "principal", "requester")}):
        assert _decide(kind, 200, _rehash(body)).outcome == "unavailable"


# ------------------------------------------------------------------ revision tracking

def _sequence(kind, answers):
    """One client; the server answers `answers` in order."""
    it = iter(answers)

    def handler(request):
        return httpx2.Response(200, json=next(it))
    return _client(handler, kind)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("bad", [("store", "revision"), ("principal", "id"), ("requester", "matched_grants")])
def test_defect_a_rejected_answer_leaves_tracking_unchanged(kind, bad):
    """A rejected answer carrying a high, well-formed revision does not raise the tracked revision; a
    rejected malformed revision does not reach it at all. The same client then accepts a legitimate
    decision, and still detects a real rollback."""
    good = _set(FULL, ("store", "revision"), 42)
    high = _set(_set(FULL, ("store", "revision"), 100), bad, 1 if bad != ("requester", "matched_grants") else [1])
    if bad == ("store", "revision"):
        high = _set(FULL, ("store", "revision"), True)
    older = _set(FULL, ("store", "revision"), 41)
    c = _sequence(kind, [good, high, good, older])
    assert _decide(kind, 200, good, client=c).store["revision"] == 42
    before = dict(c._seen)
    with pytest.raises(Unavailable) as caught:
        _decide(kind, 200, good, client=c)
    assert type(caught.value).__name__ != "RollbackDetected"
    assert c._seen == before
    assert _decide(kind, 200, good, client=c).store["revision"] == 42
    assert c._seen == before
    with pytest.raises(Unavailable) as caught:
        _decide(kind, 200, good, client=c)
    assert type(caught.value).__name__ == "RollbackDetected"


@pytest.mark.parametrize("revision", ["5", 5.0, True, None, [5]])
def test_defect_track_compares_only_validated_integers(revision):
    c = Client(token="t", url="https://grundwerk.test")
    st = {"authority_id": "aut_1", "store_id": "sto_1", "generation": "gen_1"}
    c._seen[("aut_1", "sto_1", "gen_1")] = 3
    before = dict(c._seen)
    d = Decision("allowed", "r", {}, [], store={**st, "revision": revision})
    with pytest.raises(Unavailable) as caught:
        c._track(d)
    assert type(caught.value).__name__ != "RollbackDetected"
    assert c._seen == before


# ------------------------------------------------------------------ other answers: whoami, authority, listings

WHO = {"id": "hum_1", "kind": "human", "label": "Alice", "status": "active", "namespace": None, "created_at": 1.0}
AUTHORITY = {"authority_id": "aut_1", "store_id": "sto_1", "generation": "gen_1", "revision": 7, "schema": 3,
             "policies": {}, "principal": {"authority_id": "aut_1", "id": "svc_1", "kind": "service"}}


def _answering(kind, body):
    return _client(lambda request: httpx2.Response(200, json=body), kind)


@pytest.mark.parametrize("kind", KINDS)
def test_kept_whoami_valid_answers(kind):
    assert _call(_answering(kind, {"principal": WHO}), kind, "whoami", "cred") == WHO
    assert _call(_answering(kind, {"principal": None}), kind, "whoami", "cred") is None
    assert _call(_answering(kind, {"principal": {**WHO, "namespace": "ns-a", "extra": 1}}), kind,
                 "whoami", "cred")["namespace"] == "ns-a"


_BAD_WHO = [("answer a list", [WHO]), ("principal missing", {}), ("principal a list", {"principal": [WHO]}),
            ("principal a string", {"principal": "hum_1"})]
_BAD_WHO += [(f"{f} {n}", {"principal": {**WHO, f: v}}) for f in ("id", "kind", "label", "status")
             for n, v in (("int", 1), ("bool", True), ("null", None), ("list", ["x"]))]
_BAD_WHO += [(f"{f} missing", {"principal": {k: v for k, v in WHO.items() if k != f}})
             for f in ("id", "kind", "label", "status")]
_BAD_WHO += [("namespace an int", {"principal": {**WHO, "namespace": 1}}),
             ("created_at a string", {"principal": {**WHO, "created_at": "1"}}),
             ("created_at a bool", {"principal": {**WHO, "created_at": True}}),
             ("authority_id an int", {"principal": {**WHO, "authority_id": 1}})]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("name,answer", _BAD_WHO, ids=[n for n, _ in _BAD_WHO])
def test_defect_whoami_identifies_someone_checked_fully(name, answer, kind):
    with pytest.raises(Unavailable):
        _call(_answering(kind, answer), kind, "whoami", "cred")


@pytest.mark.parametrize("kind", KINDS)
def test_kept_authority_valid_answer(kind):
    assert _call(_answering(kind, AUTHORITY), kind, "authority") == AUTHORITY


_BAD_AUTHORITY = [("a list", [AUTHORITY]), ("revision a string", {**AUTHORITY, "revision": "7"}),
                  ("revision a bool", {**AUTHORITY, "revision": True}), ("generation an int", {**AUTHORITY, "generation": 1}),
                  ("store_id missing", {k: v for k, v in AUTHORITY.items() if k != "store_id"}),
                  ("principal missing", {k: v for k, v in AUTHORITY.items() if k != "principal"}),
                  ("principal.id an int", {**AUTHORITY, "principal": {**AUTHORITY["principal"], "id": 1}}),
                  ("policies a list", {**AUTHORITY, "policies": []})]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("name,answer", _BAD_AUTHORITY, ids=[n for n, _ in _BAD_AUTHORITY])
def test_defect_authority_identity_checked_fully(name, answer, kind):
    with pytest.raises(Unavailable):
        _call(_answering(kind, answer), kind, "authority")


_OUTER = [("principals", (), {}), ("groups", (), {}), ("grants", (), {}), ("nodes", (), {}),
          ("resources", (), {}), ("log", (), {}), ("principal", ("hum_1",), []), ("node", ("nod_1",), []),
          ("export", (), []), ("health", (), []), ("issue_credential", ("hum_1",), []),
          ("change_principal", ("hum_1", "x"), []), ("change_node", ("nod_1", "retired"), []),
          ("create_enrollment", ("x",), []), ("register_domain", ({}, "hum_1"), []),
          ("create_principal", ("human", "x"), {"id": 1}), ("create_group", ("g",), {"id": None}),
          ("grant", ("hum_1", "r"), {}), ("new_generation", (), {"generation": 5}),
          ("create_principal", ("human", "x"), ["hum_1"])]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("method,args,answer", _OUTER, ids=[f"{m} {json.dumps(a)}" for m, _, a in _OUTER])
def test_defect_administrative_answers_outer_type(method, args, answer, kind):
    """Passed back to the caller unvalidated field by field (documented) - but an answer of the wrong
    outer type, or an id that is not a string, is Unavailable, never another exception."""
    with pytest.raises(Unavailable):
        _call(_answering(kind, answer), kind, method, *args)


# ------------------------------------------------------------------ the node agent writes nothing malformed

def _agent_enroll(tmp_path, monkeypatch, answer):
    from grundwerk import agent as agent_mod
    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps({"format": "grundwerk-enrollment/1", "ca_pem": "-----", "url": "https://c.test",
                                  "code": "code"}))
    monkeypatch.setattr(agent_mod, "_client", lambda url, ca, token=None: httpx2.Client(
        base_url=url, transport=httpx2.MockTransport(lambda r: httpx2.Response(201, json=answer))))
    a = agent_mod.Agent(str(tmp_path / "node"))
    return a, lambda: a.enroll(str(bundle), "h200")


@pytest.mark.parametrize("answer", [{"node": "nod_1", "authority_id": "aut_1"}, {"token": 5, "node": "nod_1",
                                    "authority_id": "aut_1"}, {"token": "t", "node": None, "authority_id": "aut_1"},
                                    {"token": "t", "node": "nod_1"}, ["t"]])
def test_defect_agent_enroll_writes_nothing_malformed(tmp_path, monkeypatch, answer):
    from grundwerk.agent import AgentError
    a, enroll = _agent_enroll(tmp_path, monkeypatch, answer)
    with pytest.raises(AgentError):
        enroll()
    assert not os.path.exists(a._path("token")) and not os.path.exists(a._path("node.json"))


def test_kept_agent_enroll_valid_answer(tmp_path, monkeypatch):
    a, enroll = _agent_enroll(tmp_path, monkeypatch, {"node": "nod_1", "authority_id": "aut_1", "token": "tok"})
    assert enroll() == {"node": "nod_1", "authority_id": "aut_1"}
    assert a.token() == "tok"


# ------------------------------------------------------------------ remediation 3: GW-016-GPT-01 (whoami missing keys)

_WHO_MISSING = [(f"{f} missing", {"principal": {k: v for k, v in WHO.items() if k != f}})
                for f in ("namespace", "created_at")]
_WHO_CREATED = [(f"created_at {n}", {"principal": {**WHO, "created_at": v}})
                for n, v in (("null", None), ("true", True), ("false", False), ("a string", "1.0"))]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("name,answer", _WHO_MISSING, ids=[n for n, _ in _WHO_MISSING])
def test_defect_whoami_every_public_key_is_required(name, answer, kind):
    """Authority._public always emits all six keys: a missing namespace is not an unscoped identity,
    a missing or null created_at not a record."""
    with pytest.raises(Unavailable):
        _call(_answering(kind, answer), kind, "whoami", "cred")


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("name,answer", _WHO_CREATED, ids=[n for n, _ in _WHO_CREATED])
def test_whoami_created_at_must_be_a_number(name, answer, kind):
    """A present created_at was checked from ca01fff on - kept."""
    with pytest.raises(Unavailable):
        _call(_answering(kind, answer), kind, "whoami", "cred")


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("record", [WHO, {**WHO, "namespace": "ns-a"}, {**WHO, "created_at": 1700000000},
                                    {**WHO, "authority_id": "aut_1", "extra": [1]}])
def test_kept_whoami_complete_records(record, kind):
    assert _call(_answering(kind, {"principal": record}), kind, "whoami", "cred") == record
    assert _call(_answering(kind, {"principal": None}), kind, "whoami", "cred") is None


@pytest.mark.parametrize("kind", KINDS)
def test_whoami_real_records_from_a_live_authority(auth, kind):
    """Records as a live 0.1.6 authority emits them (Authority._public), unscoped and scoped."""
    records = []
    for label, namespace in (("unscoped", None), ("scoped", "ns-a")):
        pid = auth.create_principal(auth.admin, "human", label, namespace)
        _, token = auth.issue_credential(auth.admin, pid)
        record = auth.whoami(token)
        assert set(record) == {"id", "kind", "label", "status", "namespace", "created_at"}
        assert record["namespace"] == namespace
        records.append(record)
    for record in records:
        answer = json.loads(json.dumps({"principal": record}))       # as it travels
        assert _call(_answering(kind, answer), kind, "whoami", "cred") == record
