"""The decision hash as a contract (docs/decision-hash.md): fixed vectors computed without grundwerk,
recomputed here by grundwerk and by an independent implementation; live decisions and the client's
received body verify; any change to the content is detected."""
import copy
import hashlib
import json
import os
import shutil
import tempfile

import pytest

from grundwerk import Scope, hashing

VECTORS = json.load(open(os.path.join(os.path.dirname(__file__), "vectors", "decision-hash-v2.json"),
                         encoding="utf-8"))["vectors"]


def independent(body):
    """The contract, written from the documentation - no grundwerk code."""
    rest = {k: v for k, v in body.items() if k != "decision_hash"}
    text = json.dumps(rest, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return "sha256:" + hashlib.sha256(b"grundwerk:decision:v2\x00" + text.encode("utf-8")).hexdigest()


@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_the_fixed_vectors(v):
    body = v["body"]
    assert hashing.decision_hash(body) == v["decision_hash"] == independent(body)
    assert hashing.verify_decision(body)
    rest = {k: x for k, x in body.items() if k != "decision_hash"}
    assert hashing.canonical(rest).decode("utf-8") == v["canonical_utf8"]


@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_the_vectors_survive_a_json_round_trip(v):
    # the client receives JSON: parsing and keeping the body must not change the hash
    body = json.loads(json.dumps(v["body"], ensure_ascii=True))
    assert hashing.verify_decision(body)


def test_any_change_is_detected():
    body = VECTORS[0]["body"]
    for change in (lambda b: b.update(outcome="denied"),
                   lambda b: b["store"].update(revision=43),
                   lambda b: b["store"].update(generation="gen_00000000000000ff"),
                   lambda b: b.update(at=b["at"] + 1e-6),
                   lambda b: b["matched_grants"].append("grnt_0000000000000002"),
                   lambda b: b.pop("requester"),
                   lambda b: b.update(extra=None)):
        changed = copy.deepcopy(body)
        change(changed)
        assert not hashing.verify_decision(changed)


def test_what_breaks_a_snapshot():
    body = VECTORS[0]["body"]
    # a JSON encoder with fewer significant digits (Redis Lua cjson writes 14) changes `at`
    lossy = copy.deepcopy(body)
    lossy["at"] = float("%.14g" % body["at"])
    assert not hashing.verify_decision(lossy)
    # Unicode is hashed as given - no normalization: NFD instead of NFC is another decision
    nfc = VECTORS[3]["body"]
    import unicodedata
    nfd = dict(nfc, reason=unicodedata.normalize("NFD", nfc["reason"]))
    assert nfd["reason"] != nfc["reason"] and not hashing.verify_decision(nfd)


def test_bad_input_is_a_mismatch_not_an_error():
    good = VECTORS[0]["body"]
    assert not hashing.verify_decision({k: v for k, v in good.items() if k != "decision_hash"})
    assert not hashing.verify_decision(dict(good, decision_hash="md5:abc"))
    assert not hashing.verify_decision(dict(good, at=float("nan")))
    with pytest.raises(ValueError):
        hashing.decision_hash(dict(good, at=float("inf")))


def test_live_decisions_verify(auth):
    pid = auth.create_principal(auth.admin, "human", "alice", "ns-a")
    auth.grant(auth.admin, pid, "test.runner", Scope(namespace="ns-a"))
    _, token = auth.issue_credential(auth.admin, pid)
    for d in (auth.check(token, Scope(namespace="ns-a"), {"test.runner"}),
              auth.check(token, Scope(namespace="ns-b"), {"test.runner"}),
              auth.check("not-a-token", Scope(namespace="ns-a"), {"test.runner"})):
        assert hashing.verify_decision(d.to_dict()) and d.decision_hash == independent(d.to_dict())


def test_the_client_keeps_the_body_it_received(auth):
    pytest.importorskip("fastapi")
    from grundwerk.client import Client, _decision
    from grundwerk.service import _start_api
    d = tempfile.mkdtemp(prefix="gw-")
    sock = os.path.join(d, "api.sock")
    server, thread = _start_api(auth, sock)
    try:
        with Client(socket=sock, token=auth.admin) as admin:
            svc = admin.create_principal("service", "gleitzeit")
            admin.grant(svc, "grundwerk.decide.test")
            svc_token = admin.issue_credential(svc)["token"]
            alice = admin.create_principal("human", "alice", "ns-a")
            admin.grant(alice, "test.runner", {"namespace": "ns-a"})
            alice_token = admin.issue_credential(alice)["token"]
        with Client(socket=sock, token=svc_token) as gz:
            dec = gz.decide(alice_token, Scope(namespace="ns-a"), {"test.runner"})
        assert dec.allowed and dec.received["decision_hash"] == dec.decision_hash
        assert hashing.verify_decision(dec.received) and hashing.verify_decision(dec.to_dict())
        assert "received" not in dec.to_dict()
    finally:
        server.should_exit = True
        thread.join(10)
        shutil.rmtree(d, ignore_errors=True)
    # a newer server's extra field: the dataclass drops it, the received body keeps it and verifies
    newer = VECTORS[4]["body"]
    dec = _decision(newer)
    assert not hashing.verify_decision(dec.to_dict()) and hashing.verify_decision(dec.received)
