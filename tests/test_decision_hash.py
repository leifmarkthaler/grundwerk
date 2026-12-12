"""The decision hash as a contract (docs/decision-hash.md): fixed vectors computed without grundwerk -
v2 (legacy, unchanged since 0.1.1) and v3 (RFC 8785, checked against the RFC author's JavaScript
implementation) - strict version dispatch, strict parsing, live and client-received decisions."""
import base64
import copy
import hashlib
import json
import os
import shutil
import subprocess
import tempfile

import pytest

from grundwerk import NotAuthorized, Scope, hashing

HERE = os.path.dirname(__file__)
VECTORS = json.load(open(os.path.join(HERE, "vectors", "decision-hash-v2.json"), encoding="utf-8"))["vectors"]
V3 = json.load(open(os.path.join(HERE, "vectors", "decision-hash-v3.json"), encoding="utf-8"))


def independent(body):
    """The contract, written from the documentation - no grundwerk code."""
    rest = {k: v for k, v in body.items() if k != "decision_hash"}
    text = json.dumps(rest, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return "sha256:" + hashlib.sha256(b"grundwerk:decision:v2\x00" + text.encode("utf-8")).hexdigest()


@pytest.mark.parametrize("v", VECTORS, ids=[v["name"] for v in VECTORS])
def test_the_fixed_vectors(v):
    body = v["body"]
    assert hashing.decision_hash(body, "v2") == v["decision_hash"] == independent(body)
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
        hashing.decision_hash(dict(good, at=float("inf")), "v2")


def test_live_decisions_verify(auth):
    pid = auth.create_principal(auth.admin, "human", "alice", "ns-a")
    auth.grant(auth.admin, pid, "test.runner", Scope(namespace="ns-a"))
    _, token = auth.issue_credential(auth.admin, pid)
    for d in (auth.check(token, Scope(namespace="ns-a"), {"test.runner"}),
              auth.check(token, Scope(namespace="ns-b"), {"test.runner"}),           # denied
              auth.check("not-a-token", Scope(namespace="ns-a"), {"test.runner"})):  # unauthenticated
        body = d.to_dict()                         # v4 since 0.1.5: v3's construction, its own tag
        assert hashing.decision_hash_version(d.decision_hash) == "v4"
        assert hashing.verify_decision(body) and d.decision_hash == independent_v3(body, "v4")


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
    for newer in (VECTORS[4]["body"], v3_named("a field this version does not know, nested")["body"]):
        dec = _decision(newer)
        assert not hashing.verify_decision(dec.to_dict()) and hashing.verify_decision(dec.received)
    dec = _decision(newer)
    assert not hashing.verify_decision(dec.to_dict()) and hashing.verify_decision(dec.received)



# ---------------------------------------------------------------- v3 (RFC 8785)

def independent_v3(body, version="v3"):
    """v3 (or v4: the same construction, its own tag) from the documentation with the rfc8785
    package and hashlib - no grundwerk code."""
    import rfc8785
    rest = {k: v for k, v in body.items() if k != "decision_hash"}
    tag = f"grundwerk:decision:{version}".encode()
    return tag.decode() + ":sha256:" + hashlib.sha256(tag + b"\x00" + rfc8785.dumps(rest)).hexdigest()


def v3_named(name):
    return next(v for v in V3["vectors"] if v["name"] == name)


@pytest.mark.parametrize("v", V3["vectors"], ids=[v["name"] for v in V3["vectors"]])
def test_v3_vectors(v):
    body = v["body"]
    assert hashing.decision_hash(body, "v3") == v["decision_hash"] == independent_v3(body)
    assert hashing.decision_canonical(body, "v3").decode("utf-8") == v["canonical_utf8"]
    assert hashing.verify_decision(body)
    # through the client's strict parser, as received over the wire
    assert hashing.verify_decision(hashing.strict_loads(json.dumps(body, ensure_ascii=True).encode()))


def test_v3_properties_the_vectors_pin():
    nfc, nfd = v3_named("Unicode NFC reason"), v3_named("Unicode NFD reason (same text, other bytes, other hash)")
    assert nfc["decision_hash"] != nfd["decision_hash"]                      # no normalization
    keys = v3_named("non-BMP key ordering (UTF-16 code units, not code points)")["canonical_utf8"]
    assert keys.index("\U0001F600") < keys.index("\uff61")                    # UTF-16 order
    assert '"at":0,' in v3_named("negative zero")["canonical_utf8"]            # -0 is 0
    exp = v3_named("exponent boundaries")["canonical_utf8"]
    for text in ('"at":10000000000000000', '"e20":100000000000000000000', '"e21":1e+21', '"e-6":0.000001',
                 '"e-7":1e-7', '"max":1.7976931348623157e+308', '"min":5e-324'):
        assert text in exp


@pytest.mark.parametrize("bad", V3["invalid"], ids=[b["name"] for b in V3["invalid"]])
def test_v3_invalid_inputs_are_refused_where_the_vector_says(bad):
    raw = base64.b64decode(bad["json_base64"])
    if bad["rejected_at"] == "parse":
        with pytest.raises(ValueError):
            hashing.strict_loads(raw)
        return
    body = hashing.strict_loads(raw)
    with pytest.raises(ValueError):
        hashing.decision_hash(body, "v3")
    assert not hashing.verify_decision(dict(body, decision_hash="grundwerk:decision:v3:sha256:" + "0" * 64))


def test_version_dispatch_is_strict():
    v2, v3 = VECTORS[0]["body"], v3_named("allowed, fractional timestamp")["body"]
    h3 = v3["decision_hash"]
    assert hashing.decision_hash_version(v2["decision_hash"]) == "v2" and hashing.decision_hash_version(h3) == "v3"
    # a v3 body under a v2-shaped hash, a v2 body under a v3-shaped hash: no fallback to the other rules
    assert not hashing.verify_decision(dict(v3, decision_hash="sha256:" + h3.rsplit(":", 1)[1]))
    assert not hashing.verify_decision(dict(v2, decision_hash="grundwerk:decision:v3:sha256:"
                                            + v2["decision_hash"].split(":", 1)[1]))
    for unknown in ("grundwerk:decision:v5:sha256:" + "0" * 64, "grundwerk:decision:v3:sha512:" + "0" * 128,
                    "grundwerk:decision:v3:sha256:" + "0" * 63, "grundwerk:decision:v3:sha256:" + "A" * 64,
                    "sha256:" + "g" * 64, "", None, 7):
        assert hashing.decision_hash_version(unknown) is None
        assert not hashing.verify_decision(dict(v3, decision_hash=unknown))
    with pytest.raises(ValueError):
        hashing.decision_hash(v3, "v5")
    with pytest.raises(ValueError):                 # v4 needs context and nonce in the body
        hashing.decision_hash(v3, "v4")
    for not_a_decision in (None, [], "x", 1):
        assert not hashing.verify_decision(not_a_decision)


def test_v3_mutations_are_detected():
    body = v3_named("decide_for denied, with requester")["body"]
    for change in (lambda b: b.update(outcome="allowed"),
                   lambda b: b["requester"]["matched_grants"].append("grnt_000000000000000a"),
                   lambda b: b["store"].update(revision=43),
                   lambda b: b.update(at=b["at"] + 1e-6),
                   lambda b: b.update(reason=b["reason"] + " "),
                   lambda b: b.update(extra=None)):
        changed = copy.deepcopy(body)
        change(changed)
        assert not hashing.verify_decision(changed)


def test_strict_parsing():
    assert hashing.strict_loads(b'{"a":1,"b":[1,2]}') == {"a": 1, "b": [1, 2]}
    assert hashing.strict_loads(b'[1.7976931348623157e308, 5e-324, 1e-400]') == [1.7976931348623157e308, 5e-324, 0.0]
    for raw in (b'{"a":1,"a":2}', b'{"x":{"a":1,"a":1}}', b'[NaN]', b'{"a":-Infinity}', b'{"a":', b'\xff',
                b'{"at":1e400}', b'{"at":-1e400}', b'[1.8e308]'):
        with pytest.raises(ValueError):
            hashing.strict_loads(raw)


def test_the_vectors_agree_with_the_rfc_authors_javascript():
    """RFC 8785 in another language: canonicalize 5.1.0 (vendored, tests/js) under Node. Required in CI
    (GitHub's runners have Node); skipped locally without Node 20+."""
    node = shutil.which("node")
    version = subprocess.run([node, "--version"], capture_output=True, text=True).stdout if node else ""
    if not node or int(version.lstrip("v").split(".")[0] or 0) < 20:
        pytest.skip("cross-language check: needs Node 20+")
    path = os.path.join(HERE, "vectors", "decision-hash-v3.json")
    r = subprocess.run([node, os.path.join(HERE, "js", "check_vectors.mjs"), path], capture_output=True, text=True,
                       timeout=60)
    result = json.loads(r.stdout.strip().splitlines()[-1])
    assert r.returncode == 0 and not result["failures"], result
    assert result["checked"] == len(V3["vectors"]) and result["refused"] == 1
    # and it is a real check: a wrong vector fails it
    data = json.load(open(path, encoding="utf-8"))
    data["vectors"][0]["canonical_utf8"] = data["vectors"][0]["canonical_utf8"].replace("granted", "grantee")
    tmp = os.path.join(tempfile.mkdtemp(prefix="gw-v3-"), "v.json")
    json.dump(data, open(tmp, "w", encoding="utf-8"), ensure_ascii=False)
    bad = subprocess.run([node, os.path.join(HERE, "js", "check_vectors.mjs"), tmp], capture_output=True, text=True,
                         timeout=60)
    assert bad.returncode == 1 and json.loads(bad.stdout.strip().splitlines()[-1])["failures"]
    shutil.rmtree(os.path.dirname(tmp), ignore_errors=True)


class _R:
    def __init__(self, status, content):
        self.status_code, self.content = status, content
        self.text = content.decode("utf-8", "replace")


MALFORMED = (b'{"outcome":"allowed","outcome":"denied"}', b'{"outcome":"allowed","at":1e400}',
             b'{"outcome":"allowed","at":NaN}', b'{"outcome":', b'\xff\xfe', b'["allowed"]', b'"allowed"', b'null')


def test_a_malformed_authority_answer_fails_closed():
    """A body that cannot be parsed is Unavailable whatever the status (0.1.7, GW-017-GPT-02 - before it,
    a refusal or error status kept its mapping). A parsed body that is not an object keeps the status's
    mapping, without a decision. Never a decision, let alone an allowed one."""
    from grundwerk.client import Client, Conflict, _body
    from grundwerk.nodes import NotFound
    from grundwerk.store import Unavailable
    unparseable, parsed = MALFORMED[:5], MALFORMED[5:]
    for content in unparseable:
        with pytest.raises(Unavailable):
            _body(_R(200, content))
    core = Client.__new__(Client)                     # _raise needs no connection
    statuses = ((401, NotAuthorized), (403, NotAuthorized), (404, NotFound), (409, Conflict),
                (400, ValueError), (500, Unavailable), (503, Unavailable))
    for content in unparseable:
        for status, _ in statuses:
            with pytest.raises(Unavailable) as e:
                core._raise(_R(status, content))
            assert getattr(e.value, "decision", None) is None
    for content in parsed:
        for status, error in statuses:
            with pytest.raises(error) as e:
                core._raise(_R(status, content))
            if error is NotAuthorized:
                assert not e.value.decision.allowed
    # a refusal whose decision field is not an object is still a refusal
    with pytest.raises(NotAuthorized) as e:
        core._raise(_R(403, b'{"error":"no","decision":"allowed"}'))
    assert not e.value.decision.allowed


def test_the_vendored_javascript_keeps_its_license_and_attribution():
    d = os.path.join(HERE, "js", "canonicalize")
    assert "Apache License" in open(os.path.join(d, "LICENSE"), encoding="utf-8").read(200)
    note = open(os.path.join(d, "VENDORED.md"), encoding="utf-8").read()
    assert "Samuel Erdtman" in note and "Apache-2.0" in note and "github.com/erdtman/canonicalize" in note
    digest = hashlib.sha256(open(os.path.join(d, "canonicalize.js"), "rb").read()).hexdigest()
    assert digest in note                                              # unmodified copy


def test_grundwerk_is_mit_and_the_vendored_code_keeps_apache():
    """From the installed package's metadata - true for the repository's editable install and for a
    wheel tested from a copy of tests/."""
    import importlib.metadata as md
    assert md.metadata("grundwerk")["License-Expression"] == "MIT"
    licenses = [f for f in md.distribution("grundwerk").files or [] if f.name == "LICENSE"]
    assert len(licenses) == 1 and licenses[0].read_text(encoding="utf-8").startswith("MIT License")
    assert "Apache License" in open(os.path.join(HERE, "js", "canonicalize", "LICENSE"), encoding="utf-8").read(200)
