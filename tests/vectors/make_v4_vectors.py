"""Generates tests/vectors/decision-hash-v4.json with the rfc8785 package and hashlib only - no grundwerk
code: the hashes are computed from docs/decision-hash.md, and each invalid vector names the rule it
breaks by construction.

    python tests/vectors/make_v4_vectors.py tests/vectors/decision-hash-v4.json

v4 = SHA-256 over "grundwerk:decision:v4" + 0x00 + RFC 8785 (UTF-8) of the decision without
`decision_hash`; identifier "grundwerk:decision:v4:sha256:<hex>". The valid vectors are cross-checked
by the RFC author's JavaScript canonicalize (tests/js/check_vectors.mjs)."""
import base64
import hashlib
import json
import sys

import rfc8785

TAG = b"grundwerk:decision:v4"
NONCE = "nonce-AAAAAAAAAAAAAAAAAAAAAA"
STORE = {"authority_id": "aut_00000000000000a1", "store_id": "sto_00000000000000b2",
         "generation": "gen_00000000000000c3", "revision": 42}
ALICE = {"authority_id": "aut_00000000000000a1", "id": "hum_0000000000000001", "kind": "human"}
SVC = {"authority_id": "aut_00000000000000a1", "id": "svc_0000000000000003", "kind": "service"}
BASE = {"outcome": "allowed", "reason": "granted", "scope": {"namespace": "ns-a"}, "roles_asked": ["gleitzeit.runner"],
        "principal": ALICE, "matched_grants": ["grt_0000000000000001"], "matched_roles": ["gleitzeit.runner"],
        "store": STORE, "domain": "gleitzeit", "policy_version": "gleitzeit-roles/1",
        "policy_digest": "sha256:" + "0" * 64,
        "requester": {"principal": SVC, "matched_grants": ["grt_0000000000000009"]},
        "context": None, "nonce": None, "at": 1765540800.123456}
OPERATION = {"action": "task.attempt", "resource": {"kind": "run", "id": "Run-2026-12-12_A"},
             "run": "Run-2026-12-12_A", "task": "train", "attempt": 3,
             "input": "sha256:" + "ab" * 32, "definition": "sha256:" + "cd" * 32,
             "initiator": "hum_0000000000000001", "delegation": None, "dry_run": False}


def nested(kind, depth):
    inner = {} if kind in ("objects", "mixed") else []
    for level in range(depth - 1, 1, -1):
        inner = {"k": inner} if kind == "objects" or (kind == "mixed" and level % 2) else [inner]
    return {"k": inner} if depth > 1 else {}


def sized(n):
    ctx, i = {}, 0
    while len(rfc8785.dumps(ctx)) < n:
        ctx[f"k{i}"] = ""
        ctx[f"k{i}"] = "x" * min(512, n - len(rfc8785.dumps(ctx)))
        i += 1
    assert len(rfc8785.dumps(ctx)) == n
    return ctx


def h(body):
    rest = {k: v for k, v in body.items() if k != "decision_hash"}
    return "grundwerk:decision:v4:sha256:" + hashlib.sha256(TAG + b"\x00" + rfc8785.dumps(rest)).hexdigest()


valid = [
    ("allowed, an operation's context", {**BASE, "context": OPERATION, "nonce": NONCE}),
    ("denied", {**BASE, "outcome": "denied", "reason": "no matching grant", "matched_grants": [], "matched_roles": [],
                "context": OPERATION, "nonce": NONCE}),
    ("unauthenticated", {**BASE, "outcome": "unauthenticated", "reason": "unknown credential", "principal": None,
                         "matched_grants": [], "matched_roles": [], "context": OPERATION, "nonce": NONCE}),
    ("unavailable", {**BASE, "outcome": "unavailable", "reason": "recovery pending - restored from a backup",
                     "principal": None, "matched_grants": [], "matched_roles": [], "requester": None,
                     "context": OPERATION, "nonce": NONCE}),
    ("requester refusal", {**BASE, "outcome": "denied", "reason": "the requester may not ask decisions for "
                           "'gleitzeit' on namespace ns-a", "principal": SVC, "matched_grants": [], "matched_roles": [],
                           "requester": None, "domain": None, "policy_version": None, "policy_digest": None,
                           "context": OPERATION, "nonce": NONCE}),
    ("null context and nonce", BASE),
    ("nonce without context", {**BASE, "nonce": "A" * 22}),
    ("context without nonce", {**BASE, "context": {"n": "x" * 64}}),
    ("nonce of 64 characters", {**BASE, "nonce": "a-b_c" * 12 + "abcd"}),
    ("keys at the bounds of the set", {**BASE, "context": {"a" * 64: 1, ".": 2, "-": 3, "_": 4, "0": 5, "a.b_c-d9": 6},
                                       "nonce": NONCE}),
    ("non-BMP and other characters in values", {**BASE, "context": {"emoji": "\U0001F600", "cjk": "東京",
                                                "nfd": "Ä", "nfc": "Ä", "bidi": "‮", "nbsp": " ",
                                                "max": "\U0010FFFD"}, "nonce": NONCE}),
    ("integer boundaries", {**BASE, "context": {"max": 2 ** 53 - 1, "min": -(2 ** 53 - 1), "zero": 0}, "nonce": NONCE}),
    ("depth 4, objects", {**BASE, "context": nested("objects", 4), "nonce": NONCE}),
    ("depth 4, arrays", {**BASE, "context": nested("arrays", 4), "nonce": NONCE}),
    ("depth 4, mixed", {**BASE, "context": nested("mixed", 4), "nonce": NONCE}),
    ("32 keys in one object, 32 array elements", {**BASE, "context": {**{f"k{i}": i for i in range(31)},
                                                  "a": list(range(32))}, "nonce": NONCE}),
    ("64 keys in the whole context", {**BASE, "context": {**{f"k{i}": 0 for i in range(31)},
                                      "n": {f"m{i}": 0 for i in range(32)}}, "nonce": NONCE}),
    ("512 code points", {**BASE, "context": {"s": "\U0001F600" * 512}, "nonce": NONCE}),
    ("4096 canonical bytes", {**BASE, "context": sized(4096), "nonce": NONCE}),
]
# -0 as a JSON integer literal is the integer 0: the vector keeps the text it was read from
NEG_ZERO_SOURCE = '{"zero": -0, "list": [-0, 1]}'
valid.append(("negative zero integer literal", {**BASE, "context": json.loads(NEG_ZERO_SOURCE), "nonce": NONCE}))

# Invalid: a body that would hash, but breaks one v4 rule. The hash is computed over it where RFC 8785
# can serialize it, so only the rule - not the hash - makes it invalid.
invalid = [
    ("depth 5, objects", "context depth", {"context": nested("objects", 5)}),
    ("depth 5, arrays", "context depth", {"context": nested("arrays", 5)}),
    ("depth 5, mixed", "context depth", {"context": nested("mixed", 5)}),
    ("float", "context number not an integer", {"context": {"a": 0.5}}),
    ("integral float", "context number not an integer", {"context": {"a": 1.5e3}}),
    ("integer 2^53", "context integer range", {"context": {"a": 2 ** 53}}),
    ("upper-case key", "context key", {"context": {"A": 1}}),
    ("65-character key", "context key", {"context": {"a" * 65: 1}}),
    ("empty key", "context key", {"context": {"": 1}}),
    ("33 keys in one object", "context keys per object", {"context": {f"k{i}": 0 for i in range(33)}}),
    ("65 keys in the whole context", "context keys in all", {"context": {**{f"k{i}": 0 for i in range(30)},
                                                             "n": {f"m{i}": 0 for i in range(32)}, "o": {"p": 0}}}),
    ("33 array elements", "context array length", {"context": {"a": list(range(33))}}),
    ("513 code points", "context string length", {"context": {"s": "x" * 513}}),
    ("U+0000", "context character", {"context": {"s": "a\u0000"}}),
    ("U+001F", "context character", {"context": {"s": "a\u001f"}}),
    ("U+007F", "context character", {"context": {"s": "a\u007f"}}),
    ("U+0080", "context character", {"context": {"s": "a\u0080"}}),
    ("U+009F", "context character", {"context": {"s": "a\u009f"}}),
    ("lone surrogate", "context string not valid Unicode", {"context": {"s": "a\ud800"}}),
    ("4097 canonical bytes", "context canonical size", {"context": sized(4097)}),
    ("context an array", "context not an object", {"context": [1]}),
    ("context a string", "context not an object", {"context": "x"}),
    ("nonce of 21 characters", "nonce format", {"nonce": "A" * 21}),
    ("nonce of 65 characters", "nonce format", {"nonce": "A" * 65}),
    ("nonce with '+'", "nonce format", {"nonce": "A" * 21 + "+"}),
    ("nonce with padding", "nonce format", {"nonce": "A" * 22 + "="}),
    ("nonce a number", "nonce format", {"nonce": 12345}),
    ("context missing", "field missing", {"context": "MISSING"}),
    ("nonce missing", "field missing", {"nonce": "MISSING"}),
]

out = []
for name, body in valid:
    c = rfc8785.dumps({k: v for k, v in body.items() if k != "decision_hash"})
    full = {**body, "decision_hash": h(body)}
    v = {"name": name, "body": full, "canonical_utf8": c.decode("utf-8"), "decision_hash": full["decision_hash"]}
    if name == "negative zero integer literal":
        v["context_source_json"] = NEG_ZERO_SOURCE
    out.append(v)

bad = []
for name, rule, change in invalid:
    body = {**BASE, "context": {"run": "r"}, "nonce": NONCE, **change}
    body = {k: v for k, v in body.items() if v != "MISSING"}
    try:
        full = {**body, "decision_hash": h(body)}
    except rfc8785.CanonicalizationError:
        full = {**body, "decision_hash": "grundwerk:decision:v4:sha256:" + "0" * 64}   # not serializable at all
    text = json.dumps(full, ensure_ascii=True, allow_nan=False).encode("utf-8")
    bad.append({"name": name, "rule": rule, "json_base64": base64.b64encode(text).decode()})

json.dump({"tag": "grundwerk:decision:v4",
           "note": "computed without grundwerk: the rfc8785 package (RFC 8785/JCS) and hashlib; SHA-256 over tag + 0x00 "
                   "+ JCS bytes; valid vectors checked against the RFC author's JavaScript canonicalize (tests/js). "
                   "Invalid vectors break one v4 rule each (docs/decision-hash.md) and must not verify.",
           "vectors": out, "invalid": bad}, open(sys.argv[1], "w", encoding="utf-8"), ensure_ascii=False, indent=1)
for v in out:
    print(v["name"], v["decision_hash"][29:45])
print(len(out), "valid,", len(bad), "invalid")
