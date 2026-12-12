"""Writes tests/fixtures/legacy-store-0.1.3.json: an authority store as Grundwerk 0.1.3 wrote it,
with the identifiers and names that 0.1.3 accepted and 0.1.4 no longer accepts for new input.

Run with the v0.1.3 source on the path (not the current one), against the test Redis:

    git worktree add /tmp/gw-013 v0.1.3
    PYTHONPATH=/tmp/gw-013/src python tests/fixtures/make_legacy_store.py tests/fixtures/legacy-store-0.1.3.json

The file holds every Redis key of the authority as plain values (hashes, sets, lists, strings),
not Redis DUMP payloads, so it loads into any Redis version. It contains test-only credentials
(their tokens are in the file, under "tokens") - never real ones."""
import base64
import json
import os
import sys

import redis

import grundwerk
from grundwerk import Authority, Policy, RedisStore, Scope
from grundwerk.nodes import Registry

URL = os.environ.get("GRUNDWERK_TEST_REDIS", "redis://127.0.0.1:6396/15")
AID = "aut_0000000000000013"
CLOCK = [1_765_500_000.0]


def clock():
    CLOCK[0] += 1.0
    return CLOCK[0]


def main(out):
    assert grundwerk.__version__ == "0.1.3", f"run with the v0.1.3 source, not {grundwerk.__version__}"
    client = redis.Redis.from_url(URL)
    for k in client.scan_iter("{gw:" + AID + "}*"):
        client.delete(k)
    # NB: "café" is a legacy (non-ASCII) policy domain - accepted by 0.1.3's isalnum() rule
    test = Policy(domain="test", administers={"test.admin": {"test.admin", "test.runner"}},
                  bootstrap_role="test.admin", version="test-roles/1")
    cafe = Policy(domain="café", administers={"café.admin": {"café.admin", "café.runner"}},
                  bootstrap_role="café.admin", version="cafe-roles/1")
    store = RedisStore(client, AID, create=True)
    a = Authority(store, test, clock=clock)
    admin, token = a.bootstrap("root‮")                     # a bidirectional override in a label
    runner = a.create_principal(token, "service", "runner\n")      # a control character in a label
    cafe_cred, cafe_token = a.register_domain(token, cafe, admin)
    a.grant(cafe_token, runner, "café.runner", Scope())
    nfc = a.create_group(token, "Ärzte")                       # Ärzte, NFC
    nfd = a.create_group(token, "Ärzte")                      # Ärzte, NFD - a distinct group in 0.1.3
    a.create_group(token, "admins ")                                # trailing whitespace
    a.add_member(token, nfc, runner)
    reg = Registry(a)
    a.grant(token, admin, "grundwerk.node.enroll", Scope())
    _, code = reg.create_enrollment(token, "gpu-a\n")               # K1: accepted by _SAFE.match
    node, node_token = reg.enroll(code, "gpu-a", [{"kind": "gpu", "id": "gpu-0\n", "model": "H200",
                                                   "memory_mb": 1000, "index": 0}])
    runner_cred, runner_token = a.issue_credential(cafe_token, runner)
    decision = a.check(runner_token, Scope(), ["café.runner"])
    assert decision.outcome == "allowed", decision
    data = {}
    for k in sorted(client.scan_iter("{gw:" + AID + "}*")):
        t = client.type(k).decode()
        v = (client.hgetall(k) if t == "hash" else sorted(client.smembers(k)) if t == "set"
             else client.lrange(k, 0, -1) if t == "list" else client.get(k))
        enc = (lambda b: base64.b64encode(b).decode())
        data[k.decode()] = {"type": t, "value": ({enc(f): enc(x) for f, x in v.items()} if t == "hash"
                                                 else [enc(x) for x in v] if t in ("set", "list") else enc(v))}
    with open(out, "w") as f:
        json.dump({"written_by": "grundwerk " + grundwerk.__version__, "authority_id": AID,
                   "ids": {"admin": admin, "runner": runner, "group_nfc": nfc, "group_nfd": nfd, "node": node},
                   "tokens": {"admin": token, "cafe_admin": cafe_token, "runner": runner_token},
                   "policies": {"test": test.digest, "café": cafe.digest},
                   "decision": decision.to_dict(), "keys": data}, f, indent=1, ensure_ascii=True, sort_keys=True)
    for k in client.scan_iter("{gw:" + AID + "}*"):
        client.delete(k)
    print(out, len(data), "keys")


if __name__ == "__main__":
    main(sys.argv[1])
