"""Loads tests/fixtures/legacy-store-0.1.3.json - a store written by Grundwerk 0.1.3 (see
fixtures/make_legacy_store.py) - into the test Redis, and dumps a store's keys for comparisons."""
import base64
import json
import os

FIXTURE = os.path.join(os.path.dirname(__file__), "fixtures", "legacy-store-0.1.3.json")


def fixture():
    with open(FIXTURE) as f:
        return json.load(f)


def load(client):
    """Writes the fixture's keys (refusing to overwrite) and returns the fixture."""
    fx = fixture()
    dec = base64.b64decode
    for key, entry in fx["keys"].items():
        assert not client.exists(key), f"{key} exists - refusing to overwrite"
        t, v = entry["type"], entry["value"]
        if t == "hash":
            client.hset(key, mapping={dec(f): dec(x) for f, x in v.items()})
        elif t == "set":
            client.sadd(key, *[dec(x) for x in v])
        elif t == "list":
            client.rpush(key, *[dec(x) for x in v])
        else:
            client.set(key, dec(v))
    return fx


def dump(client, authority_id):
    out = {}
    for k in client.scan_iter("{gw:" + authority_id + "}*"):
        t = client.type(k).decode()
        out[k] = (t, client.hgetall(k) if t == "hash" else sorted(client.smembers(k)) if t == "set"
                  else client.lrange(k, 0, -1) if t == "list" else client.get(k))
    return out
