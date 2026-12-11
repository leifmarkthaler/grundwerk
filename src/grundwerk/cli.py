"""grundwerk - a minimal administration command line for an authority in Grundwerk's Redis.

    grundwerk init                                   # a new authority (prints its id)
    grundwerk bootstrap "Leif" [--policy policy.json]   # the first administrator (prints the token once)
    grundwerk check --namespace research --role runner  # may GRUNDWERK_TOKEN act as runner there?
    grundwerk export                                 # everything but secrets, as JSON (administrators)
    grundwerk new-generation                         # after restoring a backup, before it serves

Where: --redis (or GRUNDWERK_REDIS, default redis://127.0.0.1:6379/0) - Grundwerk's own Redis,
never Gleitzeit's; --authority (or GRUNDWERK_AUTHORITY) - optional when the Redis holds exactly
one authority.

The policy (which roles administer what) belongs to the application and is bound to the store
at bootstrap: every later command uses the store's own policy. `bootstrap --policy policy.json`
sets it ({"administers": {role: [grantable roles]}, "bootstrap_role": ..., "version": ...});
without, a generic one (`admin` administers everything, `ns-admin` grants `runner`/`viewer`).
Tokens are read from GRUNDWERK_TOKEN, never from arguments (they would land in shell history).
Backups are Redis backups (docs/identity.md): restore, then `new-generation`."""
import argparse
import json
import os
import sys

from .authority import Authority, Policy
from .scope import Scope
from .store import RedisStore, Unavailable
from . import ids

GENERIC = Policy(administers={"admin": {"admin", "ns-admin", "runner", "viewer"}, "ns-admin": {"runner", "viewer"}},
                 bootstrap_role="admin", version="grundwerk-generic/1")


def _client(url: str):
    try:
        import redis
    except ImportError:
        sys.exit("pip install 'grundwerk[redis]'")
    return redis.Redis.from_url(url, socket_timeout=10)


def _authorities(client) -> list:
    out = []
    for key in client.scan_iter("{gw:auth_*}:meta"):
        k = key.decode() if isinstance(key, bytes) else key
        out.append(k[len("{gw:"):k.index("}")])
    return sorted(out)


def _open(a, policy: Policy = None) -> Authority:
    client = _client(a.redis)
    aid = a.authority
    if not aid:
        found = _authorities(client)
        if len(found) != 1:
            sys.exit(f"{len(found)} authorities in {a.redis} - name one with --authority" if found
                     else f"no authority in {a.redis} - grundwerk init")
        aid = found[0]
    raw = client.hget("{gw:" + aid + "}:meta", "policy")
    bound = Policy.from_dict(json.loads(raw)) if raw else None
    return Authority(RedisStore(client, aid), bound or policy or GENERIC)


def _token() -> str:
    t = os.environ.get("GRUNDWERK_TOKEN")
    if not t:
        sys.exit("set GRUNDWERK_TOKEN")
    return t


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="grundwerk", description=__doc__.split("\n\n")[0])
    p.add_argument("--redis", default=os.environ.get("GRUNDWERK_REDIS", "redis://127.0.0.1:6379/0"))
    p.add_argument("--authority", default=os.environ.get("GRUNDWERK_AUTHORITY"))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    b = sub.add_parser("bootstrap")
    b.add_argument("label")
    b.add_argument("--policy", help="the application's policy as JSON (default: a generic one)")
    c = sub.add_parser("check")
    for f in ("namespace", "node", "kind", "id"):
        c.add_argument(f"--{f}")
    c.add_argument("--role", action="append", required=True)
    sub.add_parser("export")
    sub.add_parser("new-generation")
    a = p.parse_args(argv)
    try:
        if a.cmd == "init":
            aid = a.authority or ids.new_id("authority")
            RedisStore(_client(a.redis), aid)
            print(aid)
        elif a.cmd == "bootstrap":
            policy = Policy.from_dict(json.load(open(a.policy))) if a.policy else None
            pid, token = _open(a, policy).bootstrap(a.label)
            print(json.dumps({"principal": pid, "token": token, "note": "shown once - store it now"}, indent=1))
        elif a.cmd == "check":
            d = _open(a).check(_token(), Scope(namespace=a.namespace, node=a.node, kind=a.kind, id=a.id), a.role)
            print(json.dumps(d.to_dict(), indent=1))
            return 0 if d.allowed else 1
        elif a.cmd == "export":
            print(json.dumps(_open(a).export(_token()), indent=1))
        elif a.cmd == "new-generation":
            print(_open(a).new_generation(_token()))
    except Unavailable as e:
        sys.exit(f"unavailable: {e}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
