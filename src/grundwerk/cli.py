"""grundwerk - a minimal administration command line for a SQLite authority.

    grundwerk init identity.db                       # a new authority (prints its id)
    grundwerk bootstrap identity.db "Leif"           # the first administrator (prints the token once)
    grundwerk check identity.db --namespace research --role runner     # token from GRUNDWERK_TOKEN
    grundwerk export identity.db                     # everything but secrets, as JSON
    grundwerk backup identity.db copy.db             # a consistent copy
    grundwerk new-generation identity.db             # after restoring a backup, before it serves

The policy (which roles administer what) belongs to the application and is bound to the
store at bootstrap: every later command uses the store's own policy. `bootstrap --policy
policy.json` sets it ({"administers": {role: [grantable roles]}, "bootstrap_role": ...,
"version": ...}); without, a generic one (`admin` administers everything, `ns-admin`
grants `runner`/`viewer`).
Tokens are read from GRUNDWERK_TOKEN, never from arguments (they would land in shell history)."""
import argparse
import json
import os
import sqlite3
import sys

from .authority import Authority, Policy
from .scope import Scope
from .store import SqliteStore
from . import ids

GENERIC = Policy(administers={"admin": {"admin", "ns-admin", "runner", "viewer"}, "ns-admin": {"runner", "viewer"}},
                 bootstrap_role="admin", version="grundwerk-generic/1")


def _open(path: str, policy: Policy = None) -> Authority:
    if not os.path.exists(path):
        sys.exit(f"{path}: no such store - grundwerk init {path}")
    with sqlite3.connect(path) as c:
        meta = dict(c.execute("SELECT name, value FROM meta"))
    if "authority_id" not in meta:
        sys.exit(f"{path}: not a grundwerk store")
    bound = Policy.from_dict(json.loads(meta["policy"])) if "policy" in meta else None
    return Authority(SqliteStore(path, json.loads(meta["authority_id"])), bound or policy or GENERIC)


def _token() -> str:
    t = os.environ.get("GRUNDWERK_TOKEN")
    if not t:
        sys.exit("set GRUNDWERK_TOKEN")
    return t


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="grundwerk", description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").add_argument("store")
    b = sub.add_parser("bootstrap")
    b.add_argument("store")
    b.add_argument("label")
    b.add_argument("--policy", help="the application's policy as JSON (default: a generic one)")
    c = sub.add_parser("check")
    c.add_argument("store")
    c.add_argument("--namespace")
    c.add_argument("--node")
    c.add_argument("--kind")
    c.add_argument("--id")
    c.add_argument("--role", action="append", required=True)
    sub.add_parser("export").add_argument("store")
    k = sub.add_parser("backup")
    k.add_argument("store")
    k.add_argument("target")
    sub.add_parser("new-generation").add_argument("store")
    a = p.parse_args(argv)

    if a.cmd == "init":
        if os.path.exists(a.store):
            sys.exit(f"{a.store} exists")
        aid = ids.new_id("authority")
        SqliteStore(a.store, aid)
        print(aid)
    elif a.cmd == "bootstrap":
        policy = Policy.from_dict(json.load(open(a.policy))) if a.policy else None
        pid, token = _open(a.store, policy).bootstrap(a.label)
        print(json.dumps({"principal": pid, "token": token, "note": "shown once - store it now"}, indent=1))
    elif a.cmd == "check":
        d = _open(a.store).check(_token(), Scope(namespace=a.namespace, node=a.node, kind=a.kind, id=a.id), a.role)
        print(json.dumps(d.to_dict(), indent=1))
        return 0 if d.allowed else 1
    elif a.cmd == "export":
        print(json.dumps(_open(a.store).export(), indent=1))
    elif a.cmd == "backup":
        _open(a.store).store.backup(a.target)
        print(f"backup written to {a.target} - restore: open it, then grundwerk new-generation {a.target}")
    elif a.cmd == "new-generation":
        print(_open(a.store).new_generation(_token()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
