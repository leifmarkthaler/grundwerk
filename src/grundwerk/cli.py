"""grundwerk - administration of a Grundwerk authority.

Where the authority lives - one of:
  --data-dir DIR    managed mode (GRUNDWERK_DATA_DIR): Grundwerk's own Redis in DIR. Commands use the
                    running service's Redis, or start it for the command when no service runs.
  --redis URL       external mode (GRUNDWERK_REDIS): an operator-run Redis, Grundwerk's alone;
                    --authority ID (GRUNDWERK_AUTHORITY) when it holds several authorities.

    grundwerk --data-dir DIR init                      a new authority in a new data directory
    grundwerk --data-dir DIR serve                     run the service (until SIGTERM / Ctrl-C)
    grundwerk bootstrap "Leif" [--policy policy.json]  the first administrator (token shown once)
    grundwerk provision --handover FILE [--policy app.json] [--legacy-token-file F] [--owner ID]
                                                       an application's first start: administrator, its
                                                       service, its legacy token - atomic, restartable
    grundwerk check --namespace research --role runner may GRUNDWERK_TOKEN act as runner there?
    grundwerk export | new-generation                  installation administrators
    grundwerk backup --output FILE.tar.gz              a verified backup archive (0600)
    grundwerk backup verify FILE.tar.gz [--full]       checksums, or a real test restore
    grundwerk restore --input FILE.tar.gz [--replace]  restored authorities serve nothing until:
    grundwerk recover --handover FILE --acknowledge-grants-as-of-backup [--keep-credentials] [--reissue ID]
    grundwerk migrate --backup FILE.tar.gz             to the current schema
    grundwerk doctor                                   reads only; exit 0 ok, 1 warnings, 2 errors
    grundwerk node-enrollment --url https://ctl:8443 --label h200 --out bundle.json [--reenroll NODE]
    grundwerk node enroll --bundle bundle.json --data-dir NODEDIR --label h200 [--resources res.json]
    grundwerk node run --data-dir NODEDIR [--interval 15] [--once]   |   grundwerk node rotate --data-dir NODEDIR

Policies: Grundwerk's own (`grundwerk.admin`, `grundwerk.decide.<domain>`) always; an application's
(`--policy app.json` at bootstrap: {"domain", "administers", "bootstrap_role", "version"}, every
role prefixed with the domain) registered with it - without one, an infrastructure-only authority.
Later commands use the store's registered policies.
Tokens come from GRUNDWERK_TOKEN, never from arguments (they would land in shell history).
`recover` asks for no token: it is authenticated by access to the store itself (the data
directory, or the Redis credentials) - a restored store may hold tokens revoked since the backup."""
import argparse
import contextlib
import json
import os
import sys
import time

from . import archive, doctor, provision, recovery, service
from .authority import Authority, NotAuthorized, Policy
from .managed import ManagedError, ManagedRedis
from .migrations import SchemaError
from .scope import Scope
from .store import RedisStore, Unavailable
from . import ids

def _client(url: str):
    import redis
    return redis.Redis.from_url(url, socket_timeout=10)


def _authorities(client) -> list:
    return sorted(k.decode()[len("{gw:"):k.decode().index("}")] for k in client.scan_iter("{gw:auth_*}:meta"))


@contextlib.contextmanager
def _store(a):
    """(store, data_dir) of the addressed authority."""
    if a.data_dir:
        with service.local(a.data_dir) as (_, store):
            yield store, a.data_dir
        return
    client = _client(a.redis)
    aid = a.authority
    if not aid:
        found = _authorities(client)
        if len(found) != 1:
            sys.exit(f"{len(found)} authorities in {a.redis} - name one with --authority" if found
                     else f"no authority in {a.redis} - grundwerk init")
        aid = found[0]
    yield RedisStore(client, aid), None


def _authority(store, policy=None, for_migration=False) -> Authority:
    """The registered policies come from the store; `policy` (bootstrap) is registered with it."""
    return Authority(store, *([policy] if policy else []), for_migration=for_migration)


def _token() -> str:
    t = os.environ.get("GRUNDWERK_TOKEN")
    if not t:
        sys.exit("set GRUNDWERK_TOKEN")
    return t


def _out(obj) -> None:
    print(json.dumps(obj, indent=1))


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="grundwerk", description=__doc__.split("\n\n")[0])
    p.add_argument("--data-dir", default=os.environ.get("GRUNDWERK_DATA_DIR"))
    p.add_argument("--redis", default=os.environ.get("GRUNDWERK_REDIS", "redis://127.0.0.1:6379/0"))
    p.add_argument("--authority", default=os.environ.get("GRUNDWERK_AUTHORITY"))
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init")
    sv = sub.add_parser("serve")
    sv.add_argument("--api-socket", help="the API socket outside the data directory (default DIR/api.sock, 0600)")
    sv.add_argument("--api-group", help="an OS group that may use the API socket (0660) - e.g. Gleitzeit's user's")
    sv.add_argument("--listen", help="HOST:PORT - the TLS listener for node agents (restricted endpoints)")
    sv.add_argument("--tls-hostname", action="append", help="a name nodes connect to (verified); default the host")
    b = sub.add_parser("bootstrap")
    b.add_argument("label")
    b.add_argument("--policy", help="the application's policy as JSON (default: a generic one)")
    pv = sub.add_parser("provision")
    pv.add_argument("--handover", required=True, help="0600 file with the new tokens (reused by a rerun)")
    pv.add_argument("--policy", help="the application's policy (JSON)")
    pv.add_argument("--admin-label", default="administrator")
    pv.add_argument("--service-label")
    pv.add_argument("--legacy-token-file", help="a file holding the application's old shared token")
    pv.add_argument("--owner", help="the provisioning application installation's id (owner.json)")
    c = sub.add_parser("check")
    for f in ("namespace", "node", "kind", "id"):
        c.add_argument(f"--{f}")
    c.add_argument("--role", action="append", required=True)
    sub.add_parser("export")
    sub.add_parser("new-generation")
    bk = sub.add_parser("backup")
    bk.add_argument("--output")
    bks = bk.add_subparsers(dest="backup_cmd")
    v = bks.add_parser("verify")
    v.add_argument("file")
    v.add_argument("--full", action="store_true", help="a real test restore into a throwaway redis-server")
    r = sub.add_parser("restore")
    r.add_argument("--input", required=True)
    r.add_argument("--replace", action="store_true")
    rc = sub.add_parser("recover")
    rc.add_argument("--handover", required=True, help="a new file (0600): the replacement credentials")
    rc.add_argument("--acknowledge-grants-as-of-backup", action="store_true")
    rc.add_argument("--keep-credentials", action="store_true", help="explicit, logged exception: no rotation")
    rc.add_argument("--reissue", action="append", help="principal ids (default: the bootstrap administrator)")
    la = sub.add_parser("local-admin", help="no usable infrastructure administrator left: issue one locally")
    la.add_argument("principal")
    la.add_argument("--handover", required=True)
    m = sub.add_parser("migrate")
    m.add_argument("--backup", required=True, help="a new archive: taken and verified before the migration")
    sub.add_parser("doctor")
    ne = sub.add_parser("node-enrollment", help="an enrollment code in a bundle for a node (0600 file)")
    ne.add_argument("--url", required=True, help="the controller's https URL nodes connect to")
    ne.add_argument("--label", required=True)
    ne.add_argument("--out", required=True)
    ne.add_argument("--expires-in", type=float, default=900.0)
    ne.add_argument("--reenroll", help="an existing node id (re-enrollment)")
    nd = sub.add_parser("node", help="the node agent")
    nds = nd.add_subparsers(dest="node_cmd", required=True)
    nde = nds.add_parser("enroll")
    nde.add_argument("--bundle", required=True)
    nde.add_argument("--data-dir", dest="node_dir", required=True)
    nde.add_argument("--label", required=True)
    nde.add_argument("--resources", help="the local allowlist of descriptors (JSON list)")
    ndr = nds.add_parser("run")
    ndr.add_argument("--data-dir", dest="node_dir", required=True)
    ndr.add_argument("--interval", type=float, default=15.0)
    ndr.add_argument("--once", action="store_true")
    ndo = nds.add_parser("rotate")
    ndo.add_argument("--data-dir", dest="node_dir", required=True)
    a = p.parse_args(argv)
    try:
        return _run(a) or 0
    except (Unavailable, ManagedError) as e:
        sys.exit(f"unavailable: {e}")
    except NotAuthorized as e:
        sys.exit(f"refused: {e}")
    except (SchemaError, ValueError, FileExistsError, recovery.RecoveryError, provision.ProvisionError) as e:
        sys.exit(str(e))
    except PermissionError as e:                     # an invalid enrollment code and the like
        sys.exit(str(e))
    except RuntimeError as e:                        # the node agent: AgentError
        if type(e).__name__ != "AgentError":
            raise
        sys.exit(str(e))


def _run(a) -> int:
    if a.cmd == "init":
        if a.data_dir:
            _out(service.init(a.data_dir))
        else:
            aid = a.authority or ids.new_id("authority")
            RedisStore(_client(a.redis), aid, create=True)
            print(aid)
    elif a.cmd == "serve":
        if not a.data_dir:
            sys.exit("serve needs --data-dir (managed mode)")
        service.serve(a.data_dir, ready=lambda info: print(json.dumps({"serving": info}), flush=True),
                      api_socket=a.api_socket, api_group=a.api_group, listen=a.listen,
                      tls_hostnames=a.tls_hostname)
    elif a.cmd == "restore":
        return _restore(a)
    elif a.cmd == "node":
        from .agent import Agent
        agent = Agent(a.node_dir)
        if a.node_cmd == "enroll":
            _out(agent.enroll(a.bundle, a.label, a.resources))
        elif a.node_cmd == "run":
            _out(agent.run(a.interval, once=a.once))
        else:
            _out(agent.rotate())
    elif a.cmd == "backup" and a.backup_cmd == "verify":
        _out(archive.verify(a.file, full=a.full))
    else:
        with _store(a) as (store, data_dir):
            return _with_store(a, store, data_dir)
    return 0


def _with_store(a, store, data_dir) -> int:
    if a.cmd == "provision":
        policy = Policy.from_dict(json.load(open(a.policy))) if a.policy else None
        legacy = open(a.legacy_token_file).read().strip() if a.legacy_token_file else None
        _out(provision.provision(store, a.handover, a.admin_label, policy, a.service_label, legacy, a.owner,
                                 data_dir))
        print(f"tokens in {a.handover} (0600) - the provisioner stores them, then deletes the file", file=sys.stderr)
    elif a.cmd == "bootstrap":
        policy = Policy.from_dict(json.load(open(a.policy))) if a.policy else None
        pid, token = _authority(store, policy).bootstrap(a.label)
        _out({"principal": pid, "token": token, "note": "shown once - store it now"})
    elif a.cmd == "check":
        d = _authority(store).check(_token(), Scope(namespace=a.namespace, node=a.node, kind=a.kind, id=a.id), a.role)
        _out(d.to_dict())
        return 0 if d.allowed else 1
    elif a.cmd == "export":
        _out(_authority(store).export(_token()))
    elif a.cmd == "new-generation":
        print(_authority(store).new_generation(_token()))
    elif a.cmd == "backup":
        if not a.output:
            sys.exit("backup --output FILE.tar.gz, or backup verify FILE")
        _authority(store).export(_token())                     # an installation administrator's act
        summary = archive.create(store, a.output)
        checked = archive.verify_best(store, a.output)
        if data_dir:
            _record_backup(data_dir, a.output, checked["level"])
        _out({**summary, "verified": checked["level"],
              "note": "contains credential verifiers and the whole identity state - store it protected"})
    elif a.cmd == "recover":
        _out(recovery.recover(store, a.handover, acknowledge_grants=a.acknowledge_grants_as_of_backup,
                              keep_credentials=a.keep_credentials, reissue=a.reissue))
        print(f"the replacement credentials are in {a.handover} (0600) - hand them over, then delete it",
              file=sys.stderr)
    elif a.cmd == "node-enrollment":
        from .nodes import Registry
        from . import tls
        if not data_dir:
            sys.exit("node-enrollment needs --data-dir (the controller's CA is there)")
        ca = os.path.join(data_dir, "tls", "ca.pem")
        if not os.path.exists(ca):
            sys.exit("no CA yet - start the controller once with serve --listen")
        code_id, code = Registry(_authority(store)).create_enrollment(_token(), a.label, a.expires_in, a.reenroll)
        bundle = tls.enrollment_bundle(a.url, code, ca)
        fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(bundle, f)
        _out({"enrollment": code_id, "bundle": a.out, "note": "carry it to the node; it is single-use"})
    elif a.cmd == "local-admin":
        _out(recovery.local_admin(store, a.principal, a.handover))
    elif a.cmd == "migrate":
        _out(_authority(store, for_migration=True).migrate(_token(), a.backup))
    elif a.cmd == "doctor":
        findings = doctor.examine(store.client, store.authority_id, data_dir)
        _out(findings)
        return doctor.severity(findings)
    return 0


def _record_backup(data_dir: str, path: str, level: str) -> None:
    target = os.path.join(data_dir, "backups.json")
    fd = os.open(target + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"last": {"path": os.path.abspath(path), "created_at": time.time(), "level": level}}, f)
    os.replace(target + ".tmp", target)


def _restore(a) -> int:
    if not a.data_dir:
        _out(archive.restore(_client(a.redis), a.input, replace=a.replace))
        return 0
    managed, lock = ManagedRedis(a.data_dir), service.Lock(a.data_dir)
    if not lock.acquire():
        sys.exit(f"{a.data_dir} is in use - stop the service before restoring")
    try:
        manifest = archive.verify(a.input)
        recorded = managed.recorded_authority()
        if recorded and recorded["authority_id"] != manifest["authority_id"]:
            sys.exit(f"{a.data_dir} holds authority {recorded['authority_id']}, the archive {manifest['authority_id']}")
        with managed:
            result = archive.restore(managed.client(), a.input, replace=a.replace)
            meta = RedisStore(managed.client(), result["authority_id"]).run(lambda t: t.meta())
        if not recorded:
            managed.record_authority(meta)
        _out(result)
        print("restored - it serves nothing until: grundwerk --data-dir ... recover --handover FILE "
              "--acknowledge-grants-as-of-backup", file=sys.stderr)
    finally:
        lock.release()
    return 0


if __name__ == "__main__":
    sys.exit(main())
