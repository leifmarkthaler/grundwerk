"""Recovery of a restored authority (decision 0010) - restoring is a security act: a backup brings
back what was revoked after it was taken. A restored store (archive.restore) is marked
`recovery_required` and serves nothing until recovered.

    recover(store, handover="...", acknowledge_grants=True)

Authentication: the protected local administrative trust boundary - whoever can reach the store
(Grundwerk's data directory in managed mode, its Redis credentials in external mode) can do
anything to it anyway. No token is asked for on purpose: the restored store may hold tokens that
were revoked after the backup.

What it does, crash-safe and resumable:
1. Generate replacement credentials (by default for the bootstrap administrator; others named) and
   write them to the handover file - created exclusively, 0600, fsynced. Record the file in the store.
   A rerun finds the file and reuses it.
2. One transaction: the replacement credentials (verifiers only), **every other credential revoked**
   (unless keep_credentials - an explicit, logged exception for a controlled migration), a new
   generation, the recovery mark cleared, a log entry with the backup's revision. A crash before it:
   rerun; after it: done - the handover file still holds the tokens for whoever takes them over.
Grants and memberships come back as they were at the backup - they cannot be reconciled from a store
that no longer has later ones - so the caller must acknowledge that explicitly. Other principals get
new credentials individually afterwards."""
import json
import os
import secrets
import time
from typing import Dict, List, Optional

from . import ids
from .authority import INFRA_ADMIN, TOKEN_PREFIX, Policy, _verifier, infra_policy
from .scope import INSTALLATION
from .store import RedisStore


class RecoveryError(RuntimeError):
    pass


def _write_handover(path: str, content: Dict) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(content, f)
        f.flush()
        os.fsync(f.fileno())


def recover(store: RedisStore, handover: str, acknowledge_grants: bool = False, keep_credentials: bool = False,
            reissue: Optional[List[str]] = None, clock=time.time) -> Dict:
    meta = store.run(lambda t: t.meta())
    pending = meta.get("recovery_required")
    if not pending:
        raise RecoveryError("no recovery pending - this store was not restored from a backup")
    if not acknowledge_grants:
        raise RecoveryError(f"grants and memberships are restored as of the backup (revision "
                            f"{pending['backup_revision']}); changes made after it are lost - acknowledge that "
                            f"(acknowledge_grants=True / --acknowledge-grants-as-of-backup)")
    every_role = _every_role(meta)
    progress = meta.get("recovery_progress")

    # phase 1 - the replacement credentials, handed over through a file before they exist in the store
    if progress is None:
        principals = reissue or ([meta["bootstrap_admin"]] if meta.get("bootstrap_admin") else [])
        if not principals:
            raise RecoveryError("no principal to reissue a credential for - name one (reissue=[...])")
        known = store.run(lambda t: {p: t.get("principals", p) for p in principals})
        missing = [p for p, rec in known.items() if not rec]
        if missing:
            raise RecoveryError(f"not in the restored store: {missing}")
        if os.path.exists(handover):
            with open(handover) as f:
                content = json.load(f)                       # a crash between the file and the record
            if content.get("authority_id") != store.authority_id:
                raise RecoveryError(f"{handover} belongs to another authority")
        else:
            content = {"authority_id": store.authority_id, "created_at": clock(),
                       "credentials": [{"principal": p, "credential_id": ids.new_id("credential"),
                                        "token": None} for p in principals]}
            for c in content["credentials"]:
                c["token"] = f"{TOKEN_PREFIX}.{c['credential_id']}.{secrets.token_urlsafe(32)}"
            _write_handover(handover, content)

        def record(txn):
            txn.set_meta("recovery_progress", {"handover": handover,
                                               "credentials": [c["credential_id"] for c in content["credentials"]]})
        store.run(record, write=True, recovery=True)
    else:
        if progress["handover"] != handover:
            raise RecoveryError(f"a recovery is in progress with the handover file {progress['handover']} - "
                                f"continue with that file")
        with open(handover) as f:
            content = json.load(f)
        if [c["credential_id"] for c in content["credentials"]] != progress["credentials"]:
            raise RecoveryError(f"{handover} does not match the recovery in progress")

    # phase 2 - one transaction
    new_ids = {c["credential_id"] for c in content["credentials"]}

    def finish(txn):
        revoked = 0
        for cid, c in txn.all("credentials").items():
            if cid in new_ids or c.get("revoked_at") is not None or keep_credentials:
                continue
            txn.put("credentials", cid, {**c, "revoked_at": clock(), "revoked_by": "recovery"})
            revoked += 1
        for c in content["credentials"]:
            if txn.get("credentials", c["credential_id"]):
                continue
            secret = c["token"].split(".", 2)[2]
            txn.put("credentials", c["credential_id"], {
                "id": c["credential_id"], "principal_id": c["principal"], "verifier": _verifier(secret),
                "scope": INSTALLATION.to_dict(), "ceiling": [{"scope": INSTALLATION.to_dict(),
                                                               "roles": every_role}],
                "created_at": clock(), "created_by": "recovery", "expires_at": None, "revoked_at": None})
            txn.index_add(f"credentials_of:{c['principal']}", c["credential_id"])
        from .nodes import Registry
        inventory = Registry.recovery_inventory(txn, clock, credentials_revoked=not keep_credentials)
        generation = ids.new_id("generation")
        txn.set_meta("generation", generation)
        txn.set_meta("recovery_required", None)
        txn.set_meta("recovery_progress", None)
        txn.log({"at": clock(), "actor": "local-recovery", "op": "store.recover", "target": store.authority_id,
                 "details": {"backup_revision": pending["backup_revision"],
                             "backup_generation": pending["backup_generation"],
                             "restored_at": pending["restored_at"], "generation": generation,
                             "revoked": revoked, "kept_credentials": keep_credentials,
                             "grants_acknowledged_as_of_backup": True,
                             "issued": sorted(new_ids), "nodes": inventory}})
        return {"generation": generation, "revoked": revoked, "issued": sorted(new_ids), "nodes": inventory}
    result = store.run(finish, write=True, recovery=True)
    return {**result, "handover": handover, "kept_credentials": keep_credentials}


def _every_role(meta: Dict) -> List[str]:
    apps = {d: Policy.from_dict(v) for d, v in (meta.get("policies") or {}).items()}
    pols = [infra_policy(apps), *apps.values()]
    return sorted(set().union(*(p.roles for p in pols)))


def local_admin(store: RedisStore, principal_id: str, handover: str, clock=time.time) -> Dict:
    """The documented local recovery when no usable infrastructure administrator is left (every
    one disabled, or their credentials revoked): authenticated, like `recover`, by access to the
    store itself. Gives `principal_id` grundwerk.admin on the installation if it lacks it, issues a
    credential with the whole ceiling into a new 0600 handover file, and logs it."""
    meta = store.run(lambda t: t.meta())
    every_role = _every_role(meta)
    cid = ids.new_id("credential")
    token = f"{TOKEN_PREFIX}.{cid}.{secrets.token_urlsafe(32)}"
    _write_handover(handover, {"authority_id": store.authority_id, "created_at": clock(),
                               "credentials": [{"principal": principal_id, "credential_id": cid, "token": token}]})

    def tx(txn):
        p = txn.get("principals", principal_id)
        if not p:
            raise RecoveryError(f"no principal {principal_id}")
        if p["status"] != "active":
            txn.put("principals", principal_id, {**p, "status": "active"})
        holds = any((txn.get("grants", g) or {}).get("role") == INFRA_ADMIN and
                    (txn.get("grants", g) or {}).get("scope") == {} for g in txn.members(f"grants_of:{principal_id}"))
        if not holds:
            gid = ids.new_id("grant")
            txn.put("grants", gid, {"id": gid, "subject": principal_id, "role": INFRA_ADMIN, "scope": {},
                                    "created_at": clock(), "created_by": "local-recovery"})
            txn.index_add(f"grants_of:{principal_id}", gid)
        txn.put("credentials", cid, {"id": cid, "principal_id": principal_id,
                                     "verifier": _verifier(token.split(".", 2)[2]), "scope": {},
                                     "ceiling": [{"scope": {}, "roles": every_role}], "created_at": clock(),
                                     "created_by": "local-recovery", "expires_at": None, "revoked_at": None})
        txn.index_add(f"credentials_of:{principal_id}", cid)
        txn.log({"at": clock(), "actor": "local-recovery", "op": "store.local_admin", "target": principal_id,
                 "details": {"credential": cid, "granted_admin": not holds}})
    store.run(tx, write=True)
    return {"principal": principal_id, "credential": cid, "handover": handover}
