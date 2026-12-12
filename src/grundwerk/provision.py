"""Provisioning: the first start of a Grundwerk for an application (decision 0008; docs/design/
server-draft.md 8.1.3 and 8.4) - atomic, restartable at every point.

    provision(store, handover, policy=gleitzeit_policy, legacy_token=old_installation_token,
              owner="<gleitzeit installation id>")

Creates, on an empty authority:
- the **human administrator**: `grundwerk.admin` and the application's bootstrap role (two grants);
- the application's **service principal**: only `grundwerk.decide.<domain>` - it asks for decisions,
  it administers nothing;
- optionally the **legacy credential**: today's shared installation token, imported as a deprecated
  credential of its own *service* principal that keeps the application capability it had (the
  application's bootstrap role) and never any `grundwerk.*` role. Its clients keep working; rotate it
  away when they are reconfigured (revoke it like any credential).

Phases:
1. Every id and secret is generated and written to `handover` - created exclusively, 0600, fsynced -
   before anything exists in the store.
2. One transaction creates everything. It refuses unless the authority is empty, or already holds
   exactly the principals of this handover file (a rerun after a crash completes; no other file can
   initialize it again).
3. The provisioner reads the file, keeps the tokens in its own private state and deletes the file.
A lost file after phase 2: `grundwerk local-admin` (local trust) issues a new administrator credential.

`owner`, with a data directory, writes `owner.json` - which application installation provisioned this
Grundwerk; it may stop only an instance it provisioned (and then only after checking the running
process's identity)."""
import json
import os
import secrets
import time
from typing import Dict, Optional

from . import ids, names
from .authority import INFRA, INFRA_ADMIN, Authority, Policy, _verifier
from .scope import INSTALLATION
from .store import RedisStore


class ProvisionError(RuntimeError):
    pass


def _plan(policy: Optional[Policy], admin_label: str, service_label: Optional[str], legacy: bool) -> Dict:
    def cred():
        return {"credential_id": ids.new_id("credential"), "secret": secrets.token_urlsafe(32)}
    plan = {"admin": {"principal": ids.new_id("human"), "label": admin_label, **cred()}}
    if policy:
        plan["service"] = {"principal": ids.new_id("service"), "label": service_label or f"{policy.domain} service",
                           **cred()}
        if legacy:
            plan["legacy"] = {"principal": ids.new_id("service"), "label": "legacy installation token",
                              "credential_id": ids.new_id("credential")}
    return plan


def _token(entry: Dict) -> str:
    return f"gw.{entry['credential_id']}.{entry['secret']}"


def provision(store: RedisStore, handover: str, admin_label: str = "administrator", policy: Optional[Policy] = None,
              service_label: Optional[str] = None, legacy_token: Optional[str] = None,
              owner: Optional[str] = None, data_dir: Optional[str] = None, clock=time.time) -> Dict:
    if legacy_token is not None and not policy:
        raise ProvisionError("a legacy token belongs to an application - give its policy")
    if legacy_token is not None and not (16 <= len(legacy_token) <= 512):
        raise ProvisionError("the legacy token must be 16 to 512 characters")
    for label in (admin_label, service_label):            # refused before the handover file exists
        if label is not None:
            names.check(label, "label", names.LABEL_MAX)
    # phase 1
    if os.path.exists(handover):
        with open(handover) as f:
            content = json.load(f)
        if content.get("authority_id") != store.authority_id:
            raise ProvisionError(f"{handover} belongs to another authority")
    else:
        content = {"authority_id": store.authority_id, "created_at": clock(),
                   "policy": policy.to_dict() if policy else None,
                   "plan": _plan(policy, admin_label, service_label, legacy_token is not None)}
        fd = os.open(handover, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(content, f)
            f.flush()
            os.fsync(f.fileno())
    plan = content["plan"]
    pol = Policy.from_dict(content["policy"]) if content["policy"] else None
    auth = Authority(store, *([pol] if pol else []), clock=clock)

    # phase 2 - one transaction
    def tx(txn):
        present = set(txn.all("principals"))
        planned = {e["principal"] for e in plan.values()}
        if present:
            if present == planned:
                return "already"                            # a rerun after a crash: done before
            raise ProvisionError("this authority is already initialized - provisioning refuses to touch it")
        registered = {pol.domain: pol.to_dict()} if pol else {}
        txn.set_meta("policies", registered)
        pols = auth._policies(txn)
        every = set().union(*(p.roles for p in pols.values()))
        a = plan["admin"]
        auth._new_principal(txn, "human", a["label"], None, "provisioning", pid=a["principal"])
        txn.set_meta("bootstrap_admin", a["principal"])
        roles = [INFRA_ADMIN] + ([pol.bootstrap_role] if pol else [])
        for role in roles:
            auth._new_grant(txn, a["principal"], role, INSTALLATION, "provisioning")
        auth._new_credential(txn, a["principal"], None, None, "provisioning", ceiling=[(INSTALLATION, every)],
                             cid=a["credential_id"], secret=a["secret"])
        details = {"admin": a["principal"], "roles": roles}
        if pol:
            svc = plan["service"]
            decider = f"{INFRA}.decide.{pol.domain}"
            auth._new_principal(txn, "service", svc["label"], None, "provisioning", pid=svc["principal"])
            auth._new_grant(txn, svc["principal"], decider, INSTALLATION, "provisioning")
            auth._new_credential(txn, svc["principal"], None, None, "provisioning",
                                 ceiling=[(INSTALLATION, {decider})], cid=svc["credential_id"], secret=svc["secret"])
            details.update(service=svc["principal"], service_role=decider)
            if "legacy" in plan:
                lg = plan["legacy"]
                auth._new_principal(txn, "service", lg["label"], None, "provisioning", pid=lg["principal"])
                auth._new_grant(txn, lg["principal"], pol.bootstrap_role, INSTALLATION, "provisioning")
                txn.put("credentials", lg["credential_id"], {
                    "id": lg["credential_id"], "principal_id": lg["principal"], "verifier": _verifier(legacy_token),
                    "scope": INSTALLATION.to_dict(), "ceiling": [{"scope": INSTALLATION.to_dict(),
                                                                   "roles": sorted(pol.roles)}],
                    "legacy": True, "deprecated": True, "created_at": clock(), "created_by": "provisioning",
                    "expires_at": None, "revoked_at": None})
                txn.index_add(f"credentials_of:{lg['principal']}", lg["credential_id"])
                txn.index_add(f"legacy:{_verifier(legacy_token)}", lg["credential_id"])
                details.update(legacy=lg["principal"], legacy_role=pol.bootstrap_role)
        txn.log({"at": clock(), "actor": None, "op": "provision", "target": a["principal"],
                 "details": {**details, "policies": {d: p.digest for d, p in pols.items()}}})
        return "created"
    if legacy_token is None and "legacy" in plan:
        raise ProvisionError("the handover file plans a legacy credential - give the legacy token again")
    state = store.run(tx, write=True)
    if owner and data_dir:
        path = os.path.join(data_dir, "owner.json")
        if not os.path.exists(path):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"provisioned_by": owner, "at": clock()}, f)
    out = {"state": state, "handover": handover, "admin": plan["admin"]["principal"]}
    if "service" in plan:
        out["service"] = plan["service"]["principal"]
    if "legacy" in plan:
        out["legacy"] = plan["legacy"]["principal"]
    return out


def read_handover(handover: str) -> Dict:
    """The tokens of a provisioning handover - for the provisioner, which stores them and then deletes
    the file (consume)."""
    with open(handover) as f:
        content = json.load(f)
    plan = content["plan"]
    out = {"authority_id": content["authority_id"], "admin": {"principal": plan["admin"]["principal"],
                                                              "token": _token(plan["admin"])}}
    if "service" in plan:
        out["service"] = {"principal": plan["service"]["principal"], "token": _token(plan["service"])}
    if "legacy" in plan:
        out["legacy"] = {"principal": plan["legacy"]["principal"]}
    return out


def consume(handover: str) -> Dict:
    """Read the handover and delete it - the provisioner's last step."""
    out = read_handover(handover)
    os.unlink(handover)
    return out


def owner(data_dir: str) -> Optional[Dict]:
    try:
        with open(os.path.join(data_dir, "owner.json")) as f:
            return json.load(f)
    except FileNotFoundError:
        return None
