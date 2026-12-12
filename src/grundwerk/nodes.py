"""The node registry (milestone B, decision 0012; docs/design/node-registry.md): enrollment, node
identity, descriptors, states, two-phase rotation and permission-filtered discovery - on the one
authorization engine and the authority's store. Heartbeats are ephemeral (observations.py).

A node is a principal of kind `node` with a registry record. Its identity is credential-based, not
hardware-attested: whoever holds a node's credential *is* that node to Grundwerk.

    reg = Registry(authority)
    code_id, code = reg.create_enrollment(admin, "h200", expires_in=900)
    node_id, token = reg.enroll(code, "h200", [{"kind": "gpu", "id": "gpu-0", "model": "H200", ...}])
    reg.put_resources(token, [...])               # only the node itself, only under its own scope
    reg.list_nodes(viewer), reg.list_resources(viewer, kind="gpu")
"""
import hmac
import math
import re
import secrets
from typing import Dict, List, Literal, Optional, Tuple, Union

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, field_validator

from . import hashing, ids, names
from .authority import INFRA_ADMIN, Authority, Decision, NotAuthorized, _verifier
from .scope import INSTALLATION, Scope

NODE_ROLE = "grundwerk.node"
ENROLL_ROLE = "grundwerk.node.enroll"
MANAGE_ROLE = "grundwerk.node.manage"
DISCOVER_ROLE = "grundwerk.discover"
STATUSES = ("active", "disabled", "revoked", "retired")
MAX_DESCRIPTORS = 256
CODE_PREFIX = "gwe"
ROTATION_GRACE_S = 3600.0
_SAFE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._:+/-]{0,127}$")


class InvalidCode(PermissionError):
    """One undifferentiated refusal for unknown, wrong, expired, consumed or invalidated codes."""


class NotFound(LookupError):
    """Absent - also when it exists but the caller may not discover it (no existence oracle)."""


# ---------------------------------------------------------------- descriptors

class _Descriptor(BaseModel):
    """Descriptions for discovery, not access: typed fields only, unknown ones refused; no
    connection strings, no credentials, no free-form blobs."""
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str = Field(min_length=1, max_length=64)

    @field_validator("*")
    @classmethod
    def _plain(cls, v, info):
        if isinstance(v, str) and info.field_name != "kind":
            if "://" in v or "@" in v or not _SAFE.fullmatch(v):
                raise ValueError(f"{info.field_name}: plain names only (letters, digits, ' ._:+/-'; no URLs, "
                                 f"no '@') - descriptors never carry connection strings or secrets")
        return v


class Gpu(_Descriptor):
    kind: Literal["gpu"]
    model: str
    memory_mb: int = Field(ge=0, le=10_000_000)
    index: int = Field(ge=0, le=1024)


class Service(_Descriptor):
    kind: Literal["service"]
    name: str
    protocol: str
    managed: bool = False


class Database(_Descriptor):
    kind: Literal["database"]
    engine: str
    name: str


class Storage(_Descriptor):
    kind: Literal["storage"]
    capacity_gb: int = Field(ge=0, le=100_000_000)
    medium: str


class Host(_Descriptor):
    kind: Literal["host"]
    cpus: int = Field(ge=1, le=100_000)
    memory_mb: int = Field(ge=0, le=100_000_000)
    platform: str


Descriptor = Union[Gpu, Service, Database, Storage, Host]
_DESCRIPTORS = TypeAdapter(List[Descriptor])


def validate_descriptors(items: List[Dict]) -> List[Dict]:
    if not isinstance(items, list) or len(items) > MAX_DESCRIPTORS:
        raise ValueError(f"descriptors: a list of at most {MAX_DESCRIPTORS}")
    parsed = [d.model_dump() for d in _DESCRIPTORS.validate_python(items)]
    keys = [(d["kind"], d["id"]) for d in parsed]
    if len(set(keys)) != len(keys):
        raise ValueError("descriptors: each (kind, id) once")
    return sorted(parsed, key=lambda d: (d["kind"], d["id"]))


def _descriptor_hash(d: Dict) -> str:
    return hashing.digest("grundwerk:descriptor:v1", d)


# ---------------------------------------------------------------- the registry

class Registry:
    def __init__(self, authority: Authority):
        self.a = authority

    # helpers ---------------------------------------------------------------

    @staticmethod
    def _node_scope(node_id: str) -> Scope:
        return Scope(node=node_id)

    def _new_node_credential(self, txn, node_id: str, created_by: str, expires_at=None) -> Tuple[str, str]:
        scope = self._node_scope(node_id)
        return self.a._new_credential(txn, node_id, scope, expires_at, created_by, ceiling=[(scope, {NODE_ROLE})])

    def _revoke_all(self, txn, node_id: str, by: str, keep: Optional[str] = None) -> int:
        n = 0
        for cid in txn.members(f"credentials_of:{node_id}"):
            c = txn.get("credentials", cid)
            if c and cid != keep and c.get("revoked_at") is None:
                txn.put("credentials", cid, {**c, "revoked_at": self.a.clock(), "revoked_by": by})
                n += 1
        return n

    def _set_status(self, txn, node_id: str, status: str) -> None:
        node = txn.get("nodes", node_id)
        txn.put("nodes", node_id, {**node, "status": status, "pending_rotation": None
                                   if status != "active" else node.get("pending_rotation")})
        p = txn.get("principals", node_id)
        txn.put("principals", node_id, {**p, "status": "active" if status == "active" else "disabled"})

    def _node_actor(self, txn, token: str) -> Tuple[Dict, Dict, Dict]:
        """(credential, principal, node) of a node agent's own token - or NotAuthorized."""
        self.a._held(txn)
        cred, p, why = self.a._authenticate(txn, token)
        node = txn.get("nodes", p["id"]) if p and p["kind"] == "node" else None
        if not p or not node or node["status"] != "active":
            raise NotAuthorized(self.a._seal(Decision("unauthenticated", why or "not an active node", {}, [],
                                                      at=self.a.clock(), store=self.a._store_identity(txn))))
        if not any(g["role"] == NODE_ROLE and g["usable_scope"] == self._node_scope(p["id"])
                   for g in self.a._usable(txn, cred, p)):
            self.a._refuser(txn, p)("this credential does not act as the node")
        return cred, p, node

    # enrollment ------------------------------------------------------------

    def create_enrollment(self, actor: str, label: str, expires_in: float = 900.0,
                          reenroll_node: Optional[str] = None) -> Tuple[str, str]:
        """An enrollment code (`gwe.<id>.<secret>`, shown once) - `grundwerk.node.enroll` on the
        installation; one bound to an existing node (re-enrollment) needs `grundwerk.node.manage`."""
        if not isinstance(expires_in, (int, float)) or not math.isfinite(expires_in) or not 0 < expires_in <= 86400:
            raise ValueError("expires_in: seconds above 0, at most 24 hours")
        if not isinstance(label, str) or not _SAFE.fullmatch(label):
            raise ValueError("label: plain name")

        def op(txn, p, can, refuse):
            if reenroll_node:
                node = txn.get("nodes", reenroll_node) or refuse("no such node")
                if node["status"] == "retired":
                    refuse("a retired node is never re-enrolled - enroll a new one")
                if not can.hold((MANAGE_ROLE, INFRA_ADMIN), self._node_scope(reenroll_node)):
                    refuse("re-enrollment needs grundwerk.node.manage")
            elif not can.hold((ENROLL_ROLE, INFRA_ADMIN), INSTALLATION):
                refuse("creating enrollment codes needs grundwerk.node.enroll")
            code_id, secret = ids.new_id("enrollment"), secrets.token_urlsafe(32)
            txn.put("enrollments", code_id, {"id": code_id, "verifier": _verifier(secret), "label": label,
                                             "created_at": self.a.clock(), "created_by": p["id"],
                                             "expires_at": self.a.clock() + expires_in, "consumed_at": None,
                                             "consumed_by": None, "invalidated_at": None,
                                             "reenroll_node": reenroll_node})
            return (code_id, f"{CODE_PREFIX}.{code_id}.{secret}"), \
                {"target": code_id, "label": label, "expires_in": expires_in, "reenroll_node": reenroll_node}
        return self.a._admin(actor, "node.enrollment.create", op)

    def enroll(self, code: str, label: str, descriptors: Optional[List[Dict]] = None) -> Tuple[str, str]:
        """Consume a code - in one transaction: the code checked and marked consumed, the node (or,
        for a re-enrollment, the existing node re-keyed) with its grant and credential. Returns
        (node id, token); the token is shown only here - if the answer is lost after the commit, an
        administrator re-enrolls the node with a new code."""
        parsed = [] if descriptors is None else validate_descriptors(list(descriptors))
        label = names.check(label, "label", names.LABEL_MAX)          # the node principal's label
        parts = code.split(".") if isinstance(code, str) else []
        if len(parts) != 3 or parts[0] != CODE_PREFIX or not ids.is_id(parts[1], "enrollment"):
            raise InvalidCode("invalid enrollment code")
        code_id, secret = parts[1], parts[2]

        def tx(txn):
            self.a._held(txn)
            rec = txn.get("enrollments", code_id)
            now = self.a.clock()
            if not rec or not hmac.compare_digest(rec["verifier"], _verifier(secret)) or rec["consumed_at"] \
                    or rec["invalidated_at"] or now >= rec["expires_at"]:
                raise InvalidCode("invalid enrollment code")
            if rec["reenroll_node"]:
                node_id = rec["reenroll_node"]
                node = txn.get("nodes", node_id)
                if not node or node["status"] == "retired":
                    raise InvalidCode("invalid enrollment code")
                revoked = self._revoke_all(txn, node_id, f"reenrollment:{code_id}")
                self._set_status(txn, node_id, "active")
                txn.put("nodes", node_id, {**txn.get("nodes", node_id), "pending_rotation": None,
                                           "reenrolled_at": now})
                op, details = "node.reenroll", {"revoked": revoked}
            else:
                node_id = self.a._new_principal(txn, "node", label, None, f"enrollment:{code_id}",
                                                pid=ids.new_id("node"))
                self.a._new_grant(txn, node_id, NODE_ROLE, self._node_scope(node_id), f"enrollment:{code_id}")
                txn.put("nodes", node_id, {"id": node_id, "label": label, "status": "active", "enrolled_at": now,
                                           "enrolled_with": code_id, "enrolled_by": rec["created_by"],
                                           "descriptors_hash": None, "pending_rotation": None})
                op, details = "node.enroll", {}
            cid, token = self._new_node_credential(txn, node_id, f"enrollment:{code_id}")
            txn.put("enrollments", code_id, {**rec, "consumed_at": now, "consumed_by": node_id})
            if descriptors is not None:
                self._replace_resources(txn, node_id, parsed)
            txn.log({"at": now, "actor": f"enrollment:{code_id}", "op": op, "target": node_id,
                     "details": {**details, "credential": cid, "label": label}})
            return node_id, token
        return self.a.store.run(tx, write=True)

    # descriptors -----------------------------------------------------------

    def _replace_resources(self, txn, node_id: str, parsed: List[Dict]) -> None:
        current = txn.members(f"resources_of:{node_id}")
        wanted = {f"{node_id}/{d['kind']}/{d['id']}": d for d in parsed}
        for key in current - set(wanted):
            txn.delete("resources", key)
            txn.index_remove(f"resources_of:{node_id}", key)
        for key, d in wanted.items():
            txn.put("resources", key, {"node": node_id, **d, "hash": _descriptor_hash(d)})
            txn.index_add(f"resources_of:{node_id}", key)
        node = txn.get("nodes", node_id)
        txn.put("nodes", node_id, {**node, "descriptors_hash": hashing.digest("grundwerk:descriptors:v1", parsed)})

    def put_resources(self, token: str, descriptors: List[Dict]) -> Dict:
        """The node's full descriptor list (only its own) - written only when it changed."""
        parsed = validate_descriptors(list(descriptors))
        digest = hashing.digest("grundwerk:descriptors:v1", parsed)

        def read(txn):
            _, p, node = self._node_actor(txn, token)
            return p["id"], node.get("descriptors_hash")
        node_id, current = self.a.store.run(read)
        if current == digest:
            return {"changed": False, "descriptors_hash": digest}

        def tx(txn):
            _, p, _ = self._node_actor(txn, token)
            self._replace_resources(txn, p["id"], parsed)
            txn.log({"at": self.a.clock(), "actor": p["id"], "op": "node.resources", "target": p["id"],
                     "details": {"count": len(parsed), "hash": digest}})
        self.a.store.run(tx, write=True)
        return {"changed": True, "descriptors_hash": digest}

    # rotation (two phases) -------------------------------------------------

    def rotate(self, token: str) -> Tuple[str, str]:
        """Phase 1: a replacement credential, persisted at once, valid for ROTATION_GRACE_S until
        confirmed; the current one stays valid. At most one pending: a new rotation replaces (revokes)
        an unconfirmed one - so a lost answer is recovered by rotating again."""
        def tx(txn):
            cred, p, node = self._node_actor(txn, token)
            pending = node.get("pending_rotation")
            if pending and pending != cred["id"]:
                old = txn.get("credentials", pending)
                if old and old.get("revoked_at") is None:
                    txn.put("credentials", pending, {**old, "revoked_at": self.a.clock(),
                                                     "revoked_by": "rotation-superseded"})
            cid, new = self._new_node_credential(txn, p["id"], p["id"],
                                                 expires_at=self.a.clock() + ROTATION_GRACE_S)
            txn.put("nodes", p["id"], {**node, "pending_rotation": cid})
            txn.log({"at": self.a.clock(), "actor": p["id"], "op": "node.rotate", "target": p["id"],
                     "details": {"pending": cid, "superseded": pending}})
            return cid, new
        return self.a.store.run(tx, write=True)

    def confirm_rotation(self, new_token: str) -> Dict:
        """Phase 2, with the new token: it becomes permanent, every other credential of the node is
        revoked. Idempotent: confirming an already confirmed credential changes nothing."""
        def tx(txn):
            cred, p, node = self._node_actor(txn, new_token)
            if node.get("pending_rotation") != cred["id"]:
                if cred.get("expires_at") is None:
                    return {"confirmed": cred["id"], "already": True}
                self.a._refuser(txn, p)("no rotation pending for this credential")
            txn.put("credentials", cred["id"], {**cred, "expires_at": None})
            revoked = self._revoke_all(txn, p["id"], "rotation", keep=cred["id"])
            txn.put("nodes", p["id"], {**node, "pending_rotation": None})
            txn.log({"at": self.a.clock(), "actor": p["id"], "op": "node.rotate.confirm", "target": p["id"],
                     "details": {"credential": cred["id"], "revoked": revoked}})
            return {"confirmed": cred["id"], "already": False}
        return self.a.store.run(tx, write=True)

    # administration --------------------------------------------------------

    def set_status(self, actor: str, node_id: str, status: str) -> None:
        """disabled (reversible) / active / revoked (every credential, pending ones too) / retired
        (final - never active again, the id never reused). `grundwerk.node.manage` on the node."""
        if status not in STATUSES:
            raise ValueError(f"status: one of {STATUSES}")

        def op(txn, p, can, refuse):
            node = txn.get("nodes", node_id) or refuse("no such node")
            if not can.hold((MANAGE_ROLE, INFRA_ADMIN), self._node_scope(node_id)):
                refuse("node management needs grundwerk.node.manage")
            if node["status"] == "retired":
                refuse("a retired node stays retired")
            revoked = 0
            if status in ("revoked", "retired"):
                revoked = self._revoke_all(txn, node_id, p["id"])
            if status == "active" and node["status"] == "revoked":
                refuse("a revoked node has no credentials - re-enroll it")
            self._set_status(txn, node_id, status)
            return None, {"target": node_id, "from": node["status"], "status": status, "revoked": revoked}
        self.a._admin(actor, "node.status", op)

    # discovery -------------------------------------------------------------

    def _visibility(self, txn, can, node_id: str):
        """'node' (the node and all its resources), a set of resource keys (only those), or None."""
        roles = (DISCOVER_ROLE, MANAGE_ROLE, INFRA_ADMIN)
        if can.hold(roles, self._node_scope(node_id)):
            return "node"
        keys = set()
        for key in txn.members(f"resources_of:{node_id}"):
            r = txn.get("resources", key)
            if r and can.hold(roles, Scope(node=node_id, kind=r["kind"], id=r["id"])):
                keys.add(key)
        return keys or None

    def _entry(self, txn, node: Dict, keys, observe) -> Dict:
        resources = []
        for key in sorted(txn.members(f"resources_of:{node['id']}")):
            if keys == "node" or key in keys:
                r = txn.get("resources", key)
                if r:
                    resources.append(r)
        out = {"id": node["id"], "authority_id": self.a.authority_id, "label": node["label"],
               "status": node["status"], "enrolled_at": node["enrolled_at"],
               "descriptors_hash": node.get("descriptors_hash") if keys == "node" else None,
               "resources": resources, "partial": keys != "node"}
        out["liveness"] = observe(node) if observe else {"state": "unknown"}
        return out

    def _discover(self, actor: str, fn):
        def read(txn, p, can, refuse):
            return fn(txn, can)
        return self.a._reader(actor, read)

    def list_nodes(self, actor: str, observe=None) -> List[Dict]:
        """Every node the caller may discover - a resource-level grant shows the node with only those
        resources (never its siblings)."""
        def fn(txn, can):
            out = []
            for node in sorted(txn.all("nodes").values(), key=lambda n: n["id"]):
                keys = self._visibility(txn, can, node["id"])
                if keys is not None:
                    out.append(self._entry(txn, node, keys, observe))
            return out
        return self._discover(actor, fn)

    def get_node(self, actor: str, node_id: str, observe=None) -> Dict:
        def fn(txn, can):
            node = txn.get("nodes", node_id)
            keys = self._visibility(txn, can, node_id) if node else None
            if keys is None:
                raise NotFound(node_id)
            return self._entry(txn, node, keys, observe)
        return self._discover(actor, fn)

    def list_resources(self, actor: str, kind: Optional[str] = None) -> List[Dict]:
        def fn(txn, can):
            out = []
            for node in sorted(txn.all("nodes").values(), key=lambda n: n["id"]):
                keys = self._visibility(txn, can, node["id"])
                if keys is None:
                    continue
                for key in sorted(txn.members(f"resources_of:{node['id']}")):
                    r = txn.get("resources", key)
                    if r and (keys == "node" or key in keys) and (kind is None or r["kind"] == kind):
                        out.append({**r, "node_status": node["status"]})
            return out
        return self._discover(actor, fn)

    # recovery --------------------------------------------------------------

    @staticmethod
    def recovery_inventory(txn, clock, credentials_revoked: bool = True) -> Dict:
        """Within recovery's transaction: every unconsumed enrollment code invalidated (one consumed
        after the backup would be valid again), and the nodes eligible for re-enrollment - listed,
        not acted on: replacement codes only after an administrator approves (create_enrollment with
        reenroll_node). Retired nodes are listed as such and never reactivated."""
        invalidated = 0
        for cid, rec in txn.all("enrollments").items():
            if not rec["consumed_at"] and not rec["invalidated_at"]:
                txn.put("enrollments", cid, {**rec, "invalidated_at": clock(), "invalidated_by": "recovery"})
                invalidated += 1
        nodes = []
        for node in sorted(txn.all("nodes").values(), key=lambda n: n["id"]):
            nodes.append({"id": node["id"], "label": node["label"], "status_at_backup": node["status"],
                          "eligible_for_reenrollment": node["status"] != "retired"})
            if node["status"] != "retired" and credentials_revoked:
                txn.put("nodes", node["id"], {**node, "status": "revoked", "pending_rotation": None})
        return {"invalidated_codes": invalidated, "nodes": nodes}
