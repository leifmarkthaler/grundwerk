"""Structured scopes - what a grant applies to.

    Scope()                                      the whole authority (installation)
    Scope(namespace="research")                  a namespace
    Scope(namespace="research", kind="pool", id="gpu")   a resource in a namespace
    Scope(node="nod_...")                        a node (infrastructure)
    Scope(node="nod_...", kind="gpu", id="gpu-0")        a resource on a node

Containment is structural, never a string prefix: the installation contains every
scope; a namespace contains its resources; a node contains its resources. Namespaces
and nodes never contain each other - workflow scopes and infrastructure scopes stay
apart. `ns-a` does not contain `ns-ab`."""
import re
from dataclasses import dataclass
from typing import Dict, Optional

_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


class ScopeError(ValueError):
    pass


@dataclass(frozen=True)
class Scope:
    namespace: Optional[str] = None
    node: Optional[str] = None
    kind: Optional[str] = None
    id: Optional[str] = None

    def __post_init__(self):
        for field in ("namespace", "node", "kind", "id"):
            v = getattr(self, field)
            if v is not None and (not isinstance(v, str) or not _NAME.fullmatch(v)):
                raise ScopeError(f"scope {field} {v!r}: lowercase letters, digits, '.', '_', '-' (max 64)")
        if self.namespace and self.node:
            raise ScopeError("a scope is in a namespace or on a node, not both")
        if (self.kind is None) != (self.id is None):
            raise ScopeError("a resource scope needs both kind and id")
        if self.kind and not (self.namespace or self.node):
            raise ScopeError("a resource scope needs its namespace or node")

    @property
    def level(self) -> str:
        if self.kind:
            return "resource"
        if self.namespace:
            return "namespace"
        if self.node:
            return "node"
        return "installation"

    def contains(self, other: "Scope") -> bool:
        if self == other or self.level == "installation":
            return True
        if self.level == "namespace":
            return other.namespace == self.namespace
        if self.level == "node":
            return other.node == self.node
        return False                                   # a resource contains only itself

    def intersect(self, other: "Scope") -> Optional["Scope"]:
        """The scope both contain, or None (containment is a tree: one contains the other or
        they are disjoint)."""
        if self.contains(other):
            return other
        if other.contains(self):
            return self
        return None

    def to_dict(self) -> Dict[str, str]:
        return {k: v for k, v in (("namespace", self.namespace), ("node", self.node), ("kind", self.kind),
                                  ("id", self.id)) if v is not None}

    @classmethod
    def from_dict(cls, d: Optional[Dict]) -> "Scope":
        return cls(**(d or {}))

    def __str__(self) -> str:
        if self.level == "installation":
            return "installation"
        head = f"namespace:{self.namespace}" if self.namespace else f"node:{self.node}"
        return head + (f"/{self.kind}:{self.id}" if self.kind else "")


INSTALLATION = Scope()
