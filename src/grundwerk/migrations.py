"""Schema versions of an authority's store, and the steps between them.

CURRENT is the schema this code reads and writes. A store at another version is refused when an
Authority opens it - newer: "upgrade Grundwerk"; older: "run grundwerk migrate". STEPS[v] turns a
store at version v into v + 1: a function of one write transaction (txn) - idempotent, because an
interrupted migration runs its current step again. Each step is tested on a fixture store of the
version before it.

Schema 1 is the first; there are no steps yet."""
from typing import TYPE_CHECKING, Callable, Dict

if TYPE_CHECKING:
    from .store import Txn

CURRENT = 1
STEPS: Dict[int, Callable[["Txn"], None]] = {}


class SchemaError(RuntimeError):
    pass
