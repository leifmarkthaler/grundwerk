"""grundwerk - lightweight distributed resource and identity management.

Identity core (0.1, milestone A): an authority's principals (human, service, worker),
credentials, groups, grants on structured scopes, and consistent decisions - stored in
Grundwerk's own Redis. See authority.py."""
from .authority import Authority, Decision, NotAuthorized, Policy
from .scope import INSTALLATION, Scope, ScopeError
from .store import Conflict, RedisStore, Unavailable
from . import archive, ids, migrations, recovery

__version__ = "0.0.1.dev3"

__all__ = ["Authority", "Decision", "NotAuthorized", "Policy", "Scope", "ScopeError", "INSTALLATION",
           "RedisStore", "Unavailable", "Conflict", "ids", "migrations", "archive", "recovery", "__version__"]
