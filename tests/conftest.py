"""Every authority test runs on both stores: SQLite (a file - WAL, separate connections per
thread, as in use) and Redis (a real server: GRUNDWERK_TEST_REDIS, default
redis://127.0.0.1:6396/15; skipped when unreachable - no network beyond localhost)."""
import os

import pytest

from grundwerk import Authority, Policy, RedisStore, SqliteStore, ids

REDIS_URL = os.environ.get("GRUNDWERK_TEST_REDIS", "redis://127.0.0.1:6396/15")

POLICY = Policy(administers={"admin": {"admin", "ns-admin", "runner", "viewer"},
                             "ns-admin": {"runner", "viewer"}},
                bootstrap_role="admin", version="test-roles/1")


def redis_client():
    import redis
    c = redis.Redis.from_url(REDIS_URL, socket_timeout=5)
    c.ping()
    return c


@pytest.fixture(params=["sqlite", "redis"])
def make_store(request, tmp_path):
    """make_store(authority_id=None) -> a fresh, initialized store of the parametrized backend."""
    made = []

    def make(authority_id=None, path=None):
        aid = authority_id or ids.new_id("authority")
        if request.param == "sqlite":
            return SqliteStore(str(path or tmp_path / f"{aid}.db"), aid)
        try:
            c = redis_client()
        except Exception as e:  # noqa: BLE001
            pytest.skip(f"no test Redis at {REDIS_URL}: {e}")
        made.append((c, aid))
        return RedisStore(c, aid)
    make.backend = request.param
    yield make
    for c, aid in made:
        for k in c.scan_iter("{gw:" + aid + "}*"):
            c.delete(k)


@pytest.fixture
def auth(make_store):
    a = Authority(make_store(), POLICY)
    a.admin_id, a.admin = a.bootstrap("root")
    return a
