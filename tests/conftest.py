"""Tests run against a real Redis (GRUNDWERK_TEST_REDIS, default redis://127.0.0.1:6396/15 - a
local test instance, never Gleitzeit's; skipped when unreachable - no network beyond localhost).
Each test's authorities are deleted afterwards."""
import os

import pytest

from grundwerk import Authority, Policy, RedisStore, ids

REDIS_URL = os.environ.get("GRUNDWERK_TEST_REDIS", "redis://127.0.0.1:6396/15")

POLICY = Policy(domain="test", administers={"test.admin": {"test.admin", "test.ns-admin", "test.runner", "test.viewer"},
                             "test.ns-admin": {"test.runner", "test.viewer"}},
                bootstrap_role="test.admin", version="test-roles/1")


def redis_client(db=None):
    import redis
    url = REDIS_URL if db is None else REDIS_URL.rsplit("/", 1)[0] + f"/{db}"
    c = redis.Redis.from_url(url, socket_timeout=5)
    c.ping()
    return c


def drop(client, aid):
    for k in client.scan_iter("{gw:" + aid + "}*"):
        client.delete(k)


@pytest.fixture
def client():
    try:
        return redis_client()
    except Exception as e:  # noqa: BLE001
        pytest.skip(f"no test Redis at {REDIS_URL}: {e}")


@pytest.fixture
def make_store(client):
    """make_store(authority_id=None) -> a fresh, initialized store; its keys deleted afterwards."""
    made = []

    def make(authority_id=None, on=None):
        aid = authority_id or ids.new_id("authority")
        made.append((on or client, aid))
        return RedisStore(on or client, aid, create=True)
    yield make
    for c, aid in made:
        drop(c, aid)


@pytest.fixture
def auth(make_store):
    a = Authority(make_store(), POLICY)
    a.admin_id, a.admin = a.bootstrap("root")
    return a


# In CI (GRUNDWERK_CI=1) a skipped test is a failure - except the Docker isolation tests, which run in
# their own job: a missing Redis or redis-server must not pass as "skipped" (decision 0014).
_ALLOWED_SKIPS = ("isolation tests",
                  "not older than the test server")    # needs an older local redis-server - by design


def pytest_sessionfinish(session, exitstatus):
    if os.environ.get("GRUNDWERK_CI") != "1":
        return
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    unexpected = [r for r in (reporter.stats.get("skipped", []) if reporter else [])
                  if not any(a in str(r.longrepr) for a in _ALLOWED_SKIPS)]
    if unexpected:
        if reporter:
            reporter.write_line(f"GRUNDWERK_CI: {len(unexpected)} unexpected skips - failing", red=True)
            for r in unexpected[:10]:
                reporter.write_line(f"  {r.nodeid}: {r.longrepr}")
        session.exitstatus = 1
