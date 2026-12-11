"""ChatGPT's review of 78c974b (2026-12-12): each finding as a test, written to fail on that code."""
import math
import threading

import pytest

from grundwerk import INSTALLATION, Authority, NotAuthorized, Policy, Scope, ScopeError, SqliteStore, ids
from grundwerk.store import RedisStore

from conftest import POLICY, redis_client

NS_A = Scope(namespace="ns-a")


def test_p0_a_delegated_credential_does_not_inherit_later_privileges(auth):
    nsa = auth.create_principal(auth.admin, "human", "ns admin")
    _, nsa_token = auth.issue_credential(auth.admin, nsa)
    auth.grant(auth.admin, nsa, "ns-admin", NS_A)
    bob = auth.create_principal(nsa_token, "human", "bob", "ns-a")
    _, bob_token = auth.issue_credential(nsa_token, bob)       # the ns admin holds bob's token
    auth.grant(auth.admin, bob, "admin", INSTALLATION)         # later: bob becomes installation admin
    d = auth.check(bob_token, INSTALLATION, {"admin"})
    assert not d.allowed, "a credential issued by a namespace admin must stay within that admin's ceiling"
    _, fresh = auth.issue_credential(auth.admin, bob)          # bob's own admin credential works
    assert auth.check(fresh, INSTALLATION, {"admin"}).allowed


def test_p1_the_policy_cannot_be_changed_after_construction():
    pol = Policy(administers={"admin": {"admin", "runner"}}, bootstrap_role="admin", version="v1")
    with pytest.raises((TypeError, AttributeError)):
        pol.administers["admin"].add("root")
    with pytest.raises(TypeError):
        pol.administers["root"] = {"root"}


@pytest.mark.parametrize("bad", [0, -1, math.inf, math.nan])
def test_p1_invalid_expiry_is_refused(auth, bad):
    pid = auth.create_principal(auth.admin, "service", "svc")
    with pytest.raises(ValueError):
        auth.issue_credential(auth.admin, pid, expires_in=bad)


@pytest.mark.parametrize("bad", ["ns-a\n", "ns-a\r\n"])
def test_p2_a_trailing_newline_is_not_a_valid_scope(bad):
    with pytest.raises(ScopeError):
        Scope(namespace=bad)


def test_p2_a_trailing_newline_is_not_a_valid_id():
    assert not ids.is_id(ids.new_id("human") + "\n")


def test_p1_concurrent_sqlite_initialization_never_accepts_another_authority(tmp_path):
    results, errors, a, b = [], [], ids.new_id("authority"), ids.new_id("authority")

    def init(aid, path):
        try:
            results.append((aid, SqliteStore(path, aid).run(lambda t: t.meta())["authority_id"]))
        except ValueError:
            results.append((aid, "refused"))
        except Exception as e:  # noqa: BLE001
            errors.append(repr(e))
    for i in range(20):
        path = str(tmp_path / f"x{i}.db")                     # a new file each time, never deleted under open connections
        results.clear()
        ts = [threading.Thread(target=init, args=(x, path)) for x in (a, b)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        assert not errors, errors
        assert all(got in (aid, "refused") for aid, got in results), results
        assert sum(got == aid for aid, got in results) == 1   # exactly one authority owns the file


def test_p0_redis_initialization_is_atomic():
    try:
        c = redis_client()
    except Exception as e:  # noqa: BLE001
        pytest.skip(str(e))
    aid = ids.new_id("authority")
    seen, errors = [], []

    def init():
        try:
            seen.append(RedisStore(c, aid).run(lambda t: t.meta()))
        except Exception as e:  # noqa: BLE001
            errors.append(repr(e))
    ts = [threading.Thread(target=init) for _ in range(8)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    try:
        assert not errors, errors
        assert len({(m["store_id"], m["generation"]) for m in seen}) == 1     # one identity, not several
    finally:
        for k in c.scan_iter("{gw:" + aid + "}*"):
            c.delete(k)


def test_p1_an_authority_refuses_a_store_bootstrapped_under_another_policy(tmp_path):
    aid = ids.new_id("authority")
    path = str(tmp_path / "x.db")
    Authority(SqliteStore(path, aid), POLICY).bootstrap("root")
    other = Policy(administers={"admin": {"admin", "runner", "ns-admin", "viewer", "root"}},
                   bootstrap_role="admin", version="other/1")
    with pytest.raises(ValueError, match="policy"):
        Authority(SqliteStore(path, aid), other)


def test_redis_failure_model_a_foreign_key_is_reported_not_ignored():
    """MULTI/EXEC does not roll back a command that fails inside it (documented in store.py):
    a key of this authority written by someone else with another type makes the commit fail
    loudly - Unavailable - never silently."""
    try:
        c = redis_client()
    except Exception as e:  # noqa: BLE001
        pytest.skip(str(e))
    from grundwerk.store import Unavailable
    aid = ids.new_id("authority")
    try:
        a = Authority(RedisStore(c, aid), POLICY)
        _, admin = a.bootstrap("root")
        c.set("{gw:" + aid + "}:t:groups", "not a hash")          # foreign write, wrong type
        with pytest.raises(Unavailable):
            a.create_group(admin, "g", "ns-a")
    finally:
        for k in c.scan_iter("{gw:" + aid + "}*"):
            c.delete(k)
