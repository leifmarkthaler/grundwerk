"""Heartbeat sessions and liveness (milestone B2, decision 0012 amendments 4 and 5)."""
import threading

import pytest

from grundwerk import INSTALLATION, NotAuthorized
from grundwerk.nodes import Registry
from grundwerk.observations import Observations, RateLimited, Replayed, SessionExpired, SessionSuperseded

V = {"node_time": 1000.0, "memory_free_mb": 2048}


@pytest.fixture
def world(auth, client):
    now = [10_000.0]
    auth.clock = lambda: now[0]
    reg = Registry(auth)
    obs = Observations(reg, clock=lambda: now[0])
    _, code = reg.create_enrollment(auth.admin, "h200")
    node_id, token = reg.enroll(code, "h200")
    yield {"auth": auth, "reg": reg, "obs": obs, "node": node_id, "token": token, "now": now}
    for k in client.scan_iter("{gwo:" + auth.authority_id + "}*"):
        client.delete(k)


def beat(w, session, seq, advance=2.0):
    w["now"][0] += advance
    return w["obs"].heartbeat(w["token"], session, seq, V)


def test_a_session_accepts_rising_sequences_and_rejects_replays(world):
    s = world["obs"].start_session(world["token"], interval_s=5)["session"]
    beat(world, s, 1)
    beat(world, s, 2)
    with pytest.raises(Replayed):
        beat(world, s, 2)
    with pytest.raises(Replayed):
        beat(world, s, 1)


def test_a_new_session_supersedes_and_an_expired_one_is_rejected(world, client):
    old = world["obs"].start_session(world["token"], interval_s=5)["session"]
    new = world["obs"].start_session(world["token"], interval_s=5)["session"]
    with pytest.raises(SessionSuperseded):
        beat(world, old, 1)
    beat(world, new, 1)
    client.delete(world["obs"]._session_key(world["node"]))           # the session's lifetime ran out
    with pytest.raises(SessionExpired):
        beat(world, new, 2)


def test_heartbeats_are_rate_limited(world):
    s = world["obs"].start_session(world["token"], interval_s=5)["session"]
    beat(world, s, 1)
    with pytest.raises(RateLimited):
        beat(world, s, 2, advance=0.1)


def test_a_disabled_or_revoked_node_cannot_report(world):
    s = world["obs"].start_session(world["token"], interval_s=5)["session"]
    world["reg"].set_status(world["auth"].admin, world["node"], "disabled")
    with pytest.raises(NotAuthorized):
        beat(world, s, 1)
    with pytest.raises(NotAuthorized):
        world["obs"].start_session(world["token"])


def test_freshness_from_receipt_time_and_status_first(world):
    obs, reg, admin = world["obs"], world["reg"], world["auth"].admin
    node = lambda: reg.get_node(admin, world["node"], observe=obs.liveness)     # noqa: E731
    assert node()["liveness"]["state"] == "unknown"                    # never healthy from silence
    s = obs.start_session(world["token"], interval_s=5)["session"]
    beat(world, s, 1)
    assert node()["liveness"]["state"] == "fresh"
    world["now"][0] += 16                                              # past 3 x 5 s since receipt
    assert node()["liveness"]["state"] == "stale"
    beat(world, s, 2)
    reg.set_status(admin, world["node"], "disabled")
    assert node()["liveness"] == {"state": "disabled", "observation": None}   # status wins over a fresh beat


def test_heartbeats_never_touch_the_authorization_revision(world):
    auth = world["auth"]
    before = auth.authority_info(auth.admin)["revision"]
    s = world["obs"].start_session(world["token"], interval_s=1)["session"]
    for i in range(1, 6):
        beat(world, s, i)
    assert auth.authority_info(auth.admin)["revision"] == before


def test_authorization_reads_do_not_retry_under_heartbeat_load(world, monkeypatch):
    """Decisions WATCH the authority's revision; heartbeats write another key space - so a decision
    under heavy heartbeat traffic never conflicts."""
    import redis
    auth = world["auth"]
    retries = {"n": 0}
    real = redis.client.Pipeline.execute

    def counting(self, *a, **k):
        try:
            return real(self, *a, **k)
        except redis.WatchError:
            retries["n"] += 1
            raise
    monkeypatch.setattr(redis.client.Pipeline, "execute", counting)
    s = world["obs"].start_session(world["token"], interval_s=1)["session"]
    stop = threading.Event()

    def hammer():
        seq = 0
        while not stop.is_set():
            seq += 1
            try:
                beat(world, s, seq, advance=1.0)
            except Exception:  # noqa: BLE001
                pass
    t = threading.Thread(target=hammer)
    t.start()
    try:
        for _ in range(50):
            assert auth.check(auth.admin, INSTALLATION, {"grundwerk.admin"}).allowed
    finally:
        stop.set()
        t.join()
    assert retries["n"] == 0
