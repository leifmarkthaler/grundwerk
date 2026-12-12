"""Regression tests for the pre-release review of 99e9d04 (audit/grundwerk_prerelease_review_99e9d04.md)."""
import base64
import math
import sys

import pytest

from grundwerk import archive
from grundwerk.observations import Values
from grundwerk.store import RedisStore


def dumps(client, aid):
    base = "{gw:" + aid + "}"
    return {k: client.dump(k) for k in sorted(client.scan_iter(match=base + "*"))}


# P0 - restore is atomic even when a payload cannot load inside the transaction
def test_a_payload_that_does_not_load_leaves_the_existing_authority_untouched(auth):
    store = auth.store
    client = store.client
    doc = store.snapshot()
    before = dumps(client, auth.authority_id)
    bad = {**doc, "keys": [dict(e) for e in doc["keys"]]}
    bad["keys"][-1]["dump"] = base64.b64encode(b"\x00not a redis dump payload").decode()
    with pytest.raises(Exception):
        RedisStore.restore_from(client, bad, replace=True, mark={"recovery_required": {"x": 1}})
    assert dumps(client, auth.authority_id) == before                       # nothing deleted, nothing marked
    assert not list(client.scan_iter(match="{gw:" + auth.authority_id + "}~restore-*"))   # nothing staged left


def test_a_good_replace_still_restores_and_marks(auth):
    store, client = auth.store, auth.store.client
    doc = store.snapshot()
    RedisStore.restore_from(client, doc, replace=True, mark={"recovery_required": {"x": 1}})
    assert store.run(lambda t: t.meta()).get("recovery_required") == {"x": 1}
    assert not list(client.scan_iter(match="{gw:" + auth.authority_id + "}~restore-*"))


# P1 - verification falls back only when full verification is impossible here
def test_verify_best_falls_back_only_for_environmental_limits(auth, monkeypatch):
    monkeypatch.setattr(archive, "verify_live", lambda store, path: {"level": "live"})

    def unavailable(path, full=False):
        raise archive.FullVerificationUnavailable("no redis-server")
    monkeypatch.setattr(archive, "verify", unavailable)
    assert archive.verify_best(auth.store, "x")["full_not_possible"] == "no redis-server"

    def broken(path, full=False):
        raise ValueError("restored 3 keys, the manifest names 4")
    monkeypatch.setattr(archive, "verify", broken)
    with pytest.raises(ValueError, match="manifest names"):                  # blocks a migration
        archive.verify_best(auth.store, "x")


# P1 - the API's dependencies missing is an error, not a service without its API
def test_serve_refuses_to_start_without_the_api_dependencies(monkeypatch, tmp_path):
    from grundwerk import service
    from grundwerk.managed import ManagedError
    monkeypatch.setitem(sys.modules, "uvicorn", None)
    with pytest.raises(ManagedError, match=r"grundwerk\[server\]"):
        service._start_api(None, str(tmp_path / "api.sock"))


# P1 - the body limit counts while reading: a chunked body without a length is cut off
def test_a_body_without_a_declared_length_is_limited_while_read(auth):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from grundwerk.server import create_node_app
    client = TestClient(create_node_app(auth, max_body=1024))

    def chunks():
        for _ in range(64):
            yield b"x" * 512
    r = client.post("/v1/nodes/enroll", content=chunks(), headers={"content-type": "application/json"})
    assert r.status_code == 413
    assert client.post("/v1/nodes/enroll", content=b"{" + b" " * 2000 + b"}").status_code == 413      # declared
    assert client.post("/v1/nodes/enroll", json={"code": "gwe.enr_0000000000000000.x", "label": "n"}).status_code == 401


# P2 - observations that will feed admission
@pytest.mark.parametrize("field", ["node_time", "load_1m", "cpus", "uptime_s"])
@pytest.mark.parametrize("value", [math.nan, math.inf])
def test_heartbeat_values_refuse_nan_and_infinity(field, value):
    with pytest.raises(ValueError):
        Values(**{"node_time": 1.0, field: value})


def test_container_scope_without_limits_reports_no_cpus(tmp_path):
    from grundwerk import agent
    (tmp_path / "memory.max").write_text("max")
    (tmp_path / "cpu.max").write_text("max 100000")
    facts = agent._container_facts(str(tmp_path))
    assert facts == {"scope": "container"}                                  # unknown - not the host's CPUs


def test_native_host_scope_reports_the_real_memory_with_psutil(monkeypatch, tmp_path):
    psutil = pytest.importorskip("psutil")
    from grundwerk import agent
    monkeypatch.setattr(agent, "in_container", lambda: False)
    facts = agent.host_facts(str(tmp_path))
    assert facts["memory_total_mb"] == psutil.virtual_memory().total // (1024 * 1024) > 0
    assert facts["cpus"] == psutil.cpu_count() and facts["uptime_s"] > 0
