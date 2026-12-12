"""The node agent's two observation scopes (decision 0015)."""
import os

from grundwerk import agent
from grundwerk.observations import Values


def write(d, **files):
    for name, text in files.items():
        with open(os.path.join(d, name), "w") as f:
            f.write(text)


def test_container_scope_reports_the_cgroup_limits_not_the_host(tmp_path):
    write(tmp_path, **{"memory.max": str(512 * 2**20), "memory.current": str(128 * 2**20), "cpu.max": "150000 100000"})
    facts = agent._container_facts(str(tmp_path))
    assert facts == {"scope": "container", "memory_total_mb": 512, "memory_free_mb": 384, "cpus": 1.5}


def test_container_scope_without_limits_claims_no_memory(tmp_path):
    write(tmp_path, **{"memory.max": "max", "cpu.max": "max 100000"})
    facts = agent._container_facts(str(tmp_path))
    assert facts["scope"] == "container" and "memory_total_mb" not in facts and "memory_free_mb" not in facts


def test_host_scope_on_this_machine_and_a_valid_heartbeat(monkeypatch, tmp_path):
    monkeypatch.setattr(agent, "in_container", lambda: False)
    facts = agent.host_facts(str(tmp_path))
    assert facts["scope"] == "host" and facts["cpus"] > 0 and facts["disk_free_mb"] >= 0
    Values(**facts)                                    # what the controller accepts


def test_container_detection_by_marker(monkeypatch):
    monkeypatch.setattr(os.path, "exists", lambda p: p == "/run/.containerenv")
    monkeypatch.delenv("container", raising=False)
    assert agent.in_container()
