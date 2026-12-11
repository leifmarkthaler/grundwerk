import json

import pytest

from grundwerk.cli import main

from conftest import REDIS_URL, drop


@pytest.fixture
def cli(client, capsys, monkeypatch):
    """main() against the test Redis with a fresh authority; returns run(args) -> (code, stdout)."""
    monkeypatch.setenv("GRUNDWERK_REDIS", REDIS_URL)
    made = []

    def run(*args):
        code = main(list(args))
        return code, capsys.readouterr().out
    run.made = made
    yield run
    for aid in made:
        drop(client, aid)


def test_init_bootstrap_check_export_new_generation(cli, monkeypatch):
    _, out = cli("init")
    aid = out.strip()
    cli.made.append(aid)
    monkeypatch.setenv("GRUNDWERK_AUTHORITY", aid)
    token = json.loads(cli("bootstrap", "root")[1])["token"]
    monkeypatch.setenv("GRUNDWERK_TOKEN", token)
    code, out = cli("check", "--namespace", "research", "--role", "admin")
    assert code == 0 and json.loads(out)["store"]["authority_id"] == aid
    assert cli("check", "--namespace", "research", "--role", "runner")[0] == 1
    assert token not in cli("export")[1]
    assert cli("new-generation")[1].strip().startswith("gen_")


def test_later_commands_use_the_policy_bound_at_bootstrap(cli, monkeypatch, tmp_path):
    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps({"administers": {"owner": ["owner", "reader"]}, "bootstrap_role": "owner",
                               "version": "app/1"}))
    aid = cli("init")[1].strip()
    cli.made.append(aid)
    monkeypatch.setenv("GRUNDWERK_AUTHORITY", aid)
    token = json.loads(cli("bootstrap", "root", "--policy", str(pol))[1])["token"]
    monkeypatch.setenv("GRUNDWERK_TOKEN", token)
    code, out = cli("check", "--namespace", "x", "--role", "owner")
    assert code == 0 and json.loads(out)["policy_version"] == "app/1"     # not the generic policy


def test_backup_restore_and_migrate_commands(cli, monkeypatch, tmp_path):
    from conftest import redis_client, drop
    aid = cli("init")[1].strip()
    cli.made.append(aid)
    monkeypatch.setenv("GRUNDWERK_AUTHORITY", aid)
    token = json.loads(cli("bootstrap", "root")[1])["token"]
    monkeypatch.setenv("GRUNDWERK_TOKEN", token)
    out = json.loads(cli("backup", str(tmp_path / "b.json"))[1])
    assert out["verified"] and out["authority_id"] == aid
    assert json.loads(cli("migrate", "--backup", str(tmp_path / "m.json"))[1]) == {"migrated": False, "schema": 1}
    other = REDIS_URL.rsplit("/", 1)[0] + "/14"
    try:
        assert "new-generation" in cli("--redis", other, "restore", str(tmp_path / "b.json"))[1]
        assert cli("--redis", other, "new-generation")[1].startswith("gen_")
    finally:
        drop(redis_client(db=14), aid)
