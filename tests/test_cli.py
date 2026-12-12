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
    code, out = cli("check", "--namespace", "research", "--role", "grundwerk.admin")   # infrastructure-only
    assert code == 0 and json.loads(out)["store"]["authority_id"] == aid
    assert cli("check", "--namespace", "research", "--role", "grundwerk.decide.app")[0] == 1
    assert token not in cli("export")[1]
    assert cli("new-generation")[1].strip().startswith("gen_")


def test_later_commands_use_the_policy_bound_at_bootstrap(cli, monkeypatch, tmp_path):
    pol = tmp_path / "policy.json"
    pol.write_text(json.dumps({"domain": "app", "administers": {"app.owner": ["app.owner", "app.reader"]},
                               "bootstrap_role": "app.owner", "version": "app/1"}))
    aid = cli("init")[1].strip()
    cli.made.append(aid)
    monkeypatch.setenv("GRUNDWERK_AUTHORITY", aid)
    token = json.loads(cli("bootstrap", "root", "--policy", str(pol))[1])["token"]
    monkeypatch.setenv("GRUNDWERK_TOKEN", token)
    code, out = cli("check", "--namespace", "x", "--role", "app.owner")
    assert code == 0 and json.loads(out)["policy_version"] == "app/1"     # the registered application policy


def test_backup_restore_recover_and_migrate_commands_external(cli, monkeypatch, tmp_path):
    from conftest import drop, redis_client
    aid = cli("init")[1].strip()
    cli.made.append(aid)
    monkeypatch.setenv("GRUNDWERK_AUTHORITY", aid)
    token = json.loads(cli("bootstrap", "root")[1])["token"]
    monkeypatch.setenv("GRUNDWERK_TOKEN", token)
    out = json.loads(cli("backup", "--output", str(tmp_path / "b.tar.gz"))[1])
    assert out["verified"] in ("full", "live") and out["authority_id"] == aid
    assert json.loads(cli("backup", "verify", str(tmp_path / "b.tar.gz"))[1])["level"] == "checksum"
    assert json.loads(cli("migrate", "--backup", str(tmp_path / "m.tar.gz"))[1]) == {"migrated": False, "schema": 1}
    other = REDIS_URL.rsplit("/", 1)[0] + "/14"
    try:
        assert json.loads(cli("--redis", other, "restore", "--input", str(tmp_path / "b.tar.gz"))[1])["recovery_required"]
        result = json.loads(cli("--redis", other, "recover", "--handover", str(tmp_path / "h.json"),
                                "--acknowledge-grants-as-of-backup")[1])
        assert result["revoked"] >= 1
        new = json.load(open(tmp_path / "h.json"))["credentials"][0]["token"]
        monkeypatch.setenv("GRUNDWERK_TOKEN", new)
        assert cli("--redis", other, "check", "--namespace", "x", "--role", "grundwerk.admin")[0] == 0
    finally:
        drop(redis_client(db=14), aid)


def test_provision_command(cli, monkeypatch, tmp_path):
    from grundwerk.provision import read_handover
    aid = cli("init")[1].strip()
    cli.made.append(aid)
    monkeypatch.setenv("GRUNDWERK_AUTHORITY", aid)
    pol = tmp_path / "app.json"
    pol.write_text(json.dumps({"domain": "app", "administers": {"app.admin": ["app.admin", "app.user"]},
                               "bootstrap_role": "app.admin", "version": "app/1"}))
    legacy = tmp_path / "old_token"
    legacy.write_text("an-old-shared-installation-token-0123456789")
    handover = str(tmp_path / "h.json")
    out = json.loads(cli("provision", "--handover", handover, "--policy", str(pol), "--legacy-token-file",
                         str(legacy))[1])
    assert out["state"] == "created" and out["legacy"]
    monkeypatch.setenv("GRUNDWERK_TOKEN", "an-old-shared-installation-token-0123456789")
    assert cli("check", "--role", "app.admin")[0] == 0                       # old clients keep working
    assert cli("check", "--role", "grundwerk.admin")[0] == 1                 # with no new authority
    monkeypatch.setenv("GRUNDWERK_TOKEN", read_handover(handover)["admin"]["token"])
    assert cli("check", "--role", "grundwerk.admin")[0] == 0
