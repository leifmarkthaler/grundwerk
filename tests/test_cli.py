import json

from grundwerk.cli import main


def test_init_bootstrap_check_export_backup(tmp_path, capsys, monkeypatch):
    db = str(tmp_path / "id.db")
    assert main(["init", db]) == 0
    aid = capsys.readouterr().out.strip()
    assert aid.startswith("auth_")
    main(["bootstrap", db, "root"])
    token = json.loads(capsys.readouterr().out)["token"]
    monkeypatch.setenv("GRUNDWERK_TOKEN", token)
    assert main(["check", db, "--namespace", "research", "--role", "admin"]) == 0
    d = json.loads(capsys.readouterr().out)
    assert d["outcome"] == "allowed" and d["store"]["authority_id"] == aid
    assert main(["check", db, "--namespace", "research", "--role", "runner"]) == 1
    capsys.readouterr()
    main(["export", db])
    assert token not in capsys.readouterr().out
    main(["backup", db, str(tmp_path / "copy.db")])
    capsys.readouterr()
    main(["new-generation", str(tmp_path / "copy.db")])
    assert capsys.readouterr().out.strip().startswith("gen_")


def test_later_commands_use_the_policy_bound_at_bootstrap(tmp_path, capsys, monkeypatch):
    db, pol = str(tmp_path / "id.db"), tmp_path / "policy.json"
    pol.write_text(json.dumps({"administers": {"owner": ["owner", "reader"]}, "bootstrap_role": "owner",
                               "version": "app/1"}))
    main(["init", db])
    main(["bootstrap", db, "root", "--policy", str(pol)])
    token = json.loads(capsys.readouterr().out.split("\n", 1)[1])["token"]
    monkeypatch.setenv("GRUNDWERK_TOKEN", token)
    assert main(["check", db, "--namespace", "x", "--role", "owner"]) == 0
    assert json.loads(capsys.readouterr().out)["policy_version"] == "app/1"     # not the generic policy
