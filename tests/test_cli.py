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
