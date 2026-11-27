import json
import pytest
from ravshield.cli import main
from ravshield.intel.file.yara_builtin import RULE_CATALOG


def test_list(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert all(rule.name in out for rule in RULE_CATALOG)


def test_json(capsys):
    assert main(["rules", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == len(RULE_CATALOG)
    assert set(rows[0]) == {"name", "description", "category", "tags", "severity", "confidence"}


def test_category(capsys):
    assert main(["rules", "--category", "document", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == 2
    assert all(row["category"] == "document" for row in rows)


def test_empty_category(capsys):
    assert main(["rules", "--category", "unknown", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == []


def test_name(capsys):
    name = RULE_CATALOG[0].name
    assert main(["rules", "--name", name, "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert len(rows) == 1 and rows[0]["name"] == name


def test_unknown_name(capsys):
    assert main(["rules", "--name", "unknown"]) == 2
    assert "unknown rule" in capsys.readouterr().err


def test_conflicting_filters():
    with pytest.raises(SystemExit) as exc:
        main(["rules", "--name", "x", "--category", "test"])
    assert exc.value.code == 2


def test_empty_text(capsys):
    assert main(["rules", "--category", "unknown"]) == 0
    assert "No matching rules" in capsys.readouterr().out
