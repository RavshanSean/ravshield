import json
import pytest
from ravshield.cli import main

@pytest.fixture
def rule(tmp_path):
    pytest.importorskip("yara")
    path = tmp_path / "test.yar"
    path.write_text("rule demo { condition: true }")
    return path

def test_valid(rule, capsys):
    assert main(["validate-rules", str(rule)]) == 0
    assert "compiled successfully" in capsys.readouterr().out

def test_json(rule, capsys):
    assert main(["validate-rules", str(rule), "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"valid": True}

@pytest.mark.parametrize("source", ["invalid rule", "", 'include "other.yar"', " " * 262145 + "rule x { condition: true }"])
def test_invalid(rule, source, capsys):
    rule.write_text(source)
    assert main(["validate-rules", str(rule), "--json"]) == 2
    assert json.loads(capsys.readouterr().out)["valid"] is False

def test_missing(rule):
    assert main(["validate-rules", str(rule.parent / "missing")]) == 2

def test_symlink(rule):
    link = rule.parent / "link.yar"
    link.symlink_to(rule)
    assert main(["validate-rules", str(link)]) == 2
