import json
import pytest
from ravshield.cli import main
from ravshield.intel.file.yara_scan import MAX_RULE_BYTES

pytest.importorskip("yara")

@pytest.fixture
def inputs(tmp_path):
    target = tmp_path / "sample.pdf"
    target.write_bytes(b"%PDF-1.4\nRAVSHIELD_TEST_MARKER\n%%EOF\n")
    rules = tmp_path / "test.yar"
    rules.write_text('rule Demo { strings: $a = "RAVSHIELD_TEST_MARKER" condition: $a }')
    return target, rules

@pytest.mark.parametrize("raw", [False, True])
def test_match(inputs, capsys, raw):
    target, rules = inputs
    args = ["scan", str(target), "--yara-rules", str(rules), "--json"]
    if raw:
        args.append("--raw")
    assert main(args) == 0
    report = json.loads(capsys.readouterr().out)
    assert any(f["code"].startswith("yara_match:") for f in report["findings"])

def test_no_match(inputs, capsys):
    target, rules = inputs
    rules.write_text("rule Demo { condition: false }")
    assert main(["scan", str(target), "--yara-rules", str(rules), "--json"]) == 0
    assert not any(f["code"].startswith("yara_match:") for f in json.loads(capsys.readouterr().out)["findings"])

@pytest.mark.parametrize("kind", ["invalid", "missing", "large", "directory", "symlink", "timeout"])
def test_errors(inputs, tmp_path, capsys, kind):
    target, rules = inputs
    extra = []
    if kind == "invalid": rules.write_text("not a rule")
    elif kind == "missing": rules.unlink()
    elif kind == "large": rules.write_bytes(b"x" * (MAX_RULE_BYTES + 1))
    elif kind == "directory": rules = tmp_path
    elif kind == "symlink":
        link = tmp_path / "link.yar"
        link.symlink_to(rules)
        rules = link
    elif kind == "timeout": extra = ["--yara-timeout", "0"]
    assert main(["scan", str(target), "--yara-rules", str(rules), *extra]) == 2
    assert "scan failed" in capsys.readouterr().err

def test_output(inputs, tmp_path):
    target, rules = inputs
    output = tmp_path / "report.json"
    assert main(["scan", str(target), "--yara-rules", str(rules), "--json", "--output", str(output)]) == 0
    assert any(f["code"].startswith("yara_match:") for f in json.loads(output.read_text())["findings"])
