import pytest
from ravshield.batch import scan_directory
from ravshield.intel.file.yara_scan import compile_yara, scan_compiled_yara

yara = pytest.importorskip("yara")
RULE = 'rule demo { strings: $a = "RAVSHIELD_TEST" condition: $a }'

def test_compile_once(tmp_path, monkeypatch):
    for i in range(5):
        (tmp_path / str(i)).write_text("RAVSHIELD_TEST")
    original = yara.compile
    calls = []
    def compile_counted(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)
    monkeypatch.setattr(yara, "compile", compile_counted)
    result = scan_directory(tmp_path, yara_rules=RULE)
    assert result.scanned == 5 and result.failed == 0
    assert len(calls) == 1
    assert all(any(f["code"].startswith("yara_match:") for f in x["report"]["findings"]) for x in result.results)

def test_reuse_compiled(tmp_path):
    rules = compile_yara(RULE)
    p = tmp_path / "sample"
    p.write_text("RAVSHIELD_TEST")
    assert scan_compiled_yara(p, rules)[0].rule == "demo"
    p.write_text("ordinary")
    assert scan_compiled_yara(p, rules) == ()

@pytest.mark.parametrize("timeout", [0, 31, True])
def test_compiled_timeout(tmp_path, timeout):
    with pytest.raises(ValueError):
        scan_compiled_yara(tmp_path / "missing", compile_yara(RULE), timeout=timeout)

def test_compiled_directory(tmp_path):
    with pytest.raises(ValueError, match="regular file"):
        scan_compiled_yara(tmp_path, compile_yara(RULE))
