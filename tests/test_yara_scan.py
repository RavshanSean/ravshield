import pytest
from ravshield.intel.file import yara_scan

yara = pytest.importorskip("yara")
RULE = 'rule demo : test { strings: $a = "RAVSHIELD_TEST" condition: $a }'

@pytest.fixture
def sample(tmp_path):
    p = tmp_path / "sample.txt"
    p.write_text("RAVSHIELD_TEST")
    return p

def test_match(sample):
    result = yara_scan.scan_yara(sample, RULE)
    assert result == (yara_scan.YaraMatch("demo", "default", ("test",)),)

def test_no_match(sample):
    sample.write_text("ordinary text")
    assert yara_scan.scan_yara(sample, RULE) == ()

def test_invalid_rule(sample):
    with pytest.raises(yara.SyntaxError):
        yara_scan.scan_yara(sample, "invalid rule")

def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        yara_scan.scan_yara(tmp_path / "missing", RULE)

def test_size_limit(sample, monkeypatch):
    monkeypatch.setattr(yara_scan, "MAX_FILE_BYTES", 2)
    with pytest.raises(ValueError, match="size limit"):
        yara_scan.scan_yara(sample, RULE)

def test_symlink(sample):
    link = sample.with_name("link")
    link.symlink_to(sample)
    with pytest.raises(OSError):
        yara_scan.scan_yara(link, RULE)

def test_directory(tmp_path):
    with pytest.raises(ValueError, match="regular file"):
        yara_scan.scan_yara(tmp_path, RULE)

@pytest.mark.parametrize("timeout", [0, 31, True, 1.5])
def test_invalid_timeout(sample, timeout):
    with pytest.raises(ValueError, match="timeout"):
        yara_scan.scan_yara(sample, RULE, timeout=timeout)

def test_empty_rule(sample):
    with pytest.raises(ValueError, match="nonempty"):
        yara_scan.scan_yara(sample, "")

def test_rule_size(sample, monkeypatch):
    monkeypatch.setattr(yara_scan, "MAX_RULE_BYTES", 2)
    with pytest.raises(ValueError, match="size limit"):
        yara_scan.scan_yara(sample, RULE)

def test_include_disabled(sample):
    with pytest.raises(yara.SyntaxError):
        yara_scan.scan_yara(sample, 'include "other.yar"')
