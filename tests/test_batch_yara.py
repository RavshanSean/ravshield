import json
import pytest
from ravshield.batch import scan_directory
from ravshield.cli import main

pytest.importorskip('yara')
RULE = 'rule demo { strings: $a = "RAVSHIELD_TEST" condition: $a }'

@pytest.fixture
def samples(tmp_path):
    folder = tmp_path / 'samples'
    folder.mkdir()
    (folder / 'a.txt').write_text('RAVSHIELD_TEST')
    (folder / 'b.txt').write_text('ordinary')
    return folder

def test_batch_matches(samples):
    result = scan_directory(samples, yara_rules=RULE)
    assert result.scanned == 2 and result.failed == 0
    assert any(f['code'].startswith('yara_match:') for f in result.results[0]['report']['findings'])
    assert not any(f['code'].startswith('yara_match:') for f in result.results[1]['report']['findings'])

def test_invalid_rules(samples):
    with pytest.raises(ValueError):
        scan_directory(samples, yara_rules='invalid rule')

@pytest.mark.parametrize('timeout', [0, 31, True])
def test_timeout(samples, timeout):
    with pytest.raises(ValueError):
        scan_directory(samples, yara_rules=RULE, yara_timeout=timeout)

def test_limit(samples):
    with pytest.raises(ValueError):
        scan_directory(samples, yara_rules=RULE, limit=1)

def test_cli_json(samples, tmp_path, capsys):
    rules = tmp_path / 'rules.yar'
    rules.write_text(RULE)
    assert main(['batch', str(samples), '--yara-rules', str(rules), '--json']) == 0
    assert json.loads(capsys.readouterr().out)['scanned'] == 2

def test_cli_missing_rules(samples, tmp_path):
    assert main(['batch', str(samples), '--yara-rules', str(tmp_path / 'missing')]) == 2

def test_cli_export(samples, tmp_path):
    rules = tmp_path / 'rules.yar'
    rules.write_text(RULE)
    output = tmp_path / 'report.json'
    assert main(['batch', str(samples), '--yara-rules', str(rules), '--json', '--output', str(output)]) == 0
    assert json.loads(output.read_text())['scanned'] == 2

def test_file_error_isolated(samples, monkeypatch):
    import ravshield.batch as batch
    original = batch.scan_file_with_yara
    def scan(path, *args, **kwargs):
        if path.name == 'a.txt':
            raise OSError('test failure')
        return original(path, *args, **kwargs)
    monkeypatch.setattr(batch, 'scan_file_with_yara', scan)
    result = scan_directory(samples, yara_rules=RULE)
    assert result.failed == 1 and result.scanned == 1
