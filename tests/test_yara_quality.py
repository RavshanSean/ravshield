from unittest.mock import patch
import pytest
from ravshield.intel.file.report import SecurityReport
from ravshield.intel.file.yara_scan import YaraMatch
from ravshield.intel.file.yara_report import _merge
from ravshield.intel.file.yara_stats import yara_statistics

@pytest.mark.parametrize('builtin,risk,expected,confidence', [
    (True,'informational','low','high'), (False,'informational','medium','unclassified'),
    (True,'high','high','high'), (True,'unknown','low','high')])
def test_classification(builtin,risk,expected,confidence):
    base = SecurityReport('unknown',None,risk,(),(),False)
    with patch('ravshield.intel.file.yara_report.scan_file',return_value=base):
        result = _merge('sample',(YaraMatch('RavShield_EICAR_Test_Marker','default',()),),builtin=builtin)
    assert result.risk_level == expected
    assert not result.scan_complete
    assert f'Signature confidence: {confidence}' in result.findings[0].description

def test_statistics():
    finding = {'code':'yara_match:default:demo','severity':'medium'}
    results = [{'status':'ok','report':{'findings':[finding,finding]}},
               {'status':'ok','report':{'findings':[]}}, {'status':'error'}]
    stats = yara_statistics(results)
    assert stats['total_matches'] == 2
    assert stats['files_with_matches'] == 1
    assert stats['failed_files'] == 1
    assert stats['successful_files'] == 2
    assert stats['by_rule'] == {finding['code']:2}
    assert stats['by_severity'] == {'medium':2}

def test_empty_statistics():
    assert yara_statistics([])['total_matches'] == 0

def test_builtin_cli(tmp_path,capsys):
    pytest.importorskip('yara')
    import json
    from ravshield.cli import main
    p = tmp_path / 'sample.txt'
    p.write_text('EICAR-STANDARD-ANTIVIRUS-TEST-FILE!')
    assert main(['scan',str(p),'--yara-builtin','--json']) == 0
    report = json.loads(capsys.readouterr().out)
    assert report['risk_level'] == 'low'
    assert 'Signature confidence: high' in report['findings'][0]['explanation']

def test_batch_statistics(tmp_path):
    pytest.importorskip('yara')
    from ravshield.batch import scan_directory
    from ravshield.intel.file.yara_builtin import BUILTIN_RULES
    (tmp_path/'sample').write_text('EICAR-STANDARD-ANTIVIRUS-TEST-FILE!')
    result = scan_directory(tmp_path,yara_rules=BUILTIN_RULES,yara_builtin=True).to_dict()
    assert result['yara_statistics']['by_severity'] == {'low':1}
