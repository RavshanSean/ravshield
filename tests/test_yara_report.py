from unittest.mock import patch
import pytest
from ravshield.intel.file.report import SecurityReport, SecurityFinding
from ravshield.intel.file.yara_scan import YaraMatch
from ravshield.intel.file.yara_report import scan_file_with_yara

@pytest.mark.parametrize('risk,complete,expected', [('informational',True,'medium'),('low',True,'medium'),('medium',True,'medium'),('high',True,'high'),('unknown',False,'medium')])
def test_match(risk,complete,expected):
    base = SecurityReport('pdf','pdf',risk,(),('warning',),complete)
    with patch('ravshield.intel.file.yara_report.scan_file',return_value=base), patch('ravshield.intel.file.yara_report.scan_yara',return_value=(YaraMatch('demo','default',()),)) as scan:
        result = scan_file_with_yara('sample','rule',timeout=3)
    scan.assert_called_once_with('sample','rule',timeout=3)
    assert result.risk_level == expected
    assert result.scan_complete == complete
    assert result.warnings == base.warnings
    assert result.needs_review
    assert result.findings[0].code == 'yara_match:default:demo'

def test_no_match():
    base = SecurityReport('unknown',None,'unknown',(),(),False)
    with patch('ravshield.intel.file.yara_report.scan_file',return_value=base), patch('ravshield.intel.file.yara_report.scan_yara',return_value=()):
        assert scan_file_with_yara('sample','rule') is base

def test_error():
    with patch('ravshield.intel.file.yara_report.scan_yara',side_effect=ValueError('invalid rule')):
        with pytest.raises(ValueError,match='invalid rule'):
            scan_file_with_yara('sample','rule')

def test_preserve_findings():
    base = SecurityReport('pdf','pdf','high',(SecurityFinding('pdf_javascript','high','indicator'),),(),True)
    with patch('ravshield.intel.file.yara_report.scan_file',return_value=base), patch('ravshield.intel.file.yara_report.scan_yara',return_value=(YaraMatch('a','default',()),YaraMatch('b','default',()))):
        result = scan_file_with_yara('sample','rule')
    assert result.findings[:1] == base.findings
    assert len(result.findings) == 3
