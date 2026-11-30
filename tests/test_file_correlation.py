from types import SimpleNamespace as S
import pytest
from ravshield.intel.file.correlation import correlate_report

def report(*rows, warnings=(), complete=True):
    return S(findings=[S(code=c,severity=s) for c,s in rows], warnings=warnings, scan_complete=complete, risk_level='high')

@pytest.mark.parametrize('rows,score', [([],0),([('pdf_links','low')],10),([('pdf_links','low')]*2,10),([('pdf_javascript','high'),('yara_match:default:RavShield_PDF_JavaScript','medium')],45),([('hash_match:sha256','high'),('online:virustotal','medium')],45),([(str(i),'high') for i in range(5)],100)])
def test_score(rows,score):
    assert correlate_report(report(*rows))['score']==score

def test_conflict():
    assert correlate_report(report(('online:virustotal','high'),warnings=('Trusted SHA-256 match: example',)))['reputation_conflict']

def test_incomplete():
    assert not correlate_report(report(complete=False))['scan_complete']

def test_sources():
    result=correlate_report(report(('hash_match:sha256','high'),('online:virustotal','medium')))
    assert result['evidence'][0]['sources']==('local_hash','online_reputation')
