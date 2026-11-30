import json
import pytest
from ravshield.intel.file.policy import load_policy, apply_policy
from ravshield.intel.file.report import SecurityReport, SecurityFinding


def test_annotation(tmp_path):
    p = tmp_path / 'policy.json'
    p.write_text(json.dumps([{'code':'pdf_javascript','reason':'Reviewed template'}]))
    r = SecurityReport('pdf','pdf','high',(SecurityFinding('pdf_javascript','high','marker'),),(),False)
    result = apply_policy(r, load_policy(p))
    assert result.findings == r.findings
    assert result.risk_level == 'high'
    assert result.needs_review and not result.scan_complete
    assert 'Reviewed template' in result.warnings[0]
    assert apply_policy(result, load_policy(p)) == result

@pytest.mark.parametrize('rows', [ {}, [{'code':'*','reason':'x'}], [{'code':'x','reason':''}], [{'code':'x','reason':'a\nb'}], [{'code':'x','reason':'a'}]*2, [{'code':'x','reason':'a','extra':1}] ])
def test_invalid(tmp_path, rows):
    p = tmp_path / 'policy.json'
    p.write_text(json.dumps(rows))
    with pytest.raises(ValueError):
        load_policy(p)


def test_symlink(tmp_path):
    p = tmp_path / 'policy.json'; p.write_text('[]')
    link = tmp_path / 'link'; link.symlink_to(p)
    with pytest.raises(OSError):
        load_policy(link)
