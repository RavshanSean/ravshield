import pytest
from ravshield.intel.file.yara_builtin import list_builtin_rules, select_builtin_rules, get_builtin_rule

@pytest.mark.parametrize('name', ['Launch','Submit_Form','Open_Action'])
def test_action_catalog(name):
    rule = get_builtin_rule('RavShield_PDF_'+name)
    assert rule.category == 'action'
    assert rule.confidence == 'low'
    assert rule.severity == 'medium'

def test_exclude():
    name = 'RavShield_PDF_JavaScript'
    assert name not in select_builtin_rules(exclude=(name,))

def test_unknown_exclude():
    with pytest.raises(ValueError):
        select_builtin_rules(exclude=('missing',))

def test_empty_selection():
    name = 'RavShield_PDF_JavaScript'
    with pytest.raises(ValueError):
        select_builtin_rules(name=name, exclude=(name,))

def test_metadata():
    assert all(r.severity in ('low','medium','high') and r.confidence in ('low','medium','high') for r in list_builtin_rules())

def test_compile_and_match(tmp_path):
    pytest.importorskip('yara')
    from ravshield.intel.file.yara_scan import scan_yara
    p = tmp_path / 'sample.pdf'
    p.write_bytes(b'%PDF-1.7 /Launch /SubmitForm /OpenAction')
    matches = scan_yara(p, select_builtin_rules(category='action'))
    assert len(matches) == 3
