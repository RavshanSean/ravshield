import pytest
from ravshield.intel.file.scan_history import save_history, list_history, get_history

def test_roundtrip(tmp_path):
    p = tmp_path/'history.db'
    i = save_history(p, 'scan', {'risk_level':'high'})
    assert get_history(p,i)['report'] == {'risk_level':'high'}
    assert p.stat().st_mode & 0o777 == 0o600

def test_order(tmp_path):
    p = tmp_path/'history.db'
    a = save_history(p,'scan',{})
    b = save_history(p,'batch',{})
    assert [r['id'] for r in list_history(p,1)] == [b]
    assert a != b

@pytest.mark.parametrize('limit',[0,101,True])
def test_limit(tmp_path,limit):
    with pytest.raises(ValueError): list_history(tmp_path/'db',limit)

def test_missing(tmp_path):
    with pytest.raises(ValueError): get_history(tmp_path/'db',1)

def test_symlink(tmp_path):
    p = tmp_path/'link'; p.symlink_to(tmp_path/'target')
    with pytest.raises(OSError): save_history(p,'scan',{})

def test_public_file(tmp_path):
    p = tmp_path/'db'; p.touch(); p.chmod(0o644)
    with pytest.raises(ValueError): list_history(p)
