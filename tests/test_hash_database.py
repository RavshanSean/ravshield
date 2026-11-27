import hashlib
import json
import pytest
from ravshield.intel.file.hash_database import load_hash_database, match_file_hashes, enrich_hash_report


def record(algorithm='sha256', classification='malicious'):
    return dict(algorithm=algorithm, digest=hashlib.new(algorithm,b'fixture').hexdigest(), classification=classification,label='fixture',source='test')


def database(tmp_path, rows):
    p=tmp_path/'db.json'; p.write_text(json.dumps(rows)); return load_hash_database(p)

@pytest.mark.parametrize('algorithm',['sha256','sha1','md5'])
def test_match(tmp_path,algorithm):
    db=database(tmp_path,[record(algorithm)]); p=tmp_path/'file'; p.write_bytes(b'fixture'); assert len(match_file_hashes(p,db))==1

def test_duplicate(tmp_path):
    assert len(database(tmp_path,[record(),record()]))==1

def test_conflict(tmp_path):
    with pytest.raises(ValueError): database(tmp_path,[record(),record(classification='trusted')])

@pytest.mark.parametrize('algorithm',['md5','sha1'])
def test_weak_trust(tmp_path,algorithm):
    with pytest.raises(ValueError): database(tmp_path,[record(algorithm,'trusted')])

def test_bad_digest(tmp_path):
    r=record(); r['digest']='z'*64
    with pytest.raises(ValueError): database(tmp_path,[r])

def test_no_match(tmp_path):
    db=database(tmp_path,[record()]); p=tmp_path/'file'; p.write_bytes(b'other'); assert not match_file_hashes(p,db)

def test_symlink(tmp_path):
    db=database(tmp_path,[]); p=tmp_path/'file'; p.write_bytes(b'fixture'); link=tmp_path/'link'; link.symlink_to(p)
    with pytest.raises(OSError): match_file_hashes(link,db)

def test_report(tmp_path):
    from ravshield.intel.file.report import SecurityReport
    p=tmp_path/'file'; p.write_bytes(b'fixture'); r=SecurityReport('unknown',None,'unknown',(),(),False)
    result=enrich_hash_report(r,p,database(tmp_path,[record()])); assert result.risk_level=='high' and not result.scan_complete

def test_trust_preserves_risk(tmp_path):
    from ravshield.intel.file.report import SecurityReport
    p=tmp_path/'file'; p.write_bytes(b'fixture'); r=SecurityReport('unknown',None,'high',(),(),False)
    result=enrich_hash_report(r,p,database(tmp_path,[record(classification='trusted')])); assert result.risk_level=='high' and result.warnings
