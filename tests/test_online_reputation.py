import io
import json
import hashlib
import pytest
from urllib.error import HTTPError
from ravshield.intel.file.online_reputation import VirusTotalClient, ReputationError, Reputation, file_digest

class Fake:
    def __init__(self, data=None, code=None):
        self.data, self.code, self.calls = data, code, 0
    def open(self, request, timeout):
        self.calls += 1
        assert request.full_url.startswith('https://www.virustotal.com/api/v3/files/')
        assert request.get_method() == 'GET'
        if self.code:
            raise HTTPError(request.full_url, self.code, '', {}, None)
        return io.BytesIO(json.dumps(self.data).encode())

def test_cache():
    fake = Fake({'data': {'attributes': {'last_analysis_stats': {'malicious': 2, 'suspicious': 1}}}})
    client = VirusTotalClient('test', opener=fake)
    assert client.lookup('a'*64) == Reputation(2,1)
    assert client.lookup('a'*64) == Reputation(2,1)
    assert fake.calls == 1

def test_missing():
    assert VirusTotalClient('test', opener=Fake(code=404)).lookup('a'*64) is None

def test_rate_limit():
    fake = Fake(code=429)
    client = VirusTotalClient('test', opener=fake)
    for _ in range(2):
        with pytest.raises(ReputationError): client.lookup('a'*64)
    assert fake.calls == 1

def test_invalid_response():
    with pytest.raises(ReputationError): VirusTotalClient('test', opener=Fake({})).lookup('a'*64)

def test_budget():
    client = VirusTotalClient('test', opener=Fake(code=404), max_requests=1)
    client.lookup('a'*64)
    with pytest.raises(ReputationError): client.lookup('b'*64)

def test_invalid_digest():
    with pytest.raises(ValueError): VirusTotalClient('test').lookup('../')

def test_missing_key():
    with pytest.raises(ValueError): VirusTotalClient(None)

def test_hash(tmp_path):
    p = tmp_path/'sample'; p.write_bytes(b'hello')
    assert file_digest(p) == hashlib.sha256(b'hello').hexdigest()

def test_symlink(tmp_path):
    p = tmp_path/'sample'; p.write_bytes(b'hello')
    link = tmp_path/'link'; link.symlink_to(p)
    with pytest.raises(OSError): file_digest(link)
