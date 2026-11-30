"""Opt-in, hash-only VirusTotal reputation. No file uploads."""
import hashlib
import json
import os
import stat
import time
from dataclasses import dataclass, replace
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError
from pathlib import Path

class ReputationError(ValueError):
    pass

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None

@dataclass(frozen=True)
class Reputation:
    malicious: int
    suspicious: int

class VirusTotalClient:
    def __init__(self, api_key, *, timeout=10, max_requests=4, opener=None):
        if not isinstance(api_key, str) or not api_key or not api_key.isascii() or not api_key.isalnum():
            raise ValueError('Set a valid VIRUSTOTAL_API_KEY')
        self._key = api_key
        self.timeout = timeout
        self.max_requests = max_requests
        self._opener = opener or build_opener(NoRedirect())
        self._cache = {}
        self._requests = 0
        self._blocked = False

    def lookup(self, digest):
        if len(digest) != 64 or any(c not in '0123456789abcdef' for c in digest):
            raise ValueError('Invalid SHA-256 digest')
        if digest in self._cache:
            return self._cache[digest]
        if self._blocked or self._requests >= self.max_requests:
            raise ReputationError('Online request budget exhausted or rate limited')
        self._requests += 1
        request = Request('https://www.virustotal.com/api/v3/files/' + digest, headers={'x-apikey': self._key, 'Accept': 'application/json'})
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                data = response.read(1024 * 1024 + 1)
            if len(data) > 1024 * 1024:
                raise ReputationError('Oversized reputation response')
            stats = json.loads(data)['data']['attributes']['last_analysis_stats']
            values = [stats[k] for k in ('malicious', 'suspicious')]
            if any(type(v) is not int or not 0 <= v <= 100000 for v in values):
                raise ValueError('Invalid counts')
            result = Reputation(*values)
        except HTTPError as exc:
            if exc.code == 404:
                result = None
            else:
                if exc.code in (401, 403, 429):
                    self._blocked = True
                raise ReputationError(f'Reputation service HTTP {exc.code}') from None
        except (URLError, OSError, ValueError, KeyError, TypeError) as exc:
            raise ReputationError('Reputation request failed or invalid response') from None
        self._cache[digest] = result
        return result

def file_digest(path):
    fd = os.open(Path(path).expanduser(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        limit = 256 * 1024 * 1024
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('Expected regular file within hash size limit')
        digest = hashlib.sha256()
        total = 0
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            while chunk := stream.read(1024 * 1024):
                total += len(chunk)
                if total > limit:
                    raise ValueError('File exceeds hash size limit')
                digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)

def enrich_online_report(report, path, client):
    from ravshield.intel.file.report import SecurityFinding
    try:
        result = client.lookup(file_digest(path))
    except (OSError, ValueError) as exc:
        return replace(report, warnings=report.warnings + ('Online reputation unavailable; local findings retained.',))
    if result is None:
        return replace(report, warnings=report.warnings + ('VirusTotal has no record for this hash; not proof of safety.',))
    if not (result.malicious or result.suspicious):
        return replace(report, warnings=report.warnings + ('VirusTotal reported no malicious or suspicious detections; not proof of safety.',))
    severity = 'high' if result.malicious else 'medium'
    finding = SecurityFinding('online:virustotal', severity, f'VirusTotal reports {result.malicious} malicious and {result.suspicious} suspicious detections; verify independently.')
    return replace(report, findings=report.findings + (finding,), risk_level='high' if report.risk_level == 'high' else severity)
