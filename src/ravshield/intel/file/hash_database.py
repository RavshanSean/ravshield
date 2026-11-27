"""Bounded offline hash reputation from trusted JSON records."""
import hashlib
import json
import os
import stat
from dataclasses import dataclass, replace
from pathlib import Path
from types import MappingProxyType

MAX_DATABASE_BYTES = 16 * 1024 * 1024
MAX_FILE_BYTES = 256 * 1024 * 1024
LENGTHS = {'sha256': 64, 'sha1': 40, 'md5': 32}

@dataclass(frozen=True, slots=True)
class HashRecord:
    algorithm: str
    digest: str
    classification: str
    label: str
    source: str


def _read(path, limit):
    fd = os.open(Path(path).expanduser(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError('Expected a regular file within size limit')
        with os.fdopen(fd, 'rb', closefd=False) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError('File exceeds size limit')
        return data
    finally:
        os.close(fd)


def load_hash_database(path):
    rows = json.loads(_read(path, MAX_DATABASE_BYTES))
    if not isinstance(rows, list) or len(rows) > 100000:
        raise ValueError('Expected a list of at most 100000 records')
    records = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'algorithm','digest','classification','label','source'} or not all(isinstance(v,str) for v in row.values()):
            raise ValueError('Invalid hash record')
        r = HashRecord(**row)
        r = replace(r, algorithm=r.algorithm.lower(), digest=r.digest.lower())
        if r.algorithm not in LENGTHS or len(r.digest) != LENGTHS[r.algorithm] or any(c not in '0123456789abcdef' for c in r.digest):
            raise ValueError('Invalid hash digest')
        if r.classification not in ('malicious','trusted') or (r.classification == 'trusted' and r.algorithm != 'sha256'):
            raise ValueError('Invalid classification; trusted records require SHA-256')
        if any(not s.strip() or len(s)>256 or not s.isprintable() for s in (r.label,r.source)):
            raise ValueError('Invalid metadata')
        key = (r.algorithm,r.digest)
        if key in records and records[key] != r:
            raise ValueError('Conflicting duplicate hash')
        records[key] = r
    return MappingProxyType(records)


def match_file_hashes(path, database):
    data = _read(path, MAX_FILE_BYTES)
    matches = []
    for algorithm in LENGTHS:
        digest = hashlib.new(algorithm, data, usedforsecurity=False).hexdigest()
        record = database.get((algorithm,digest))
        if record is not None:
            matches.append(record)
    return tuple(matches)


def enrich_hash_report(report, path, database):
    from ravshield.intel.file.report import SecurityFinding
    matches = match_file_hashes(path, database)
    findings = list(report.findings)
    warnings = list(report.warnings)
    risk = report.risk_level
    for r in matches:
        if r.classification == 'trusted':
            warnings.append(f'Trusted SHA-256 match: {r.label} ({r.source}); does not override findings.')
        else:
            severity = 'high' if r.algorithm == 'sha256' else 'medium'
            findings.append(SecurityFinding('hash_match:' + r.algorithm, severity, f'Malicious database match: {r.label} ({r.source}); verify provenance.'))
            if severity == 'high' or risk != 'high':
                risk = severity
    return replace(report, findings=tuple(findings), warnings=tuple(warnings), risk_level=risk)
