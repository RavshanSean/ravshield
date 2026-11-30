"""Auditable review annotations; never suppress findings or lower risk."""
from dataclasses import dataclass, replace
from ravshield.intel.file.hash_database import _read
import json

@dataclass(frozen=True, slots=True)
class ReviewPolicy:
    entries: tuple[tuple[str, str], ...]


def load_policy(path):
    rows = json.loads(_read(path, 256 * 1024))
    if not isinstance(rows, list) or len(rows) > 1000:
        raise ValueError('Expected at most 1000 policy entries')
    entries = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'code', 'reason'}:
            raise ValueError('Invalid policy entry')
        code, reason = row['code'], row['reason']
        if not isinstance(code, str) or not 1 <= len(code) <= 200 or not code.isascii() or not all(c.isalnum() or c in '_:-' for c in code):
            raise ValueError('Invalid exact finding code')
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 500 or not reason.isprintable():
            raise ValueError('Invalid review reason')
        if code in entries:
            raise ValueError('Duplicate policy code')
        entries[code] = reason
    return ReviewPolicy(tuple(sorted(entries.items())))


def apply_policy(report, policy):
    reasons = dict(policy.entries)
    annotations = tuple(f'Review policy annotation for {f.code}: {reasons[f.code]}; finding retained.' for f in report.findings if f.code in reasons)
    return replace(report, warnings=tuple(dict.fromkeys(report.warnings + annotations)))
