"""Conservative evidence grouping; scores are triage indices, not probabilities."""
from dataclasses import dataclass, asdict

WEIGHTS = {'informational': 0, 'low': 10, 'medium': 25, 'high': 45}
OVERLAPS = {'RavShield_PDF_JavaScript': 'pdf_javascript', 'RavShield_PDF_Embedded_File': 'pdf_embedded', 'RavShield_PDF_Submit_Form': 'pdf_submit', 'RavShield_PDF_Launch': 'pdf_actions', 'RavShield_PDF_Open_Action': 'pdf_actions'}

@dataclass(frozen=True)
class Evidence:
    group: str
    severity: str
    sources: tuple[str, ...]
    codes: tuple[str, ...]

def correlate_report(report):
    groups = {}
    for finding in report.findings:
        code = finding.code
        if code.startswith('yara_match:'):
            source = 'yara'
            group = OVERLAPS.get(code.rsplit(':', 1)[-1], code)
        elif code.startswith('hash_match:'):
            source, group = 'local_hash', 'hash_reputation'
        elif code.startswith('online:'):
            source, group = 'online_reputation', 'hash_reputation'
        else:
            source, group = 'static', code
        groups.setdefault(group, []).append((finding, source))
    evidence = tuple(Evidence(group, max((f.severity for f,s in rows), key=lambda v: WEIGHTS.get(v, 0)), tuple(sorted({s for f,s in rows})), tuple(sorted({f.code for f,s in rows}))) for group, rows in sorted(groups.items()))
    conflict = any(w.startswith('Trusted SHA-256 match:') for w in report.warnings) and any(e.group == 'hash_reputation' for e in evidence)
    return {'score': min(100, sum(WEIGHTS.get(e.severity, 0) for e in evidence)), 'risk_level': report.risk_level, 'scan_complete': report.scan_complete, 'reputation_conflict': conflict, 'evidence': [asdict(e) for e in evidence], 'note': 'Triage index only; overlapping evidence grouped conservatively. No malware or safety verdict.'}
