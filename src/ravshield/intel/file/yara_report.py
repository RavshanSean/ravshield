"""Opt-in YARA enrichment of existing file security reports."""
from dataclasses import replace
from pathlib import Path
from ravshield.intel.file.report import SecurityFinding, SecurityReport, scan_file
from ravshield.intel.file.yara_scan import scan_yara, scan_compiled_yara


def scan_file_with_yara(file_path: str | Path, rule_source: str, *, timeout: int = 5) -> SecurityReport:
    """Combine static findings with trusted YARA rules; errors propagate."""
    matches = scan_yara(file_path, rule_source, timeout=timeout)
    return _merge(file_path, matches)

def scan_file_with_compiled_yara(file_path, rules, *, timeout=5):
    return _merge(file_path, scan_compiled_yara(file_path, rules, timeout=timeout))

def _merge(file_path, matches):
    report = scan_file(file_path)
    if not matches:
        return report
    findings = tuple(SecurityFinding('yara_match:' + m.namespace + ':' + m.rule,
                                     'medium', f'YARA rule matched: {m.namespace}:{m.rule}. Review required; not a malware verdict.')
                     for m in matches)
    return replace(report, findings=report.findings + findings,
                   risk_level='high' if report.risk_level == 'high' else 'medium')
