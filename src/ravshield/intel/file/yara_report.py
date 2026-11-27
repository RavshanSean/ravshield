"""Opt-in YARA enrichment of existing file security reports."""
from dataclasses import replace
from pathlib import Path
from ravshield.intel.file.report import SecurityFinding, SecurityReport, scan_file
from ravshield.intel.file.yara_scan import scan_yara, scan_compiled_yara
from ravshield.intel.file.yara_builtin import get_builtin_rule


def scan_file_with_yara(file_path: str | Path, rule_source: str, *, timeout: int = 5, builtin: bool = False) -> SecurityReport:
    return _merge(file_path, scan_yara(file_path, rule_source, timeout=timeout), builtin=builtin)


def scan_file_with_compiled_yara(file_path, rules, *, timeout=5, builtin=False):
    return _merge(file_path, scan_compiled_yara(file_path, rules, timeout=timeout), builtin=builtin)


def _merge(file_path, matches, *, builtin=False):
    report = scan_file(file_path)
    if not matches:
        return report
    findings = []
    for m in matches:
        metadata = get_builtin_rule(m.rule) if builtin and m.namespace == 'default' else None
        severity = metadata.severity if metadata else 'medium'
        confidence = metadata.confidence if metadata else 'unclassified'
        findings.append(SecurityFinding('yara_match:' + m.namespace + ':' + m.rule,
            severity, f'YARA rule matched: {m.namespace}:{m.rule}. Signature confidence: {confidence}. Review required; not a malware verdict.'))
    order = {'unknown': 0, 'informational': 0, 'low': 1, 'medium': 2, 'high': 3}
    risk = max([report.risk_level] + [f.severity for f in findings], key=order.__getitem__)
    return replace(report, findings=report.findings + tuple(findings), risk_level=risk)
