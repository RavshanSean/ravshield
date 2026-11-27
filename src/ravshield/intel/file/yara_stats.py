"""Summarize YARA findings in existing serialized batch reports."""
from collections import Counter


def yara_statistics(results):
    counts = Counter()
    severities = Counter()
    matched = successful = failed = 0
    for item in results:
        if item['status'] != 'ok':
            failed += 1
            continue
        successful += 1
        findings = [f for f in item['report']['findings'] if f['code'].startswith('yara_match:')]
        matched += bool(findings)
        counts.update(f['code'] for f in findings)
        severities.update(f['severity'] for f in findings)
    return {'successful_files': successful, 'failed_files': failed,
            'files_with_matches': matched, 'total_matches': sum(counts.values()),
            'by_rule': dict(sorted(counts.items())), 'by_severity': dict(sorted(severities.items()))}
