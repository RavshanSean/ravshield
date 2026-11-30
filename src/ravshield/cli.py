"""Read-only command-line interface for RavShield file analysis."""
from __future__ import annotations

from dataclasses import asdict
from ravshield.intel.file.correlation import correlate_report
from ravshield.intel.file.policy import load_policy, apply_policy
import sqlite3
from ravshield.intel.file.scan_history import save_history, list_history, get_history
import argparse
import json
import sys
import os
import stat
from collections.abc import Sequence
from pathlib import Path

from ravshield.intel.file.report import scan_file
from ravshield.intel.file.report_explain import explain_security_report
from ravshield.intel.file.report_json import report_to_json
from ravshield.intel.file.yara_report import scan_file_with_yara
from ravshield.intel.file.yara_scan import MAX_RULE_BYTES, compile_yara
from ravshield.intel.file.yara_builtin import BUILTIN_RULES, list_builtin_rules, get_builtin_rule, select_builtin_rules
from ravshield.intel.file.hash_database import load_hash_database, enrich_hash_report
from ravshield.intel.file.online_reputation import VirusTotalClient, enrich_online_report
from ravshield.batch import MAX_BATCH_FILES, scan_directory


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ravshield", description="Static file triage, not a malware or safety verdict.")
    subparsers = parser.add_subparsers(dest="command", required=True)
    scan = subparsers.add_parser("scan", help="Analyze a single file without executing it")
    scan.add_argument("file", help="Path to a file to analyze")
    scan.add_argument("--json", action="store_true", help="Print a machine-readable JSON report")
    scan.add_argument("--raw", action="store_true", help="Show technical findings instead of explanations")
    scan.add_argument("--output", metavar="PATH", help="Save the report to a new file (never overwrite)")
    scan.add_argument("--virustotal", action="store_true", help="Send SHA-256 hash to VirusTotal")
    scan.add_argument("--hash-db", help="Trusted local JSON hash database")
    scan_rules = scan.add_mutually_exclusive_group()
    scan_rules.add_argument("--yara-rules", metavar="PATH", help="Trusted local YARA rule file")
    scan_rules.add_argument("--yara-builtin", action="store_true", help="Use built-in starter signatures")
    scan_rules.add_argument("--yara-name", help="Use one built-in rule by exact name")
    scan_rules.add_argument("--yara-category", help="Use built-in rules by exact category")
    scan.add_argument("--yara-exclude", action="append", default=[], help="Exclude a built-in rule by exact name")
    scan.add_argument("--yara-timeout", type=int, default=5, help="YARA matching timeout in seconds (1-30)")
    batch = subparsers.add_parser("batch", help="Analyze regular files in one directory (non-recursive)")
    batch.add_argument("directory", help="Directory containing files to analyze")
    batch.add_argument("--json", action="store_true", help="Print a machine-readable combined JSON report")
    batch.add_argument("--raw", action="store_true", help="Show technical findings instead of explanations")
    batch.add_argument("--limit", type=int, default=MAX_BATCH_FILES, help=f"Maximum files allowed (1-{MAX_BATCH_FILES})")
    batch.add_argument("--output", metavar="PATH", help="Save the report to a new file (never overwrite)")
    batch.add_argument("--virustotal", action="store_true", help="Send SHA-256 hashes to VirusTotal (four requests per run)")
    batch.add_argument("--hash-db", help="Trusted local JSON hash database")
    batch_rules = batch.add_mutually_exclusive_group()
    batch_rules.add_argument("--yara-rules", metavar="PATH", help="Trusted local YARA rule file")
    batch_rules.add_argument("--yara-builtin", action="store_true", help="Use built-in starter signatures")
    batch_rules.add_argument("--yara-name", help="Use one built-in rule by exact name")
    batch_rules.add_argument("--yara-category", help="Use built-in rules by exact category")
    batch.add_argument("--yara-exclude", action="append", default=[], help="Exclude a built-in rule by exact name")
    batch.add_argument("--yara-timeout", type=int, default=5, help="YARA matching timeout in seconds (1-30)")
    rules = subparsers.add_parser("rules", help="Inspect built-in YARA rule metadata")
    filters = rules.add_mutually_exclusive_group()
    filters.add_argument("--category", help="Filter by exact category")
    filters.add_argument("--name", help="Look up an exact rule identifier")
    rules.add_argument("--json", action="store_true", help="Print JSON metadata")
    validate = subparsers.add_parser("validate-rules", help="Compile trusted local YARA rules without scanning")
    validate.add_argument("file", help="Trusted local rule file")
    validate.add_argument("--json", action="store_true", help="Print JSON validation result")
    scan.add_argument("--correlate", action="store_true", help="Include evidence correlation")
    batch.add_argument("--correlate", action="store_true", help="Include evidence correlation")
    scan.add_argument("--policy", help="Local review annotation policy")
    batch.add_argument("--policy", help="Local review annotation policy")
    for command in (scan, batch):
        command.add_argument("--history-db", help="Save report in private local SQLite history")
    history = subparsers.add_parser("history", help="Read local scan history")
    history.add_argument("database")
    history.add_argument("--limit", type=int, default=20)
    history.add_argument("--id", type=int)
    return parser


def _emit(text: str, output: str | None) -> bool:
    """Print or create a new UTF-8 file without replacing an existing path."""
    if output is None:
        print(text)
        return True
    try:
        with Path(output).expanduser().open("x", encoding="utf-8") as handle:
            handle.write(text + "\n")
    except OSError as exc:
        print(f"ravshield: cannot save report: {exc}", file=sys.stderr)
        return False
    print(f"Report saved: {Path(output).expanduser()}")
    return True


def _read_rules(path: str) -> str:
    fd = os.open(Path(path).expanduser(), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Expected a regular rule file")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(MAX_RULE_BYTES + 1)
        if len(data) > MAX_RULE_BYTES:
            raise ValueError("Rule file exceeds size limit")
        return data.decode("utf-8")
    finally:
        os.close(fd)


def _has_rules(args):
    return args.yara_rules is not None or args.yara_builtin or args.yara_name is not None or args.yara_category is not None


def _rule_source(args):
    if args.yara_rules is not None:
        if args.yara_exclude:
            raise ValueError("Exclusions apply only to built-in rules")
        return _read_rules(args.yara_rules)
    return select_builtin_rules(name=args.yara_name, category=args.yara_category, exclude=tuple(args.yara_exclude))


def _scan_with_rules(args):
    try:
        import yara
    except ImportError as exc:
        raise ValueError('Install optional YARA support: pip install -e ".[yara]"') from exc
    try:
        return scan_file_with_yara(args.file, _rule_source(args), timeout=args.yara_timeout, **({"builtin": True} if args.yara_rules is None else {}))
    except yara.Error as exc:
        raise ValueError(f"YARA scan failed: {exc}") from exc


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "history":
        try:
            result = get_history(args.database, args.id) if args.id is not None else list_history(args.database, args.limit)
            print(json.dumps(result, indent=2))
            return 0
        except (OSError, ValueError, sqlite3.Error) as exc:
            print(f"ravshield: history failed: {exc}", file=sys.stderr)
            return 2
    if args.command == "validate-rules":
        try:
            import yara
            try:
                compile_yara(_read_rules(args.file))
            except yara.Error as exc:
                raise ValueError(str(exc)) from exc
        except (ImportError, OSError, ValueError) as exc:
            message = 'Install optional YARA support: pip install -e ".[yara]"' if isinstance(exc, ImportError) else str(exc)
            if args.json:
                print(json.dumps({"valid": False, "error": message}))
            else:
                print(f"ravshield: rule validation failed: {message}", file=sys.stderr)
            return 2
        print(json.dumps({"valid": True}) if args.json else "YARA rules compiled successfully.")
        return 0
    if args.command == "rules":
        if args.name is not None:
            rule = get_builtin_rule(args.name)
            if rule is None:
                print(f"ravshield: unknown rule: {args.name}", file=sys.stderr)
                return 2
            rules = (rule,)
        else:
            rules = list_builtin_rules(category=args.category)
        if args.json:
            print(json.dumps([asdict(rule) for rule in rules], indent=2))
        elif not rules:
            print("No matching rules.")
        else:
            for rule in rules:
                print(f"{rule.name} [{rule.category}]")
                print(f"  {rule.description}")
                print(f"  Severity: {rule.severity}; confidence: {rule.confidence}")
                print(f"  Tags: {', '.join(rule.tags)}")
        return 0
    try:
        policy = load_policy(args.policy) if args.policy else None
    except (OSError, ValueError) as exc:
        print(f"ravshield: invalid policy: {exc}", file=sys.stderr)
        return 2
    online = None
    if args.virustotal:
        try:
            online = VirusTotalClient(os.environ.get("VIRUSTOTAL_API_KEY"))
        except ValueError as exc:
            print(f"ravshield: {exc}", file=sys.stderr)
            return 2
    if args.yara_exclude and not _has_rules(args):
        print("ravshield: exclusions require built-in rule selection", file=sys.stderr)
        return 2
    if args.command == "batch":
        try:
            extra = {"hash_database": load_hash_database(args.hash_db)} if args.hash_db else {}
            if policy is not None:
                extra["policy"] = policy
            if args.correlate:
                extra["correlate"] = True
            if online is not None:
                extra["online_client"] = online
            if not _has_rules(args):
                batch = scan_directory(args.directory, raw=args.raw, limit=args.limit, **extra)
            else:
                batch = scan_directory(args.directory, raw=args.raw, limit=args.limit, yara_rules=_rule_source(args), yara_timeout=args.yara_timeout, **({"yara_builtin": True} if args.yara_rules is None else {}), **extra)
        except (OSError, ValueError) as exc:
            print(f"ravshield: batch failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            output_text = json.dumps(batch.to_dict(), ensure_ascii=False, indent=2)
        else:
            lines = [f"Directory: {batch.directory}"]
            for item in batch.results:
                if item["status"] == "error":
                    lines.append(f"[ERROR] {item['path']}: {item['error']}")
                else:
                    report = item["report"]
                    lines.append(f"[{report['risk_level'].upper()}] {item['path']} ({len(report['findings'])} findings; complete={report['scan_complete']})")
            if policy is not None:
                for item in batch.results:
                    if item["status"] == "ok":
                        lines.extend(f"  {item['path']}: {w}" for w in item["report"]["warnings"] if w.startswith("Review policy annotation"))
            if args.correlate:
                for item in batch.results:
                    if item["status"] == "ok":
                        lines.append(f"Correlation for {item['path']}: " + json.dumps(item["report"]["correlation"]))
            lines.append(f"Summary: {batch.scanned} scanned, {batch.failed} failed")
            lines.append("Note: Results are heuristic indicators, not a malware verdict.")
            output_text = "\n".join(lines)
        if args.history_db:
            try:
                save_history(args.history_db, "batch", batch.to_dict())
            except (OSError, ValueError, sqlite3.Error) as exc:
                print(f"ravshield: history failed: {exc}", file=sys.stderr)
                return 2
        if not _emit(output_text, args.output):
            return 2
        return 1 if batch.failed else 0
    try:
        raw_report = _scan_with_rules(args) if _has_rules(args) else scan_file(args.file)
        if args.hash_db:
            raw_report = enrich_hash_report(raw_report, args.file, load_hash_database(args.hash_db))
        if online is not None:
            raw_report = enrich_online_report(raw_report, args.file, online)
        if policy is not None:
            raw_report = apply_policy(raw_report, policy)
        report = raw_report if args.raw else explain_security_report(raw_report)
    except (OSError, ValueError) as exc:
        print(f"ravshield: scan failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        output_text = report_to_json(report)
        if args.correlate:
            payload = json.loads(output_text)
            payload["correlation"] = correlate_report(raw_report)
            output_text = json.dumps(payload, indent=2)
    else:
        lines = [
            f"File: {args.file}",
            f"Type: {report.file_type}",
            f"Risk: {report.risk_level}",
            f"Scan complete: {'yes' if report.scan_complete else 'no'}",
            f"Needs review: {'yes' if report.needs_review else 'no'}",
        ]
        if not args.raw:
            lines.append(f"Summary: {report.summary}")
        if report.findings:
            lines.append("Findings:")
            for finding in report.findings:
                lines.append(f"  [{finding.severity}] {finding.code}")
                if args.raw:
                    lines.append(f"    {finding.description}")
                else:
                    lines.append(f"    {finding.explanation}")
                    lines.append(f"    Recommendation: {finding.recommendation}")
        else:
            lines.append("Findings: none reported (not proof of safety)")
        if report.warnings:
            lines.append("Warnings:")
            for warning in report.warnings:
                lines.append(f"  - {warning}")
        lines.append("Note: Results are heuristic indicators, not a malware verdict.")
        if args.correlate:
            lines.append("Correlation: " + json.dumps(correlate_report(raw_report)))
        output_text = "\n".join(lines)
    if args.history_db:
        try:
            payload = json.loads(report_to_json(report))
            if args.correlate:
                payload["correlation"] = correlate_report(raw_report)
            save_history(args.history_db, "scan", payload)
        except (OSError, ValueError, sqlite3.Error) as exc:
            print(f"ravshield: history failed: {exc}", file=sys.stderr)
            return 2
    return 0 if _emit(output_text, args.output) else 2


if __name__ == "__main__":
    raise SystemExit(main())
