"""Bounded, non-recursive, read-only batch file triage."""
from __future__ import annotations

from ravshield.intel.file.correlation import correlate_report
from ravshield.intel.file.policy import apply_policy
from dataclasses import dataclass
from ravshield.intel.file.online_reputation import enrich_online_report
from ravshield.intel.file.yara_stats import yara_statistics
from pathlib import Path

from ravshield.intel.file.hash_database import enrich_hash_report
from ravshield.intel.file.report import scan_file
from ravshield.intel.file.yara_report import scan_file_with_compiled_yara as scan_file_with_yara
from ravshield.intel.file.yara_scan import MAX_RULE_BYTES, compile_yara
from ravshield.intel.file.report_explain import explain_security_report
from ravshield.intel.file.report_json import report_to_dict

MAX_BATCH_FILES = 1000


@dataclass(frozen=True, slots=True)
class BatchResult:
    directory: str
    scanned: int
    failed: int
    results: tuple[dict, ...]
    yara_enabled: bool = False

    def to_dict(self) -> dict:
        return {
            "schema_version": "1.0",
            "report_type": "batch",
            "directory": self.directory,
            "scanned": self.scanned,
            "failed": self.failed,
            "results": list(self.results),
            "note": "Heuristic triage only; no malware or safety verdict.",
            **({"yara_statistics": yara_statistics(self.results)} if self.yara_enabled else {}),
        }


def scan_directory(directory: str | Path, *, raw: bool = False, limit: int = MAX_BATCH_FILES, yara_rules: str | None = None, yara_timeout: int = 5, hash_database=None, yara_builtin: bool = False, online_client=None, correlate: bool = False, policy=None) -> BatchResult:
    """Scan regular files in one directory; never follow symlinks or recurse."""
    if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= MAX_BATCH_FILES:
        raise ValueError(f"limit must be between 1 and {MAX_BATCH_FILES}.")
    folder = Path(directory).expanduser()
    if not folder.is_dir():
        raise ValueError("Invalid directory path.")
    results: list[dict] = []
    scanned = failed = 0
    try:
        entries = sorted(folder.iterdir(), key=lambda p: p.name)
        files = [p for p in entries if not p.is_symlink() and p.is_file()]
    except OSError as exc:
        raise ValueError("Cannot list directory.") from exc
    if len(files) > limit:
        raise ValueError(f"Directory contains {len(files)} files; limit is {limit}. No files scanned.")
    yara_errors = ()
    if yara_rules is not None:
        if type(yara_timeout) is not int or not 1 <= yara_timeout <= 30:
            raise ValueError("timeout must be between 1 and 30 seconds")
        if not isinstance(yara_rules, str) or not yara_rules.strip() or len(yara_rules.encode("utf-8")) > MAX_RULE_BYTES:
            raise ValueError("Invalid YARA rule source or size")
        try:
            import yara
        except ImportError as exc:
            raise ValueError("Install optional YARA support: pip install ravshield[yara]") from exc
        try:
            compiled = compile_yara(yara_rules)
        except yara.Error as exc:
            raise ValueError(f"Invalid YARA rules: {exc}") from exc
        yara_errors = (yara.Error,)
    for path in files:
        try:
            report = scan_file(path) if yara_rules is None else scan_file_with_yara(path, compiled, timeout=yara_timeout, **({"builtin": True} if yara_builtin else {}))
            if hash_database is not None:
                report = enrich_hash_report(report, path, hash_database)
            if online_client is not None:
                report = enrich_online_report(report, path, online_client)
            if policy is not None:
                report = apply_policy(report, policy)
            rendered = report if raw else explain_security_report(report)
            payload = report_to_dict(rendered)
            if correlate:
                payload["correlation"] = correlate_report(report)
            results.append({"path": str(path), "status": "ok", "report": payload})
            scanned += 1
        except (OSError, ValueError) + yara_errors as exc:
            results.append({"path": str(path), "status": "error", "error": f"{type(exc).__name__}: {exc}"})
            failed += 1
    return BatchResult(str(folder), scanned, failed, tuple(results), yara_enabled=yara_rules is not None)
