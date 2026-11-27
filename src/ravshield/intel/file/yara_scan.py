"""Optional offline YARA matching for trusted rule sources."""
from dataclasses import dataclass
from pathlib import Path
import os
import stat

MAX_FILE_BYTES = 32 * 1024 * 1024
MAX_RULE_BYTES = 256 * 1024

@dataclass(frozen=True, slots=True)
class YaraMatch:
    rule: str
    namespace: str
    tags: tuple[str, ...]


def compile_yara(rule_source: str):
    """Return rule matches, not a malware verdict. Errors propagate."""
    if not isinstance(rule_source, str) or not rule_source.strip():
        raise ValueError("rule source must be nonempty text")
    if len(rule_source.encode("utf-8")) > MAX_RULE_BYTES:
        raise ValueError("rule source exceeds size limit")
    import yara
    return yara.compile(source=rule_source, includes=False)

def scan_yara(file_path: str | Path, rule_source: str, *, timeout: int = 5) -> tuple[YaraMatch, ...]:
    validate_timeout(timeout)
    return scan_compiled_yara(file_path, compile_yara(rule_source), timeout=timeout)

def validate_timeout(timeout: int) -> None:
    if type(timeout) is not int or not 1 <= timeout <= 30:
        raise ValueError("timeout must be between 1 and 30 seconds")

def scan_compiled_yara(file_path: str | Path, rules, *, timeout: int = 5) -> tuple[YaraMatch, ...]:
    validate_timeout(timeout)
    path = Path(file_path).expanduser()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError("Expected a regular file.")
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("expected a regular file")
        if info.st_size > MAX_FILE_BYTES:
            raise ValueError("file exceeds size limit")
        data = stream.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            raise ValueError("file exceeds size limit")
    matches = rules.match(data=data, timeout=timeout)
    return tuple(sorted((YaraMatch(m.rule, m.namespace, tuple(sorted(m.tags))) for m in matches), key=lambda m: (m.namespace, m.rule)))
