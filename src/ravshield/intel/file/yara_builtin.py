"""Opt-in starter signatures; matches are indicators, not malware verdicts."""

_RULE_SOURCE = r'''
rule RavShield_EICAR_Test_Marker : test {
    strings:
        $marker = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
    condition:
        $marker
}
rule RavShield_PDF_JavaScript : document {
    strings:
        $header = "%PDF-"
        $js = "/JavaScript"
    condition:
        $header at 0 and $js
}
rule RavShield_PDF_Embedded_File : document {
    strings:
        $header = "%PDF-"
        $embedded = "/EmbeddedFile"
    condition:
        $header at 0 and $embedded
}

rule RavShield_PDF_Launch : action {
    strings:
        $header = "%PDF-"
        $marker = "/Launch"
    condition:
        $header at 0 and $marker
}

rule RavShield_PDF_Submit_Form : action {
    strings:
        $header = "%PDF-"
        $marker = "/SubmitForm"
    condition:
        $header at 0 and $marker
}

rule RavShield_PDF_Open_Action : action {
    strings:
        $header = "%PDF-"
        $marker = "/OpenAction"
    condition:
        $header at 0 and $marker
}
'''

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class RuleMetadata:
    name: str
    description: str
    category: str
    tags: tuple[str, ...]
    severity: str = "medium"
    confidence: str = "medium"


RULE_CATALOG = (
    RuleMetadata('RavShield_EICAR_Test_Marker', 'Detects the EICAR test marker substring, not malware.', 'test', ('test',), 'low', 'high'),
    RuleMetadata('RavShield_PDF_JavaScript', 'Detects a PDF header and JavaScript marker.', 'document', ('document',)),
    RuleMetadata('RavShield_PDF_Embedded_File', 'Detects a PDF header and embedded file marker.', 'document', ('document',)),
    RuleMetadata('RavShield_PDF_Launch', 'PDF launch action marker.', 'action', ('action',), 'medium', 'low'),
    RuleMetadata('RavShield_PDF_Submit_Form', 'PDF form submission marker.', 'action', ('action',), 'medium', 'low'),
    RuleMetadata('RavShield_PDF_Open_Action', 'PDF open action marker.', 'action', ('action',), 'medium', 'low'),
)


def list_builtin_rules(*, category: str | None = None) -> tuple[RuleMetadata, ...]:
    """Return immutable metadata, optionally filtered by exact category."""
    return tuple(rule for rule in RULE_CATALOG if category is None or rule.category == category)


def get_builtin_rule(name: str) -> RuleMetadata | None:
    """Look up a built-in rule by its exact identifier."""
    return next((rule for rule in RULE_CATALOG if rule.name == name), None)

# Starter rules are independent; retain each source alongside its metadata.
_RULE_SOURCES = dict(zip((r.name for r in RULE_CATALOG),
    ("rule " + part.strip() + "\n" for part in _RULE_SOURCE.split("rule ")[1:]), strict=True))
BUILTIN_RULES = _RULE_SOURCE

def select_builtin_rules(*, name: str | None = None, category: str | None = None, exclude: tuple[str, ...] = ()) -> str:
    """Return source for an exact rule or category; reject empty selections."""
    if name is not None and category is not None:
        raise ValueError("Choose either a rule name or a category")
    selected = tuple(r for r in RULE_CATALOG if (name is None or r.name == name)
                     and (category is None or r.category == category))
    if any(get_builtin_rule(n) is None for n in exclude):
        raise ValueError("Unknown excluded rule")
    selected = tuple(r for r in selected if r.name not in exclude)
    if not selected:
        raise ValueError("No matching built-in YARA rules")
    return "\n".join(_RULE_SOURCES[r.name] for r in selected)
