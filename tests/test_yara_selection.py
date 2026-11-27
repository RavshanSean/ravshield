import pytest
from ravshield.intel.file.yara_builtin import select_builtin_rules, RULE_CATALOG


def test_all():
    assert all(r.name in select_builtin_rules() for r in RULE_CATALOG)


def test_name():
    source = select_builtin_rules(name="RavShield_PDF_JavaScript")
    assert "RavShield_PDF_JavaScript" in source
    assert "RavShield_PDF_Embedded_File" not in source


def test_category():
    source = select_builtin_rules(category="document")
    assert "RavShield_PDF_JavaScript" in source
    assert "RavShield_PDF_Embedded_File" in source
    assert "RavShield_EICAR_Test_Marker" not in source


@pytest.mark.parametrize("kwargs", [{"name": "missing"}, {"category": "missing"}, {"name": "x", "category": "test"}])
def test_invalid(kwargs):
    with pytest.raises(ValueError):
        select_builtin_rules(**kwargs)


@pytest.mark.parametrize("command", ["scan", "batch"])
def test_cli_selection(command):
    from ravshield.cli import build_parser, _rule_source
    args = build_parser().parse_args([command, "target", "--yara-category", "test"])
    assert "RavShield_EICAR_Test_Marker" in _rule_source(args)
    assert "RavShield_PDF_JavaScript" not in _rule_source(args)
