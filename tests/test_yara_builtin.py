import pytest
from ravshield.cli import build_parser
from ravshield.intel.file.yara_builtin import BUILTIN_RULES
from ravshield.intel.file.yara_scan import compile_yara

@pytest.mark.parametrize('command', ['scan', 'batch'])
def test_builtin_opt_in(command):
    assert build_parser().parse_args([command, 'target', '--yara-builtin']).yara_builtin
    assert not build_parser().parse_args([command, 'target']).yara_builtin

@pytest.mark.parametrize('command', ['scan', 'batch'])
def test_mutually_exclusive(command):
    with pytest.raises(SystemExit):
        build_parser().parse_args([command, 'target', '--yara-builtin', '--yara-rules', 'rules.yar'])

@pytest.mark.parametrize('data, expected', [
    (b'EICAR-STANDARD-ANTIVIRUS-TEST-FILE!', {'RavShield_EICAR_Test_Marker'}),
    (b'%PDF-1.7 /JavaScript', {'RavShield_PDF_JavaScript'}),
    (b'%PDF-1.7 /EmbeddedFile', {'RavShield_PDF_Embedded_File'}),
    (b'ordinary text /JavaScript', set()),
])
def test_builtin_matches(data, expected):
    pytest.importorskip('yara')
    assert {m.rule for m in compile_yara(BUILTIN_RULES).match(data=data)} == expected
