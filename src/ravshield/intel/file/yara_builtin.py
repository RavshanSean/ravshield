"""Opt-in starter signatures; matches are indicators, not malware verdicts."""

BUILTIN_RULES = r'''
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
'''
