# Review policies
Use a trusted local JSON file containing exact finding codes and review reasons:

```json
[{"code":"pdf_javascript","reason":"Known template; verify source"}]
```

Run `ravshield scan sample.pdf --policy policy.json --json` or `ravshield batch samples --policy policy.json --json`.
Policies annotate matching findings, never remove them or lower risk. A code-level annotation is not a file-specific trust decision. No wildcards are supported. Keep policies outside scanned directories. Policy files are limited to 256 KiB and 1000 entries. Existing reports and correlation remain intact.
