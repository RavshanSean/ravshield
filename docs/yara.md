# YARA detection

Install with `pip install -e '.[dev,yara]'`.

- `ravshield rules --json` lists built-in metadata.
- `ravshield scan sample.pdf --yara-builtin --json` runs starter signatures.
- `ravshield batch samples --yara-category action --limit 100` scans a directory.
- `ravshield scan sample.pdf --yara-builtin --yara-exclude RavShield_PDF_JavaScript` excludes a known noisy rule.
- `ravshield validate-rules custom.yar` validates trusted local rules.

Matches are indicators, not malware verdicts. Catalog severity and confidence are qualitative metadata, not calibrated probabilities. Custom rules retain conservative medium report severity. Exclusions reduce coverage. Built-in PDF markers may occur in legitimate documents. Matching timeouts are per file, not a batch deadline. Rule compilation is not covered by the matching timeout. Only use trusted rule sources. Static and YARA analysis are separate reads, so use stable files. Final-component symlink checks do not protect against every concurrent filesystem change.

## Classification and measurement

Built-in CLI selections use catalog severity and include signature confidence in finding descriptions. Custom rules default to medium severity and unclassified confidence. Confidence describes a signature, not a probability of malware. Existing findings and incomplete status are preserved. Python callers should set `builtin=True` (or `yara_builtin=True` for batches) only for trusted built-in sources. Batch JSON includes YARA statistics only when enabled; failed files are excluded from match totals.

Run `python benchmarks/yara_benchmark.py --files 100` to measure compilation and scanning on temporary harmless fixtures. Timings depend on hardware; no fixed speedup is guaranteed.
