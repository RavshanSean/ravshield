"""Measure compile-per-file, compiled reuse and full batch on harmless fixtures."""
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
import argparse
import json
from ravshield.intel.file.yara_scan import compile_yara, scan_yara, scan_compiled_yara
from ravshield.batch import scan_directory

RULE = 'rule benchmark { strings: $a = "RAVSHIELD_BENCHMARK" condition: $a }'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--files', type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.files <= 1000:
        parser.error('--files must be 1-1000')
    with TemporaryDirectory() as directory:
        paths = [Path(directory) / str(i) for i in range(args.files)]
        for p in paths:
            p.write_text('RAVSHIELD_BENCHMARK')
        start = perf_counter()
        for p in paths:
            assert scan_yara(p, RULE)
        repeated = perf_counter() - start
        start = perf_counter()
        rules = compile_yara(RULE)
        compilation = perf_counter() - start
        start = perf_counter()
        for p in paths:
            assert scan_compiled_yara(p, rules)
        reused = perf_counter() - start
        start = perf_counter()
        batch = scan_directory(directory, yara_rules=RULE)
        elapsed = perf_counter() - start
        assert batch.scanned == args.files and not batch.failed
        print(json.dumps({'files': args.files, 'compile_per_file_seconds': repeated,
            'compile_once_seconds': compilation, 'reused_scan_seconds': reused,
            'full_batch_seconds': elapsed}, indent=2))

if __name__ == '__main__':
    main()
