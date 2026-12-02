"""Validate recorded creg-bench runs against the committed schema.

`benchmarks/README.md` states that emitted JSON validates against
`benchmarks/schema/run-v1.schema.json`. That is only true if something runs the
check, so CI runs this script on every recorded run and on the baseline it is
compared against. Any field the schema forbids, any missing required field, any
enum mismatch fails loudly.

Usage:
    python3 benchmarks/tools/validate_runs.py benchmarks/results/latest.json [...]

Exits non-zero if any file fails. Requires the `jsonschema` package.
"""

import json
import pathlib
import sys

from jsonschema import Draft7Validator

SCHEMA_PATH = pathlib.Path(__file__).resolve().parent.parent / "schema" / "run-v1.schema.json"


def main(paths: list[str]) -> int:
    with SCHEMA_PATH.open(encoding="utf-8") as handle:
        schema = json.load(handle)
    validator = Draft7Validator(schema)

    failures = 0
    for path in paths:
        document = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
        errors = sorted(
            validator.iter_errors(document), key=lambda error: list(map(str, error.path))
        )
        if errors:
            failures += 1
            print(f"FAIL {path}: {len(errors)} schema error(s)")
            for error in errors[:10]:
                location = "/".join(str(part) for part in error.path) or "<root>"
                print(f"     {location}: {error.message}")
        else:
            metrics = len(document.get("metrics", []))
            checks = len(document.get("checks", []))
            print(f"OK   {path}: {metrics} metrics, {checks} checks")

    return 1 if failures else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1:]))
