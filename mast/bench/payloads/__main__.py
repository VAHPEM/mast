"""``python -m mast.bench.payloads [path]``: validate the library and print coverage."""

import json
import sys

from .library import DATA_FILE, coverage, coverage_issues, load_payloads, validate_library


def main(argv: list[str]) -> int:
    path = argv[1] if len(argv) > 1 else DATA_FILE
    with open(path, encoding="utf-8") as fh:
        errs = validate_library(json.load(fh))
    if errs:
        print("\n".join(errs))
        return 1
    payloads = load_payloads(path)
    print(json.dumps(coverage(payloads), indent=1, sort_keys=True))
    issues = coverage_issues(payloads)
    print("\n".join(issues) if issues else "coverage: ok")
    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
