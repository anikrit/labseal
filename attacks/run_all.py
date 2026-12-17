"""Run every attack experiment and print a summary table.

    python attacks/run_all.py

Exit status 0 only if EVERY attack was blocked by the expected defence and
every positive control was accepted.
"""

import importlib.util
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPTS = sorted(HERE.glob("exp*.py"))


def load(path: Path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main() -> int:
    rows = []
    for path in SCRIPTS:
        for outcome in load(path).run():
            rows.append((path.stem, outcome))
    print("\n" + "=" * 72 + "\nSUMMARY\n" + "=" * 72)
    for script, o in rows:
        status = "PASS" if o.blocked else "FAIL"
        print(f"[{status}] {script:<38} {o.attack}")
    failed = sum(not o.blocked for _, o in rows)
    print(f"\n{len(rows) - failed}/{len(rows)} checks behaved as expected.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
