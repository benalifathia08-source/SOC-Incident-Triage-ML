"""python -m triage INC-07 [INC-08 ...]   prints the triage note of each incident."""
import sys

from triage.core import load, related, report, triage


def main(ids: list[str]) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    cases, rules, techniques = load("cases"), load("rules"), load("techniques")
    known = {c["id"]: c for c in cases}
    if not ids or any(i not in known for i in ids):
        print(__doc__, "\nKnown incidents:", ", ".join(known))
        return 1
    for i in ids:
        case = known[i]
        print(report(case, triage(case, rules, techniques), rules[case["rule"]], related(case, cases), techniques))
    return 0


sys.exit(main(sys.argv[1:]))
