"""python -m triage INC-07                  the triage note, written by code
python -m triage INC-07 --request R01    the same, with a change request compared by the AI and code
python -m triage INC-07 --draft          the same, with the free AI text of version 2 (experiment)"""
import argparse
import sys

from triage.core import load, related, report, request_section, triage
from triage.request import read_request


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    cases, rules, techniques = load("cases"), load("rules"), load("techniques")
    requests = {r["id"]: r for part in load("requests").values() if isinstance(part, list) for r in part}
    parser = argparse.ArgumentParser(prog="python -m triage", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("incident", choices=[c["id"] for c in cases], metavar="incident", help="INC-01 to INC-35")
    parser.add_argument("--request", choices=list(requests), metavar="ID", help="a change request from data/requests.json: R01 to R30, Q01 to Q40")
    parser.add_argument("--draft", action="store_true", help="add the free AI text")
    given = parser.parse_args()
    case = next(c for c in cases if c["id"] == given.incident)
    compared = request_section(requests[given.request], read_request(case, requests[given.request])) if given.request else []
    print(report(case, triage(case, rules, techniques) if given.draft else None, rules[case["rule"]], related(case, cases), techniques, compared))
    return 0


sys.exit(main())
