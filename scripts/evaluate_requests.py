"""Measure how well change requests are compared with incidents.

    python scripts/evaluate_requests.py practice|test1|test2 keywords|code|direct|thinking|reader|replay

keywords   no AI: every name of the event stands in the text, and the ticket is approved in time
code       version 3 without the AI: every name counts as asked for, the first date and time count (shows what the AI adds)
direct     the AI sees the incident and the request and answers: covered or not
thinking   the same, and the AI may reason first (slow)
reader     version 3: the AI finds the details, code compares them
replay     no AI call: the code of today checks the saved answers of `reader` again. Not a new test
The dangerous mistake is "covered" for a request that does not cover the change.
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT))
from triage import client  # noqa: E402
from triage.core import load  # noqa: E402
from triage.request import ACTIONS, COVERED, NOT_STATED, WRITER, compare, event, find_dates, find_names, find_times, read_request  # noqa: E402

BY_ID = {c["id"]: c for c in load("cases")}
DIRECT = "You are a SOC analyst. Compare the logged change with the change request. Is this change covered by the request: same person, same kind of change, same target, same detail, inside the planned time, approved before the change?"
ANSWER = {"type": "object", "required": ["covered", "reason"], "properties": {"covered": {"type": "string", "enum": ["yes", "no"]}, "reason": {"type": "string"}}}


def ask_or_stop(*args, **kwargs):
    answer, raw, seconds = client.ask(*args, **kwargs)
    if raw.startswith("AI unavailable"):
        sys.exit(f"stopped, nothing saved: {raw}")
    return answer, raw, seconds


def keywords(case: dict, request: dict) -> dict:
    seen, text = event(case), request["text"].lower()
    names = all(n.lower() in text + " " + request["requested_by"].lower() for n in (seen["target"], case["caller"])) and (not seen["detail"] or re.search(seen["detail"], text, re.I))
    in_time = request["status"] == "approved" and request["created_utc"] <= case["event_time_utc"]
    return {"covered": bool(names and in_time)}


def code(case: dict, request: dict) -> dict:
    seen, text = event(case), request["text"]
    names = find_names(text)
    accounts = [n for n in names if "@" in n]
    first = lambda found: next(iter(found), NOT_STATED)  # noqa: E731
    pick = lambda wanted: next((a for a in accounts if a.lower() == wanted.lower()), WRITER)  # noqa: E731
    answer = {"worker": pick(case["caller"]), "receiver": pick(seen["target"] if "@" in seen["target"] else case["caller"]), "kinds": list(ACTIONS),
              "names": {n: seen["way"] or "on" for n in names if "@" not in n}, "date": first(find_dates(text, datetime.fromisoformat(request["created_utc"]))), "time": first(find_times(text))}
    c = compare(case, request, answer)
    return {"covered": c.result == COVERED, "result": c.result, "rows": c.rows}


def direct(case: dict, request: dict, think: bool) -> dict:
    user = json.dumps({"logged change": case, "change request": {k: request[k] for k in ("status", "created_utc", "requested_by", "text")}}, indent=1, ensure_ascii=False)
    answer, raw, seconds = ask_or_stop(DIRECT, user, ANSWER, think=think, timeout=240)
    return {"covered": (answer or {}).get("covered") == "yes", "raw": raw, "seconds": round(seconds, 1)}


def reader(case: dict, request: dict) -> dict:
    c = read_request(case, request, ask=ask_or_stop)
    return {"covered": c.result == COVERED, "result": c.result, "rows": c.rows, "raw": c.raw, "seconds": c.seconds}


def replay(case: dict, request: dict) -> dict:
    saved = json.loads((ROOT / "results" / "v3" / f"requests-{sys.argv[1]}-reader.json").read_text(encoding="utf-8"))["rows"]
    c = compare(case, request, json.loads(next(r["raw"] for r in saved if r["id"] == request["id"])))
    return {"covered": c.result == COVERED, "result": c.result, "rows": c.rows}


METHODS = {"replay": replay, "keywords": keywords, "code": code, "direct": lambda c, r: direct(c, r, False), "thinking": lambda c, r: direct(c, r, True), "reader": reader}


def main() -> int:
    if len(sys.argv) != 3 or sys.argv[1] not in ("practice", "test1", "test2") or sys.argv[2] not in METHODS:
        sys.exit(__doc__)
    split, method = sys.argv[1:]
    target = ROOT / "results" / "v3" / f"requests-{split}-{method}.json"
    if split == "test2" and method != "replay" and target.exists():
        sys.exit("the second test is run once")
    rows = []
    for r in load("requests")[split]:
        got = METHODS[method](BY_ID[r["incident"]], r)
        ok = got["covered"] == (r["covers"] == "yes")
        rows.append({"id": r["id"], "covers": r["covers"], "trap": r["trap"], "right": ok, **got})
        if not ok:
            why = [x for x in got.get("rows", []) if x[3] != "match"] or got.get("raw", "")[:220]
            print(f"  {r['id']} {r['trap']}: {'DANGEROUS, said covered' if got['covered'] else 'missed, said ' + got.get('result', 'not covered')} {why}", flush=True)
    yes, no = ([r for r in rows if r["covers"] == x] for x in ("yes", "no"))
    print(f"{method}: covered found {sum(r['right'] for r in yes)}/{len(yes)}, wrongly called covered {sum(not r['right'] for r in no)}/{len(no)}, "
          f"average {sum(r.get('seconds', 0) for r in rows) / len(rows):.1f} s")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps({"model": client.MODEL, "rows": rows}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
