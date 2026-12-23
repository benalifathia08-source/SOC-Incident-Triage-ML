"""Print the drafts of a results file for reading by hand:  python scripts/show.py results/cases-development.json"""
import json
import sys

sys.stdout.reconfigure(encoding="utf-8")
for r in json.load(open(sys.argv[1], encoding="utf-8"))["rows"]:
    print(f"\n{r['id']} [{r['source']}] {r.get('missing') or ''} {r.get('flags') or ''} {r.get('technique', '')}\n  {r.get('summary') or r.get('shown')}")
    for step in r.get("next_steps", []):
        print("  -", step)
    for p in r["problems"]:
        print("  !", p)
    if r["problems"]:
        print("  RAW", " ".join(r["raw"].split()))
