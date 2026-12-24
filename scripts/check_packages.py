"""Look up every pinned package in the public OSV vulnerability database. Sends package names and versions only."""
import json
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# Reviewed: a harmful model file is needed, this project never loads one, and no fixed release exists (2026-12-24)
ACCEPTED = {("lightgbm", "4.7.0"): {"GHSA-fhjh-xqqj-cjf5"}}


def lookup(name: str, version: str) -> list[str]:
    body = json.dumps({"version": version, "package": {"name": name, "ecosystem": "PyPI"}}).encode()
    request = urllib.request.Request("https://api.osv.dev/v1/query", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=15) as response:
        return [v["id"] for v in json.load(response).get("vulns", [])]


def main() -> int:
    root = Path(__file__).parent.parent
    lines = [line for name in ("requirements.txt", "requirements-guide.txt") for line in (root / name).read_text().splitlines()]
    pins = [tuple(line.split("==")) for line in lines if "==" in line]
    control = ("pillow", "8.0.0")  # known to be vulnerable: proves that the lookup really works
    with ThreadPoolExecutor(6) as pool:
        found = dict(zip([control, *pins], pool.map(lambda p: lookup(*p), [control, *pins])))
    if not found.pop(control):
        print("the lookup does not work: a known vulnerable package came back clean")
        return 2
    for (name, version), ids in found.items():
        accepted = ACCEPTED.get((name, version), set())
        print(f"{name} {version}: {', '.join(i + (' (reviewed, accepted)' if i in accepted else '') for i in ids) or 'no known vulnerability'}")
    return 1 if any(set(ids) - ACCEPTED.get(pin, set()) for pin, ids in found.items()) else 0


if __name__ == "__main__":
    sys.exit(main())
