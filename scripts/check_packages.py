"""Look up every pinned package in the public OSV vulnerability database. Sends package names and versions only."""
import json
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def lookup(name: str, version: str) -> list[str]:
    body = json.dumps({"version": version, "package": {"name": name, "ecosystem": "PyPI"}}).encode()
    request = urllib.request.Request("https://api.osv.dev/v1/query", body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=15) as response:
        return [v["id"] for v in json.load(response).get("vulns", [])]


def main() -> int:
    lines = (Path(__file__).parent.parent / "requirements.txt").read_text().split()
    pins = [tuple(line.split("==")) for line in lines]
    control = ("pillow", "8.0.0")  # known to be vulnerable: proves that the lookup really works
    with ThreadPoolExecutor(6) as pool:
        found = dict(zip([control, *pins], pool.map(lambda p: lookup(*p), [control, *pins])))
    if not found.pop(control):
        print("the lookup does not work: a known vulnerable package came back clean")
        return 2
    for (name, version), ids in found.items():
        print(f"{name} {version}: {', '.join(ids) or 'no known vulnerability'}")
    return 1 if any(found.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
