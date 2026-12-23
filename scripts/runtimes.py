#!/usr/bin/env python3
"""Refresh the Lambda runtime dates that `bornage expiring` ships with.

AWS has no API for them, so they come from two pages of its documentation.
With --check nothing is written, and the exit code says whether AWS changed
a date or added a runtime. Contacts docs.aws.amazon.com only.
"""
import json
import re
import sys
import urllib.request
from datetime import date, datetime
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "internal/engine/runtimes.json"
PAGES = [f"https://docs.aws.amazon.com/lambda/latest/dg/{page}.md" for page in ("lambda-runtimes", "runtime-support-policy")]


def day(text):
    return None if text == "N/A" else datetime.strptime(text, "%b %d, %Y").date().isoformat()


def fetch():
    found = {}
    for page in PAGES:
        with urllib.request.urlopen(page, timeout=30) as r:
            text = r.read().decode()
        rows = [[c.strip(" `") for c in line.strip().strip("|").split("|")] for line in text.splitlines() if line.startswith("|")]
        head = ["Name", "Identifier", "Operating system", "Deprecation date", "Block function create", "Block function update"]
        tables = [i for i, row in enumerate(rows) if row == head]
        if not tables:
            sys.exit(f"{page} no longer has the expected table")
        for start in tables:
            for row in rows[start + 2:]:
                if len(row) != len(head) or row == head:
                    break
                if not re.fullmatch(r"[a-z0-9.-]{2,32}", row[1]):
                    sys.exit(f"{page} has an unexpected identifier")
                found[row[1]] = {"deprecated": day(row[3]), "updates_blocked": day(row[5])}
    if len(found) < 30 or not all(r["deprecated"] for r in found.values()):
        sys.exit("the pages list fewer runtimes or dates than expected")
    return dict(sorted(found.items()))


def main():
    new, old = fetch(), json.loads(OUT.read_text()) if OUT.exists() else {"runtimes": {}}
    changed = sorted(k for k in new.keys() | old["runtimes"].keys() if new.get(k) != old["runtimes"].get(k))
    print(f"{len(new)} runtimes, changed: {', '.join(changed) or 'none'}")
    if "--check" in sys.argv:
        return bool(changed)
    OUT.write_text(json.dumps({"source": PAGES, "as_of": date.today().isoformat(), "runtimes": new}, indent=1) + "\n")


if __name__ == "__main__":
    sys.exit(main())
