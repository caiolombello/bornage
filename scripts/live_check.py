#!/usr/bin/env python3
"""Compare every bornage read with the raw AWS CLI answer for one target.

Contacts AWS with the target's own profile, read-only. Prints counts and field
names, never an ID, a name or an account. Needs: pip install jmespath
"""
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone

import jmespath

BORNAGE = os.environ.get("BORNAGE", "bornage")
ELB = re.compile(r".*:(?:loadbalancer/[a-z]+|targetgroup)/([^/]+)/")
ARN_NAME = re.compile(r"arn:[^/]*:(?:cluster|service|nodegroup)/([^/]+(?:/[^/]+)?)(?:/[0-9a-f-]+)?")
KINDS = {"Time": 5, "ELBName": 11, "ARNName": 12}  # catalog.Kind


def run(*args):
    p = subprocess.run(args, capture_output=True, text=True)
    return json.loads(p.stdout) if p.stdout.startswith("{") else sys.exit(f"{args[0]} failed with exit code {p.returncode}")


def normal(field, value):
    if field["Comma"]:
        value = (value or "").split(",")
    if field["List"]:
        return sorted({normal({**field, "List": False, "Comma": False}, v) for v in value or [] if v})
    if value in (None, ""):
        return None
    if field["Kind"] == KINDS["Time"]:
        return datetime.fromisoformat(value).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if field["Kind"] == KINDS["ELBName"]:
        return ELB.match(value)[1]
    if field["Kind"] == KINDS["ARNName"]:
        return ARN_NAME.fullmatch(value)[1]
    return value


def read(target, op):
    """The raw items of an operation, one call at a time and without any cap."""
    base = ["aws", "--profile", target["profile"], "--region", target["region"], "--output", "json", "--no-cli-pager", op["Service"]]
    calls = [[]]
    for step in op["Steps"] or []:
        found = [(c, jmespath.search(step["Items"], run(*base, step["Command"], *c)) or []) for c in calls]
        size = step["Batch"] or 1
        calls = [[*c, step["Flag"], *ids[i:i + size]] for c, ids in found for i in range(0, len(ids), size)]
    extra = [a.replace("{region}", target["region"]) for a in op["Extra"] or []]
    for call in calls:
        raw = run(*base, op["Command"], *call, *extra)
        for group in raw[op["Group"]] if op["Group"] else [raw]:
            yield from jmespath.search(op["Items"], group) or []


def main():
    name = sys.argv[1]
    config = os.environ.get("BORNAGE_CONFIG") or os.path.expanduser("~/.config/bornage/config.json")
    with open(config) as f:
        target = next(t for t in json.load(f)["targets"] if t["name"] == name)
    catalog = json.loads(subprocess.check_output(["go", "run", "./scripts/catalogjson"]))
    budget = ["--limit", "1000", "--bytes", "4194304", "--timeout", "2m", "-o", "compact"]
    failed = False
    for op in catalog:
        command = [op["Service"], op["Command"]]
        items = list(read(target, op))
        fields = {f["Name"]: f for f in op["Fields"]}
        key = op["Fields"][0]
        want = {normal(key, jmespath.search(key["Path"], i)): i for i in items}
        reads = {"aws": run(BORNAGE, "aws", "-t", name, *command, "--fields", "*", *budget)}
        if op["Table"] and target.get("connection"):
            columns = ", ".join(f["Name"] for f in op["Fields"] if f["SQL"])
            reads["sql"] = run(BORNAGE, "query", "-t", name, f"select {columns} from {op['Table']}", *budget)
        line = [f"{' '.join(command):45} raw {len(items):5}"]
        for path, report in reads.items():
            result = report["results"][0]
            code = (result.get("error") or {}).get("code")
            different, withheld = set(), 0
            complete = not result["truncated"]
            if code or (complete and result["observed"] != len(items)):
                different.add(code or "row count")
            for record in result["records"]:
                if record[key["Name"]] == "[withheld]":
                    withheld += 1
                    continue
                item = want.get(record[key["Name"]])
                if item is None:
                    different.add("unknown " + key["Name"])
                    continue
                for field, value in record.items():
                    if value == "[withheld]":
                        withheld += 1
                    elif value != normal(fields[field], jmespath.search(fields[field]["Path"], item)):
                        different.add(field)
            failed |= bool(different)
            line.append(f"{path} {result['observed']:5} {'ok' if not different else 'DIFFERS ' + ', '.join(sorted(different))}"
                        f"{'' if complete else ' truncated'}{f' {withheld} withheld' if withheld else ''}")
        print("  ".join(line))
    return failed


if __name__ == "__main__":
    sys.exit(main())
