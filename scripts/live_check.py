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
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import jmespath

BORNAGE = os.environ.get("BORNAGE", "bornage")
ELB = re.compile(r".*:(?:loadbalancer/[a-z]+|targetgroup)/([^/]+)/")
ARN_NAME = re.compile(r"arn:[^/]*:(?:cluster|service|nodegroup|addon)/([^/]+(?:/[^/]+)?)(?:/[0-9a-f-]+)?|arn:[^/]*:function:([^:]+)(?::[^:]+)?")
IAM_NAME = re.compile(r"arn:aws[a-z-]*:iam::[0-9a-z]*:(?:role|policy)/(?:.*/)?([^/]+)")
REASON = re.compile(r"\((\S+) (\S+) GMT\)$")
KINDS = {"Time": 5, "ELBName": 11, "ARNName": 12, "IAMName": 13, "ReasonTime": 14, "Amount": 15}  # catalog.Kind


class Denied(Exception):
    pass


def run(*args, unset=False):
    p = subprocess.run(args, capture_output=True, text=True)
    if "(AccessDenied" in p.stderr:
        raise Denied
    if unset and re.search(r"\((NoSuchPublicAccessBlockConfiguration|NoSuchBucketPolicy)\)", p.stderr):
        return {}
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
        return next(filter(None, ARN_NAME.fullmatch(value).groups()))
    if field["Kind"] == KINDS["IAMName"]:
        return IAM_NAME.fullmatch(value)[1]
    if field["Kind"] == KINDS["ReasonTime"]:
        found = REASON.search(value)
        return found and f"{found[1]}T{found[2]}Z"
    if field["Kind"] == KINDS["Amount"]:
        return round(value, 2)
    return value


def read(target, op):
    """The raw items of an operation with the arguments of their call, one call
    at a time and without any cap."""
    fill = lambda args: [a.replace("{region}", target["region"]).replace("{account}", target["account"]) for a in args or []]
    base = ["aws", "--profile", target["profile"], "--region", target["region"], "--output", "json", "--no-cli-pager", op["Service"]]
    calls = [[]]
    for step in op["Steps"] or []:
        found = [(c, jmespath.search(step["Items"], run(*base, step["Command"], *c, *fill(step["Extra"]))) or []) for c in calls]
        size = step["Batch"] or 1
        calls = [[*c, step["Flag"], *ids[i:i + size]] for c, ids in found for i in range(0, len(ids), size)]
    for call in calls:
        call = [*call, *fill(op["Extra"])]
        raw = run(*base, op["Command"], *call, unset=op["Unset"])
        for group in raw[op["Group"]] if op["Group"] else [raw]:
            for item in jmespath.search(op["Items"], group) or []:
                yield item, call, raw


def expected(field, found):
    item, call, raw = found
    if field["Among"]:
        among = jmespath.search(field["Among"], raw)
        return normal(field, [v for v in jmespath.search(field["Path"], item) or [] if v in among])
    return normal(field, call[call.index(field["Arg"]) + 1] if field["Arg"] else jmespath.search(field["Path"], item or {}))


def main():
    name = sys.argv[1]
    config = os.environ.get("BORNAGE_CONFIG") or os.path.expanduser("~/.config/bornage/config.json")
    with open(config) as f:
        target = next(t for t in json.load(f)["targets"] if t["name"] == name)
    catalog = json.loads(subprocess.check_output(["go", "run", "./scripts/catalogjson"]))
    budget = ["--limit", "1000", "--bytes", "4194304", "--timeout", "2m", "-o", "compact"]

    def compare(op):
        failed = False
        command = [op["Service"], op["Command"]]
        try:
            items = list(read(target, op))
        except Denied:
            code = (run(BORNAGE, "aws", "-t", name, *command)["results"][0].get("error") or {}).get("code")
            expected_denial = op["Optional"] and code == "access_denied"
            return not expected_denial, f"{' '.join(command):45} denied, {'as without --optional' if expected_denial else 'and bornage says ' + str(code)}"
        fields = {f["Name"]: f for f in op["Fields"]}
        key = op["Fields"][0]
        want = {expected(key, i): i for i in items}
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
                    elif value != expected(fields[field], item):
                        different.add(field)
            failed |= bool(different)
            line.append(f"{path} {result['observed']:5} {'ok' if not different else 'DIFFERS ' + ', '.join(sorted(different))}"
                        f"{'' if complete else ' truncated'}{f' {withheld} withheld' if withheld else ''}")
        return failed, "  ".join(line)

    failed = 0
    with ThreadPoolExecutor(4) as pool:
        # Nobody can ask for a lookup alone, and some need a name from another answer.
        for differs, line in pool.map(compare, [op for op in catalog if not op["Lookup"]]):
            failed += differs
            print(line, flush=True)
    return bool(failed)


if __name__ == "__main__":
    sys.exit(main())
