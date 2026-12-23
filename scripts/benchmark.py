#!/usr/bin/env python3
"""Measure output size and local process time on synthetic data.

Run scripts/offline.sh once first to build the binaries.
"""
import json
import os
import platform
import shutil
from pathlib import Path
from statistics import median
import subprocess
import tempfile
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[1]
CLI = str(ROOT / "bin/bornage")
AWS = str(ROOT / "bin/fixtures/aws")
BASE = ["--profile", "lab", "--region", "us-east-1", "--output", "json", "--no-cli-pager"]
PAGE = ["--max-items", "10000", "--page-size"]
QUERY = "Reservations[].Instances[].{id:InstanceId,state:State.Name,type:InstanceType}"
TARGET = ["-t", "lab-east", "ec2", "describe-instances"]
RUNS = 20


def raw(op, *arguments):
    """The AWS CLI command behind one catalog operation or step."""
    page = [*PAGE, str(op.get("PageSize") or 100)]
    if op["NativePageSize"]:
        page = PAGE[:2]
    if op.get("Unpaged"):
        page = []
    extra = [a.replace("{region}", "us-east-1") for a in op.get("Extra") or []]
    return [AWS, *BASE, op["Service"], op["Command"], *extra, *arguments, *page]


def everything(env):
    """Every call that trace makes, by hand: lists, then one call per parent."""
    catalog = json.loads(subprocess.check_output(["go", "run", "./scripts/catalogjson"], cwd=ROOT))
    commands = []
    referenced = {f["Ref"] for op in catalog for f in op["Fields"]}
    for op in catalog:
        if op["Node"] not in referenced and not any(f["Ref"] for f in op["Fields"]):
            continue
        calls = [[]]
        for step in op["Steps"] or []:
            step["Service"], size, found = op["Service"], step["Batch"] or 1, []
            for call in calls:
                command = raw(step, *call)
                if command not in commands:
                    commands.append(command)
                ids = json.loads(subprocess.check_output([*command, "--query", step["Items"]], env=env))
                found += [[*call, step["Flag"], *ids[n:n + size]] for n in range(0, len(ids), size)]
            calls = found
        commands += [raw(op, *call) for call in calls]
    return commands


INSTANCES = raw({"Service": "ec2", "Command": "describe-instances", "PageSize": 1000, "NativePageSize": False})
CASES = {
    "List 100 instances": [
        ("AWS CLI, full JSON", [INSTANCES]),
        ("AWS CLI, hand-written --query", [INSTANCES + ["--query", QUERY]]),
        ("bornage aws", [[CLI, "aws", *TARGET]]),
        ("bornage aws --count-by", [[CLI, "aws", *TARGET, "--count-by", "instance_state"]]),
    ],
    "What uses one security group": [
        ("AWS CLI, full JSON of the same calls", everything),
        ("bornage trace", [[CLI, "trace", "-t", "lab-east", "sg-26709591c03e9cd19"]]),
    ],
}


def measure(commands, env):
    start = perf_counter_ns()
    data = [subprocess.check_output(c, env=env) for c in commands]
    return data, (perf_counter_ns() - start) / 1e6


def check(results):
    """The compact answers must hold the same facts as the raw one."""
    rows = [i for r in json.loads(results["AWS CLI, full JSON"][0])["Reservations"] for i in r["Instances"]]
    compact = json.loads(results["bornage aws"][0])
    expected = sorted((i["InstanceId"], i["State"]["Name"], i["InstanceType"]) for i in rows)
    got = [(r["instance_id"], r["instance_state"], r["instance_type"]) for r in compact["results"][0]["records"]]
    if compact["partial"] or got != expected:
        raise SystemExit("compact output does not match the raw inventory")


def main():
    with tempfile.TemporaryDirectory() as home:
        config = Path(home, "config.json")
        shutil.copy(ROOT / "config.example.json", config)
        config.chmod(0o600)
        env = {"HOME": home, "PATH": str(ROOT / "bin/fixtures"), "BORNAGE_CONFIG": str(config)}
        print(f"{platform.system()} {platform.machine()}, {os.cpu_count()} CPUs, median of {RUNS} runs")
        for title, cases in CASES.items():
            cases = [(name, c(env) if callable(c) else c) for name, c in cases]
            times = {name: [] for name, _ in cases}
            results = {}
            for run in range(RUNS + 2):
                for name, commands in cases if run % 2 else reversed(cases):
                    results[name], elapsed = measure(commands, env)
                    if run >= 2:
                        times[name].append(elapsed)
            if title == "List 100 instances":
                check(results)
            print(f"\n{title}")
            for name, commands in cases:
                print(f"  {name:38}{len(commands):3} commands {sum(map(len, results[name])):>9,} bytes {median(times[name]):8.1f} ms")


if __name__ == "__main__":
    main()
