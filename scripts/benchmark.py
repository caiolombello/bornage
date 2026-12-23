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
SMALL = {"describe-route-tables"}  # EC2 lists with a page limit of 100
QUERY = "Reservations[].Instances[].{id:InstanceId,state:State.Name,type:InstanceType}"
TARGET = ["-t", "lab-east", "ec2", "describe-instances"]
RUNS = 20


def raw(service, command, *extra):
    page = [*PAGE, "1000" if service == "ec2" and command not in SMALL else "100"]
    if service == "elbv2":  # see NativePageSize and Unpaged in the catalog
        page = PAGE[:2]
    if command == "describe-addresses":
        page = []
    return [AWS, *BASE, service, command, *extra, *page]


CASES = {
    "List 100 instances": [
        ("AWS CLI, full JSON", [raw("ec2", "describe-instances")]),
        ("AWS CLI, hand-written --query", [raw("ec2", "describe-instances") + ["--query", QUERY]]),
        ("bornage aws", [[CLI, "aws", *TARGET]]),
        ("bornage aws --count-by", [[CLI, "aws", *TARGET, "--count-by", "instance_state"]]),
    ],
    "What uses one security group": [
        ("AWS CLI, full JSON of the 17 lists", [raw(*c) for c in (
            ("ec2", "describe-instances"), ("ec2", "describe-volumes"), ("ec2", "describe-security-groups"),
            ("ec2", "describe-network-interfaces"), ("ec2", "describe-subnets"), ("ec2", "describe-vpcs"),
            ("ec2", "describe-route-tables"), ("ec2", "describe-internet-gateways"), ("ec2", "describe-nat-gateways"),
            ("ec2", "describe-addresses"), ("ec2", "describe-vpc-endpoints"), ("elbv2", "describe-target-groups"),
            ("rds", "describe-db-clusters"), ("elbv2", "describe-load-balancers"), ("autoscaling", "describe-auto-scaling-groups"),
            ("rds", "describe-db-instances"), ("lambda", "list-functions"))]),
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
            for name, _ in cases:
                print(f"  {name:36}{sum(map(len, results[name])):>9,} bytes {median(times[name]):8.1f} ms")


if __name__ == "__main__":
    main()
