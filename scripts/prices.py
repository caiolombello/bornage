#!/usr/bin/env python3
"""Refresh the list prices that `bornage unused` ships with.

Reads the public price list through the AWS CLI. Every account gets the same
answer, but the call needs a profile with pricing:GetProducts:

    python3 scripts/prices.py PROFILE
"""
import json
import re
import subprocess
import sys
from collections import defaultdict
from datetime import date
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "internal/engine/prices.json"
HOURS = 730  # what AWS bills as one month
# Name, service, filters, usage type and unit. A Region may prefix the usage type.
HOURLY = [
    ("elastic_ip", "AmazonVPC", {"group": "VPCPublicIPv4Address"}, "PublicIPv4:IdleAddress"),
    ("nat_gateway", "AmazonEC2", {"productFamily": "NAT Gateway", "operation": "NatGateway"}, "NatGateway-Hours"),
    ("load_balancer/application", "AWSELB", {"operation": "LoadBalancing:Application"}, "LoadBalancerUsage"),
    ("load_balancer/network", "AWSELB", {"operation": "LoadBalancing:Network"}, "LoadBalancerUsage"),
    ("load_balancer/gateway", "AWSELB", {"operation": "LoadBalancing:Gateway"}, "LoadBalancerUsage"),
]
VOLUMES = {"standard": "", "gp2": ".gp2", "gp3": ".gp3", "st1": ".st1", "sc1": ".sc1", "io1": ".piops", "io2": ".io2"}

# What RDS stores data on, and its usage type. The engines cost the same, but
# the list repeats the price for each and a few entries are off by a tenth of a
# cent, so one engine speaks for all.
DATABASES = {"gp2": "GP2-Storage", "gp3": "GP3-Storage", "io1": "PIOPS-Storage", "io2": "PIOPS-Storage-IO2", "standard": "StorageUsage"}


def products(profile, service, filters):
    command = ["aws", "--profile", profile, "--region", "us-east-1", "--output", "json", "--no-cli-pager", "pricing", "get-products",
               "--service-code", service, "--query", "PriceList", "--filters", *(f"Type=TERM_MATCH,Field={k},Value={v}" for k, v in filters.items())]
    for product in json.loads(subprocess.check_output(command)):
        product = json.loads(product)
        yield product["product"]["attributes"], product["terms"].get("OnDemand", {})


def price(terms, unit):
    found = {d["pricePerUnit"]["USD"] for t in terms.values() for d in t["priceDimensions"].values()
             if re.fullmatch(unit, d["unit"]) and d["beginRange"] == "0" and "USD" in d["pricePerUnit"]}
    return float(found.pop()) if len(found) == 1 else None


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    regions = defaultdict(dict)

    def put(attributes, name, value):
        region = attributes.get("regionCode", "")
        if not re.fullmatch(r"[a-z]+(-[a-z]+)+-\d+", region) or not value:  # Local Zones have longer names
            return
        if regions[region].setdefault(name, value) != value:
            sys.exit(f"two prices for {name} in {region}")

    for name, service, filters, usage in HOURLY:
        for attributes, terms in products(sys.argv[1], service, filters):
            if re.fullmatch(rf"(?!TS-|Outposts-)([A-Z0-9]+-)?{usage}", attributes["usagetype"]):
                hourly = price(terms, "Hrs|hours|Hours")
                put(attributes, name, hourly and round(hourly * HOURS, 4))
    for kind, suffix in VOLUMES.items():
        for attributes, terms in products(sys.argv[1], "AmazonEC2", {"productFamily": "Storage", "volumeApiName": kind}):
            if re.fullmatch(rf"([A-Z0-9]+-)?EBS:VolumeUsage{re.escape(suffix)}", attributes["usagetype"]):
                put(attributes, "volume/" + kind, price(terms, "GB-Mo|GB-month"))
    for attributes, terms in products(sys.argv[1], "AmazonRDS", {"productFamily": "Database Storage", "databaseEngine": "PostgreSQL"}):
        for kind, usage in DATABASES.items():
            for layout, prefix in {"single": "", "multi": "Multi-AZ-"}.items():
                if re.fullmatch(rf"([A-Z0-9]+-)?RDS:{prefix}{usage}", attributes["usagetype"]):
                    put(attributes, f"database/{layout}/{kind}", price(terms, "GB-Mo"))
    names = {n for r in regions.values() for n in r}
    if len(regions) < 30 or len(names) != len(HOURLY) + len(VOLUMES) + 2 * len(DATABASES):
        sys.exit("the price list holds less than expected")
    for region, prices in sorted(regions.items()):
        if names - set(prices):
            print(f"{region} has no price for {', '.join(sorted(names - set(prices)))}")
    OUT.write_text(json.dumps({"source": "https://aws.amazon.com/pricing", "as_of": date.today().isoformat(),
                               "regions": {r: dict(sorted(p.items())) for r, p in sorted(regions.items())}}, indent=1) + "\n")
    print(f"{len(regions)} Regions")


if __name__ == "__main__":
    main()
