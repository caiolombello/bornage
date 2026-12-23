#!/usr/bin/env python3
"""Check the catalog against upstream definitions. Never calls AWS.

Reads AWS response shapes from botocore's bundled model files and column names
from the source of a pinned Steampipe AWS plugin release.
"""
import json
import re
import subprocess
import sys
import urllib.request

import botocore.session
import jmespath
from botocore import xform_name

PLUGIN = "v1.38.2"
SOURCE = f"https://raw.githubusercontent.com/turbot/steampipe-plugin-aws/{PLUGIN}/aws/table_%s.go"
COMMON = {"account_id", "region"}
WORLD = {"Key": "Name", "CidrIp": "0.0.0.0/0", "DestinationCidrBlock": "0.0.0.0/0"}


def sample(shape, name="", depth=0):
    """One value per member, so a projection of a missing member stays null."""
    if depth > 8:
        return None
    if shape.type_name == "structure":
        return {k: sample(v, k, depth + 1) for k, v in shape.members.items()}
    if shape.type_name == "list":
        return [sample(shape.member, name, depth + 1)]
    if shape.type_name == "map":
        return {"k": sample(shape.value, name, depth + 1)}
    return {"boolean": True, "integer": 1, "long": 1, "double": 1.5, "float": 1.5}.get(
        shape.type_name, WORLD.get(name, "x"))


def enum(shape, path):
    for part in path.split("."):
        shape = shape.members[part]
    return shape.enum


def main():
    catalog = json.loads(subprocess.check_output(["go", "run", "./scripts/catalogjson"]))
    session = botocore.session.Session()
    loader = session.get_component("data_loader")
    errors = []
    for op in catalog:
        label = f"{op['Service']} {op['Command']}"
        model = session.get_service_model(op["Service"])
        names = [n for n in model.operation_names if xform_name(n, "-") == op["Command"]]
        if len(names) != 1:
            errors.append(f"{label}: no such operation")
            continue
        operation = model.operation_model(names[0])
        if op["Action"].split(":")[1] != names[0]:
            errors.append(f"{label}: IAM action {op['Action']} does not match {names[0]}")
        pages = loader.load_service_model(op["Service"], "paginators-1")["pagination"].get(names[0])
        result = pages and pages["result_key"]
        if op["Unpaged"] != (pages is None):
            errors.append(f"{label}: Unpaged does not match the API")
        elif op["Unpaged"]:
            pass
        elif "limit_key" not in pages or (op["Group"] or op["Items"]) not in ([result] if isinstance(result, str) else result):
            errors.append(f"{label}: --max-items or --page-size does not apply to the projected list")
        limit = pages and operation.input_shape.members[pages["limit_key"]].metadata.get("max")
        if limit and not op["NativePageSize"] and (op["PageSize"] or 100) > limit:
            errors.append(f"{label}: page size is above the API maximum of {limit}")
        if op["NativePageSize"] != bool(pages and pages.get("limit_key") == "PageSize"):
            errors.append(f"{label}: NativePageSize does not match the API, the AWS CLI would refuse the read")
        row = {}
        for WORLD["GatewayId"] in ("igw-x", "vpce-x"):  # routes hold several kinds of ID in one member
            rows = jmespath.search(op["Projection"], sample(operation.output_shape))["rows"]
            for k, v in (rows[0]["_items"][0] if op["Group"] else rows[0]).items():
                row[k] = v if row.get(k) in (None, []) else row[k]
        if op["Owner"] and not rows[0]["_owner"]:
            errors.append(f"{label}: owner path is empty")
        top = operation.output_shape.members[op["Group"] or op["Items"]].member
        item = top.members[op["Items"]].member if op["Group"] else top
        for field in op["Fields"]:
            value = row[field["Name"]]
            if value in (None, []) or ((field["List"] and not field["Comma"]) != isinstance(value, list)):
                errors.append(f"{label}: {field['Name']} is empty or has the wrong shape")
            if field["Enum"] and set(field["Enum"]) - set(enum(item, field["Path"])):
                errors.append(f"{label}: {field['Name']} accepts values AWS does not define")
        if op["Service"] == "acm" and op["Extra"][1] != "keyTypes=" + ",".join(item.members["KeyAlgorithm"].enum):
            errors.append(f"{label}: --includes does not name every key type, some certificates would be hidden")
        if not op["Table"]:
            continue
        with urllib.request.urlopen(SOURCE % op["Table"], timeout=30) as r:
            source = r.read().decode()
        columns = set(re.findall(r'Name:\s+"([a-z_0-9]+)",\s+Description:', source)) | COMMON
        for field in op["Fields"]:
            used = set(re.findall(r"[a-z_]{3,}", re.sub(r"'[^']*'|::[a-z]+|\bhost\b", "", field["SQL"])))
            if used - columns:
                errors.append(f"{op['Table']}: unknown column {used - columns}")
    print("\n".join(errors) or f"{len(catalog)} operations match botocore {botocore.__version__} and steampipe-plugin-aws {PLUGIN}")
    return bool(errors)


if __name__ == "__main__":
    sys.exit(main())
