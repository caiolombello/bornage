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
MODELS = {"s3api": "s3"}  # AWS CLI service names that are not the model name
ACTIONS = {"s3 ListBuckets": "ListAllMyBuckets", "s3 GetPublicAccessBlock": "GetBucketPublicAccessBlock",
           "s3control GetPublicAccessBlock": "GetAccountPublicAccessBlock"}  # IAM actions not named after the operation
ALL = {"Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}  # the AWS CLI decodes policy documents
WORLD = {"Key": "Name", "CidrIp": "0.0.0.0/0", "CidrIpv6": "::/0", "DestinationCidrBlock": "0.0.0.0/0", "Description": "ELB net/x/1",
         "ImageOwnerAlias": "amazon", "AttributeName": "restore", "currency": "USD", "Document": ALL, "PolicyDocument": ALL}
# Members that hold more than one kind of value. The fields only need to match one.
VARIANTS = [{"Key": "Name", "GatewayId": "igw-x", "URI": "http://acs.amazonaws.com/groups/global/AllUsers", "Id": "i-x", "LifecycleSupportName": "x-standard-support"},
            {"GatewayId": "vpce-x", "URI": "http://acs.amazonaws.com/groups/global/AuthenticatedUsers", "Id": "10.0.0.1", "LifecycleSupportName": "x-extended-support"},
            {"Id": "arn:aws:lambda:x:x:function:x"}, {"Id": "arn:aws:elasticloadbalancing:x:x:loadbalancer/x/x/x"}, {"Key": "aws:eks:cluster-name"},
            {"key": "package_name"}, {"key": "package_version"}]


def sample(shape, name="", depth=0):
    """One value per member, so a projection of a missing member stays null."""
    if depth > 8:
        return None
    if shape.type_name == "structure":
        return {k: sample(v, k, depth + 1) for k, v in shape.members.items()}
    if shape.type_name == "list":
        return [sample(shape.member, name, depth + 1)]
    if shape.type_name == "map":
        return {k: sample(shape.value, name, depth + 1) for k in getattr(shape.key, "enum", None) or ["k"]}
    return {"boolean": True, "integer": 1, "long": 1, "double": 1.5, "float": 1.5}.get(
        shape.type_name, WORLD.get(name, "x"))


def enum(shape, path):
    for part in path.split("."):
        shape = shape.members[part]
    return shape.enum


def find(model, command):
    names = [n for n in model.operation_names if xform_name(n, "-") == command]
    return model.operation_model(names[0]) if len(names) == 1 else None


def flags(operation):
    return {"--" + xform_name(name, "-"): shape for name, shape in operation.input_shape.members.items()}


def check_steps(op, model, paginators):
    """Every step must list strings that the following calls accept as arguments."""
    calls = [*op["Steps"], op]
    for i, step in enumerate(op["Steps"]):
        operation = find(model, step["Command"])
        if operation is None:
            yield f"no such step {step['Command']}"
            continue
        if step["Action"].split(":")[1] != ACTIONS.get(f"{model.service_name} {operation.name}", operation.name):
            yield f"IAM action {step['Action']} does not match {operation.name}"
        pages = paginators.get(operation.name)
        if not pages or pages["result_key"] != step["Items"].split("[")[0] or step["NativePageSize"] != (pages["limit_key"] == "PageSize"):
            yield f"{step['Command']} is not paged the way the catalog says"
        elif not step["NativePageSize"] and (operation.input_shape.members[pages["limit_key"]].metadata.get("max") or 100) < 100:
            yield f"{step['Command']}: page size is above the API maximum"
        missing = {a for a in step["Extra"] or [] if a.startswith("--")} - set(flags(operation))
        if missing:
            yield f"{step['Command']} does not take {missing}"
        items = re.sub(r"\[\?[^]]*\]", "[]", step["Items"])  # a sample does not pass a filter
        if not isinstance((jmespath.search(items, sample(operation.output_shape)) or [None])[0], str):
            yield f"{step['Command']} does not list strings"
        for later in calls[i + 1:]:
            shape = flags(find(model, later["Command"])).get(step["Flag"])
            if shape is None or (shape.type_name == "list") != bool(step["Batch"]):
                yield f"{later['Command']} does not take {step['Flag']}"


def main():
    catalog = json.loads(subprocess.check_output(["go", "run", "./scripts/catalogjson"]))
    session = botocore.session.Session()
    loader = session.get_component("data_loader")
    errors = []
    for op in catalog:
        label = f"{op['Service']} {op['Command']}"
        model = session.get_service_model(MODELS.get(op["Service"], op["Service"]))
        operation = find(model, op["Command"])
        if operation is None:
            errors.append(f"{label}: no such operation")
            continue
        if op["Action"].split(":")[1] != ACTIONS.get(f"{model.service_name} {operation.name}", operation.name):
            errors.append(f"{label}: IAM action {op['Action']} does not match {operation.name}")
        paginators = loader.load_service_model(model.service_name, "paginators-1")["pagination"]
        pages = paginators.get(operation.name)
        op["Steps"] = op["Steps"] or []
        errors += [f"{label}: {e}" for e in check_steps(op, model, paginators)]
        required = {"--" + xform_name(n, "-") for n in operation.input_shape.required_members}
        if required - {s["Flag"] for s in op["Steps"]} - set(op["Extra"] or []) - set(op["Given"] or []):
            errors.append(f"{label}: a required argument is missing")
        used = {a for a in [*(op["Extra"] or []), *(op["Public"] or []), *(op["Given"] or []), *(f["Arg"] for f in op["Fields"])] if a.startswith("--")}
        if used - set(flags(operation)):
            errors.append(f"{label}: no such argument {used - set(flags(operation))}")
        result = pages and pages["result_key"]
        if op["Unpaged"] != (pages is None):
            errors.append(f"{label}: Unpaged does not match the API")
        elif op["Unpaged"]:
            token = next((m for m in operation.output_shape.members if m.lower() == "nexttoken"), None)
            if token and (op["More"] or "NextToken!=`null`") != token + "!=`null`":
                errors.append(f"{label}: More does not notice {token}")
        elif "limit_key" not in pages or (op["Group"] or op["Items"]).split("[]")[0] not in ([result] if isinstance(result, str) else result):
            errors.append(f"{label}: --max-items or --page-size does not apply to the projected list")
        limit = pages and operation.input_shape.members[pages["limit_key"]].metadata.get("max")
        if limit and not op["NativePageSize"] and (op["PageSize"] or 100) > limit:
            errors.append(f"{label}: page size is above the API maximum of {limit}")
        if op["NativePageSize"] != bool(pages and pages.get("limit_key") == "PageSize"):
            errors.append(f"{label}: NativePageSize does not match the API, the AWS CLI would refuse the read")
        row = {}
        for variant in VARIANTS:
            WORLD.update(variant)
            rows = jmespath.search(op["Projection"], sample(operation.output_shape))["rows"]
            for k, v in (rows[0]["_items"][0] if op["Group"] else rows[0]).items():
                row[k] = v if row.get(k) in (None, []) else row[k]
        if op["Owner"] and not rows[0]["_owner"]:
            errors.append(f"{label}: owner path is empty")
        name = (op["Group"] or op["Items"]).strip("[]")
        top = operation.output_shape
        for part in [] if name == "@" else name.split("."):
            top = top.members[part.removesuffix("[]")]
            top = top.member if part.endswith("[]") else top
        top = top if op["Items"].startswith("[") else getattr(top, "member", top)  # one item, not a list
        item = top.members[op["Items"]].member if op["Group"] else top
        for field in op["Fields"]:
            if field["Arg"]:
                continue
            value = row[field["Name"]]
            if value in (None, []) or ((field["List"] and not field["Comma"]) != isinstance(value, list)):
                errors.append(f"{label}: {field['Name']} is empty or has the wrong shape")
            if isinstance(value, list) and any("" in str(v).split("|") for v in value if "|" in str(v)):
                errors.append(f"{label}: {field['Name']} joins a member that does not exist")
            if field["Among"] and jmespath.search(field["Among"], sample(operation.output_shape))[0] != "x":
                errors.append(f"{label}: {field['Name']} is compared with nothing")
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
