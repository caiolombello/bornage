#!/usr/bin/env python3
"""Run bornage through the real AWS CLI against a fake AWS on 127.0.0.1.

Checks what a test account rarely shows: request throttling and lists longer
than the read cap. Uses made-up credentials, a temporary HOME and a wrapper that
sends every AWS CLI call to the local server, so nothing reaches AWS.

Needs Go and AWS CLI v2. Usage: scripts/cli_check.py
"""
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parent.parent
CAP = 10000  # engine.sourceLimit
ACCOUNT = "111111111111"

# state is replaced by each case. "throttle" says whether to refuse a call,
# given its action and how many times that action was seen.
state = {}
lock = threading.Lock()


def xml(action, body):
    return f'<{action}Response><{action}Result>{body}</{action}Result></{action}Response>'


def page(params, name, default):
    start = int(params.get("NextToken") or params.get("Marker") or 0)
    stop = min(start + int(params.get(name) or default), state["items"])
    return range(start, stop), str(stop) if stop < state["items"] else None


def answer(action, params):
    if action == "GetCallerIdentity":
        arn = f"arn:aws:sts::{ACCOUNT}:assumed-role/BornageReadOnly/check"
        return xml(action, f"<Arn>{arn}</Arn><UserId>check</UserId><Account>{ACCOUNT}</Account>")
    if action == "DescribeVolumes":
        ids, token = page(params, "MaxResults", 1000)
        rows = "".join(f"<item><volumeId>vol-{i:017x}</volumeId><status>available</status><volumeType>gp3</volumeType>"
                       "<size>8</size><encrypted>true</encrypted></item>" for i in ids)
        return f"<DescribeVolumesResponse><volumeSet>{rows}</volumeSet>" + (f"<nextToken>{token}</nextToken>" if token else "") + "</DescribeVolumesResponse>"
    if action == "DescribeAddresses":
        rows = "".join(f"<item><allocationId>eipalloc-{i:017x}</allocationId><publicIp>192.0.2.1</publicIp></item>" for i in range(state["items"]))
        return f"<DescribeAddressesResponse><addressesSet>{rows}</addressesSet></DescribeAddressesResponse>"
    if action == "DescribeTargetGroups":
        ids, token = page(params, "PageSize", 400)
        rows = "".join(f"<member><TargetGroupName>tg-{i}</TargetGroupName><TargetType>ip</TargetType><Protocol>HTTP</Protocol><Port>80</Port>"
                       f"<TargetGroupArn>arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:targetgroup/tg-{i}/{i:016x}</TargetGroupArn></member>" for i in ids)
        return xml(action, f"<TargetGroups>{rows}</TargetGroups>" + (f"<NextMarker>{token}</NextMarker>" if token else ""))
    if action == "ListCertificates":
        ids, token = page(params, "MaxItems", 1000)
        rows = [{"CertificateArn": f"arn:aws:acm:us-east-1:{ACCOUNT}:certificate/00000000-0000-0000-0000-{i:012x}", "DomainName": "example.com",
                 "Status": "ISSUED", "Type": "AMAZON_ISSUED", "KeyAlgorithm": "EC-prime256v1", "InUse": False, "NotAfter": 1800000000} for i in ids]
        return json.dumps({"CertificateSummaryList": rows, **({"NextToken": token} if token else {})})
    return None


def refusal(service, content):
    """The throttling error in each service's own protocol."""
    if service == "ec2":
        return 503, {}, "<Response><Errors><Error><Code>RequestLimitExceeded</Code><Message>Request limit exceeded.</Message></Error></Errors></Response>"
    if service == "lambda":
        return 429, {"x-amzn-ErrorType": "TooManyRequestsException"}, '{"message":"Rate exceeded","Reason":"CallerRateLimitExceeded"}'
    if "json" in content:
        return 400, {"x-amzn-query-error": "Throttling;Sender"}, '{"__type":"ThrottlingException","message":"Rate exceeded"}'
    if "cbor" in content or "form" not in content:
        return 500, {}, f"{service} uses a protocol this check does not speak: {content}"
    return 400, {}, "<ErrorResponse><Error><Type>Sender</Type><Code>Throttling</Code><Message>Rate exceeded</Message></Error></ErrorResponse>"


class FakeAWS(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        content = self.headers.get("Content-Type") or ""
        service = re.search(r"/([a-z0-9]+)/aws4_request", self.headers["Authorization"])[1]
        if "form" in content:
            params = {k: v[0] for k, v in parse_qs(raw).items()}
            action = params["Action"]
        else:
            params = json.loads(raw) if raw else {}
            action = self.headers.get("X-Amz-Target", "ListFunctions").split(".")[-1]
        with lock:
            state["calls"][action] = seen = state["calls"].get(action, 0) + 1
        if action != "GetCallerIdentity" and state["throttle"](seen):
            status, headers, body = refusal(service, content)
        else:
            status, headers, body = 200, {}, answer(action, params)
        if body is None:
            status, body = 400, "no such action"
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/x-amz-json-1.1" if body.startswith("{") else "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    do_GET = do_POST

    def log_message(self, *_):
        pass


def main():
    real = shutil.which("aws") or sys.exit("AWS CLI v2 is required")
    version = subprocess.run([real, "--version"], capture_output=True, text=True).stdout.split()[0]
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeAWS)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / "bin").mkdir()
        (home / ".aws").mkdir()
        (home / ".aws/config").write_text("[profile lab]\naws_access_key_id = made-up\naws_secret_access_key = made-up\n")
        wrapper = home / "bin/aws"
        wrapper.write_text(f'#!/bin/sh\nexec {shlex.quote(os.path.realpath(real))} "$@" --endpoint-url http://127.0.0.1:{server.server_port}\n')
        wrapper.chmod(0o755)
        config = home / "config.json"
        config.write_text(json.dumps({"version": 1, "targets": [
            {"name": "lab", "profile": "lab", "account": ACCOUNT, "region": "us-east-1", "role": "BornageReadOnly"}]}))
        config.chmod(0o600)
        binary = home / "bornage"
        subprocess.run(["go", "build", "-o", binary, "./cmd/bornage"], cwd=ROOT, check=True)
        env = {"HOME": tmp, "PATH": f"{home}/bin:/usr/bin:/bin", "BORNAGE_CONFIG": str(config)}

        def bornage(*args, items=5, throttle=lambda seen: False):
            state.update(items=items, throttle=throttle, calls={})
            out = subprocess.run([binary, *args], env=env, capture_output=True, text=True)
            return json.loads(out.stdout), out.returncode

        def check(name, ok, detail):
            print(f"{'ok  ' if ok else 'FAIL'}  {name}: {detail}")
            if not ok:
                failures.append(name)

        catalog = json.loads(subprocess.check_output(["go", "run", "./scripts/catalogjson"], cwd=ROOT))
        commands = [(op["Service"], op["Command"]) for op in catalog]
        print(version)

        for command in [("ec2", "describe-volumes"), ("ec2", "describe-addresses"), ("elbv2", "describe-target-groups"), ("acm", "list-certificates")]:
            for items, truncated in [(CAP, False), (CAP + 500, True)]:
                report, _ = bornage("aws", "-t", "lab", *command, "--limit", "1", "--timeout", "2m", items=items)
                result = report["results"][0]
                ok = result.get("error") is None and result["observed"] == CAP and ("source" in result["truncated"]) == truncated
                check(" ".join(command), ok, f"{items} items, observed {result['observed']}, truncated {result['truncated']}, error {result.get('error')}")

        for command in commands:
            report, code = bornage("aws", "-t", "lab", *command, "--timeout", "2m", throttle=lambda seen: True)
            result = report["results"][0]
            tries = max(n for a, n in state["calls"].items() if a != "GetCallerIdentity")
            ok = (result.get("error") or {}).get("code") == "throttled" and report["partial"] and code != 0 and tries == 3
            check("throttled " + " ".join(command), ok, f"{tries} tries, exit {code}, error {(result.get('error') or {}).get('code')}")

        report, code = bornage("aws", "-t", "lab", "ec2", "describe-volumes", throttle=lambda seen: seen == 1)
        check("throttled once", code == 0 and report["results"][0]["observed"] == 5, f"exit {code}, observed {report['results'][0]['observed']}")

        report, code = bornage("aws", "-t", "lab", "ec2", "describe-volumes", items=5000, throttle=lambda seen: seen > 2)
        result = report["results"][0]
        check("throttled on page 3", code != 0 and result["error"]["code"] == "throttled" and not result["records"],
              f"exit {code}, error {result['error']['code']}, records {len(result['records'])}")

        report, code = bornage("trace", "-t", "lab", "sg-00000000000000000", "--timeout", "2m", throttle=lambda seen: True)
        result = report["results"][0]
        check("trace while throttled", code != 0 and report["partial"], f"exit {code}, error {(result.get('error') or {}).get('code')}, "
              f"failed reads {len(result.get('sources') or [])} of {result.get('reads')}")
    server.shutdown()
    sys.exit(f"{len(failures)} failed" if failures else 0)


if __name__ == "__main__":
    main()
