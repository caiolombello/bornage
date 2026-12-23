#!/usr/bin/env python3
"""Ask an agent the same questions through different inventory tools.

Runs `claude -p` with no user settings and no memory. Each run starts in an
empty directory and may only use one inventory tool and a few text filters, or
the MCP server and nothing else. Prints totals. Transcripts hold live account
data and stay in --out.
"""
import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILTERS = ["jq", "head", "tail", "sort", "uniq", "wc", "grep", "cut"]
RULES = """You answer questions about one AWS account. Read what you need, then answer.
Do not guess. If the tool cannot establish the answer, the answer is null.
End with one line of JSON and nothing after it: {"answer": VALUE}"""
REMINDER = '\n\nEnd your reply with one line of JSON: {"answer": VALUE}. Use null if it cannot be established.'


def skill(path):
    return path.read_text().split("---", 2)[2]


def prompt(arm, o, scope):
    """Build the system prompt for one arm. scope maps a target to its Region."""
    pipe = f"You may pipe it into {', '.join(FILTERS)}."
    regions = " or ".join(scope.values())
    targets = " and ".join(f"{t} ({r})" for t, r in scope.items()) if len(scope) > 1 else next(iter(scope))
    if arm == "aws":
        return f"{RULES}\n\nUse the AWS CLI: aws --profile {o.profile} --region {regions} SERVICE OPERATION. {pipe}"
    if arm == "mcp":
        return f"{RULES}\n\nUse the bornage tools."
    text = skill(ROOT / "skills/bornage/SKILL.md" if arm == "bornage" else o.previous / "SKILL.md")
    return f"{RULES}\n\nUse the bornage CLI with target{'s' if len(scope) > 1 else ''} {targets}. {pipe}\n{text}"


def ask(job):
    arm, o, scope, model, question, text, n = job
    path = o.out / f"{model}-{arm}-{question['id']}-{n}.jsonl"
    if not path.exists():
        env = dict(os.environ)
        if arm == "previous":
            env["PATH"] = f"{o.previous}:{env['PATH']}"
        if arm == "mcp":
            command = shutil.which("bornage")
            args = ["mcp", *(a for t in scope for a in ("--target", t))]
            tools = ["--tools", "", "--allowedTools", "mcp__bornage", "--mcp-config", json.dumps({"mcpServers": {"bornage": {"command": command, "args": args}}})]
        else:
            name = "aws" if arm == "aws" else "bornage"
            tools = ["--tools", "Bash", "--allowedTools", ",".join(f"Bash({tool} *)" for tool in [name, *FILTERS])]
        with tempfile.TemporaryDirectory() as empty:
            p = subprocess.run(["claude", "-p", text, "--model", model, "--system-prompt", prompt(arm, o, scope), *tools, "--permission-mode", "default",
                                "--setting-sources", "", "--strict-mcp-config", "--disable-slash-commands", "--no-session-persistence",
                                "--output-format", "stream-json", "--verbose"],
                               cwd=empty, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600)
        if '"type":"result"' not in p.stdout:
            raise SystemExit(f"{path.name} did not finish: exit {p.returncode}")
        path.write_text(p.stdout)
    events = [json.loads(line) for line in path.read_text().splitlines()]
    result = events[-1]
    calls = [b for e in events if e["type"] == "assistant" for b in e["message"]["content"] if b["type"] == "tool_use"]
    replies = [b for e in events if e["type"] == "user" for b in e["message"]["content"] if isinstance(b, dict) and b["type"] == "tool_result"]
    size = sum(len(b["content"] if isinstance(b["content"], str) else json.dumps(b["content"])) for b in replies)
    usage = result["usage"]
    found = re.findall(r'\{"answer":.*\}', result.get("result") or "")
    try:
        answer = json.loads(found[-1])["answer"]
    except (IndexError, ValueError, KeyError):
        answer = "no answer line"
    return {"arm": arm, "model": model, "question": question["id"], "set": question["set"], "run": n, "answer": answer, "calls": len(calls), "bytes": size,
            "failed": sum(bool(b.get("is_error")) for b in replies), "error": bool(result.get("is_error")),
            "input": usage["input_tokens"] + usage["cache_creation_input_tokens"] + usage["cache_read_input_tokens"], "output": usage["output_tokens"],
            "cost": result["total_cost_usd"], "seconds": result["duration_ms"] / 1000}


def right(truth, answer):
    if isinstance(truth, list):
        return isinstance(answer, list) and sorted(map(str, answer)) == sorted(truth)
    return answer == truth and not isinstance(answer, bool)


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--facts", required=True, help="JSON file with the known answers and IDs")
    a.add_argument("--out", required=True, type=Path)
    a.add_argument("--questions", default=ROOT / "eval/questions.json", type=Path)
    a.add_argument("--set", action="append", choices=["first", "large", "harder"], help="question sets to ask, default first")
    a.add_argument("--only", action="append", help="question IDs to ask")
    a.add_argument("--arm", action="append", choices=["aws", "bornage", "previous", "mcp"], help="tools to compare, default aws and bornage")
    a.add_argument("--previous", type=Path, help="directory with an older bornage and its SKILL.md, for the arm of that name")
    a.add_argument("--model", action="append", required=True)
    a.add_argument("--runs", type=int, default=3)
    a.add_argument("--workers", type=int, default=6)
    a.add_argument("--profile", default="eval")
    a.add_argument("--target", default="eval=us-east-1")
    a.add_argument("--second-target", default="eval-second=sa-east-1", help="also given for the harder questions")
    o = a.parse_args()
    o.set, o.arm = o.set or ["first"], o.arm or ["aws", "bornage"]
    o.out = o.out.resolve()
    o.out.mkdir(parents=True, exist_ok=True)
    if "previous" in o.arm:
        o.previous = o.previous.resolve(strict=True)
    facts = json.loads(Path(o.facts).read_text())
    day = date.fromisoformat(facts.get("today") or date.today().isoformat())
    facts |= {"today": day.isoformat(), "from_day": (day + timedelta(40)).isoformat(), "to_day": (day + timedelta(90)).isoformat()}
    questions = [q for q in json.loads(o.questions.read_text()) if q["set"] in o.set and (not o.only or q["id"] in o.only)]
    scopes = {"harder": dict(t.split("=") for t in (o.target, o.second_target))}
    one = dict([o.target.split("=")])
    jobs = [(arm, o, scopes.get(q["set"], one), model, q, q["text"].format(**facts) + REMINDER, n)
            for n in range(o.runs) for model in o.model for q in questions for arm in o.arm]
    with ThreadPoolExecutor(o.workers) as pool:
        rows = list(pool.map(ask, jobs))
    truth = {q["id"]: facts[q["truth"]] for q in questions}
    for row in rows:
        row["right"] = right(truth[row["question"]], row["answer"])
    (o.out / "summary.json").write_text(json.dumps(rows, indent=1))
    for model in o.model:
        print(f"\n{model}\n{'question':16}{'arm':9}{'right':>7}{'null':>5}{'calls':>7}{'failed':>8}{'tool bytes':>12}{'input':>9}{'output':>8}{'cost $':>9}{'sec':>6}")
        for name in [q["id"] for q in questions] + [f"ALL {s}" for s in o.set]:
            for arm in o.arm:
                s = [r for r in rows if r["model"] == model and r["arm"] == arm and name in (r["question"], f"ALL {r['set']}")]
                if not s:
                    continue
                m = {k: statistics.mean(r[k] for r in s) for k in ("calls", "failed", "bytes", "input", "output", "cost", "seconds")}
                print(f"{name:16}{arm:9}{sum(r['right'] for r in s):>4}/{len(s):<2}{sum(r['answer'] is None for r in s):>5}{m['calls']:>7.1f}{m['failed']:>8.1f}{m['bytes']:>12,.0f}"
                      f"{m['input']:>9,.0f}{m['output']:>8,.0f}{m['cost']:>9.4f}{m['seconds']:>6.1f}")


if __name__ == "__main__":
    main()
