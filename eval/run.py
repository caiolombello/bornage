#!/usr/bin/env python3
"""Ask an agent the same questions with the AWS CLI and with bornage.

Runs `claude -p` with no user settings, no memory and no MCP servers. Each run
starts in an empty directory and may only use one inventory tool and a few text
filters. Prints totals. Transcripts hold live account data and stay in --out.
"""
import argparse
import json
import os
import re
import statistics
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILTERS = ["jq", "head", "tail", "sort", "uniq", "wc", "grep", "cut"]
RULES = """You answer questions about one AWS account. Read what you need, then answer.
Do not guess. If the tool cannot establish the answer, the answer is null.
End with one line of JSON and nothing after it: {"answer": VALUE}"""
REMINDER = '\n\nEnd your reply with one line of JSON: {"answer": VALUE}. Use null if it cannot be established.'


def arms(profile, target, region):
    skill = (ROOT / "skills/bornage/SKILL.md").read_text().split("---", 2)[2]
    return {
        "aws": f"{RULES}\n\nUse the AWS CLI: aws --profile {profile} --region {region} SERVICE OPERATION. You may pipe it into {', '.join(FILTERS)}.",
        "bornage": f"{RULES}\n\nUse the bornage CLI with target {target}. You may pipe it into {', '.join(FILTERS)}.\n{skill}",
    }


def ask(job):
    arm, system, model, question, text, out, n = job
    path = out / f"{model}-{arm}-{question['id']}-{n}.jsonl"
    if not path.exists():
        allowed = ",".join(f"Bash({tool} *)" for tool in [arm, *FILTERS])
        with tempfile.TemporaryDirectory() as empty:
            p = subprocess.run(["claude", "-p", text, "--model", model, "--system-prompt", system, "--tools", "Bash", "--allowedTools", allowed,
                                "--permission-mode", "default", "--setting-sources", "", "--strict-mcp-config", "--disable-slash-commands",
                                "--no-session-persistence", "--output-format", "stream-json", "--verbose"],
                               cwd=empty, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=600)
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
    return {"arm": arm, "model": model, "question": question["id"], "answer": answer, "calls": len(calls), "bytes": size, "failed": sum(bool(b.get("is_error")) for b in replies),
            "input": usage["input_tokens"] + usage["cache_creation_input_tokens"] + usage["cache_read_input_tokens"], "output": usage["output_tokens"],
            "cost": result["total_cost_usd"], "seconds": result["duration_ms"] / 1000}


def right(truth, answer):
    if isinstance(truth, list):
        return isinstance(answer, list) and sorted(map(str, answer)) == sorted(truth)
    return answer == truth


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--facts", required=True, help="JSON file with the known answers and IDs")
    a.add_argument("--out", required=True, type=Path)
    a.add_argument("--questions", default=ROOT / "eval/questions.json", type=Path)
    a.add_argument("--only", action="append")
    a.add_argument("--model", action="append", required=True)
    a.add_argument("--runs", type=int, default=3)
    a.add_argument("--profile", default="eval")
    a.add_argument("--target", default="eval")
    a.add_argument("--region", default="us-east-1")
    o = a.parse_args()
    o.out.mkdir(parents=True, exist_ok=True)
    facts = json.loads(Path(o.facts).read_text())
    facts["today"] = date.today().isoformat()
    questions = [q for q in json.loads(o.questions.read_text()) if not o.only or q["id"] in o.only]
    jobs = [(arm, system, model, q, q["text"].format(**facts) + REMINDER, o.out, n) for model in o.model for n in range(o.runs) for q in questions
            for arm, system in arms(o.profile, o.target, o.region).items()]
    with ThreadPoolExecutor(4) as pool:
        rows = list(pool.map(ask, jobs))
    truth = {q["id"]: facts[q["truth"]] for q in questions}
    for row in rows:
        row["right"] = right(truth[row["question"]], row["answer"])
    (o.out / "summary.json").write_text(json.dumps(rows, indent=1))
    for model in o.model:
        print(f"\n{model}\n{'question':12}{'arm':9}{'right':>7}{'calls':>7}{'failed':>8}{'tool bytes':>12}{'input':>9}{'output':>8}{'cost $':>9}{'sec':>6}")
        held = {q["id"] for q in questions if q.get("held_out")}
        for name in [q["id"] for q in questions] + ["ALL", "HELD OUT"]:
            for arm in ("aws", "bornage"):
                s = [r for r in rows if r["model"] == model and r["arm"] == arm and (name in (r["question"], "ALL") or name == "HELD OUT" and r["question"] in held)]
                if not s:
                    continue
                m = {k: statistics.mean(r[k] for r in s) for k in ("calls", "failed", "bytes", "input", "output", "cost", "seconds")}
                print(f"{name:12}{arm:9}{sum(r['right'] for r in s):>4}/{len(s):<2}{m['calls']:>7.1f}{m['failed']:>8.1f}{m['bytes']:>12,.0f}{m['input']:>9,.0f}{m['output']:>8,.0f}{m['cost']:>9.4f}{m['seconds']:>6.0f}")


if __name__ == "__main__":
    main()
