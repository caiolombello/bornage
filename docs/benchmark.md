# Output size and local time

Synthetic data, one Linux x86_64 machine with 16 CPUs, median of 20 runs on 2026-12-23.

| 100 instances | Output | Time |
| --- | ---: | ---: |
| AWS CLI, full JSON | 412,650 bytes | 15.0 ms |
| AWS CLI, hand-written `--query` for the same three fields | 10,640 bytes | 10.6 ms |
| `bornage aws` | 9,635 bytes | 26.0 ms |
| `bornage aws --count-by instance_state` | 404 bytes | 25.5 ms |

| What uses one security group | Output | Time |
| --- | ---: | ---: |
| AWS CLI, full JSON of the same 34 calls, one after another | 677,043 bytes | 171.4 ms |
| `bornage trace` | 1,652 bytes | 58.6 ms |

## What this shows

- Most of the reduction comes from choosing fields. If you already write `--query`, `bornage aws` returns about the same amount, plus scope and completeness.
- Counting and tracing return far less because the grouping and joining happen before output.
- bornage is slower for one read, because it confirms the identity first. `trace` runs its reads in parallel, eight at a time by default. The AWS CLI rows run in sequence.

## What it does not show

The fake adapters start in milliseconds and use no network. The real AWS CLI takes much longer to start, so these times say nothing about production. The size of a real response depends on your resources. The table compares with full JSON. An agent that writes a good `--query` gets much less than that, see [the agent evaluation](agent-evaluation.md).

Against a small live account on 2026-12-23, `trace` took 7.3 seconds. It took 5.0 before it also read certificates, listeners, ECS and EKS. An account with many load balancers or clusters takes longer, see [ADR 0004](adr/0004-read-in-steps.md). [ADR 0001](adr/0001-use-cli-adapters.md) compares with the AWS SDK and explains why bornage still runs the AWS CLI.

## Reproduce

```sh
scripts/offline.sh > /dev/null
python3 scripts/benchmark.py
```

The script checks that `bornage aws` holds the same instance IDs, states and types as the full JSON.
