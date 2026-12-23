# Output size and local time

Synthetic data, one Linux x86_64 machine with 16 CPUs, median of 20 runs on 2026-12-22.

| 100 instances | Output | Time |
| --- | ---: | ---: |
| AWS CLI, full JSON | 401,230 bytes | 12.6 ms |
| AWS CLI, hand-written `--query` for the same three fields | 10,640 bytes | 9.1 ms |
| `bornage aws` | 9,635 bytes | 18.6 ms |
| `bornage aws --count-by instance_state` | 404 bytes | 18.2 ms |

| What uses one security group | Output | Time |
| --- | ---: | ---: |
| AWS CLI, full JSON of the 17 lists, one after another | 609,483 bytes | 69.0 ms |
| `bornage trace` | 1,517 bytes | 31.5 ms |

## What this shows

- Most of the reduction comes from choosing fields. If you already write `--query`, `bornage aws` returns about the same amount, plus scope and completeness.
- Counting and tracing return far less because the grouping and joining happen before output.
- bornage is slower for one read, because it confirms the identity first. `trace` runs its reads in parallel, eight at a time by default. The AWS CLI rows run in sequence.

## What it does not show

The fake adapters start in milliseconds and use no network. The real AWS CLI takes much longer to start, so these times say nothing about production. The size of a real response depends on your resources. The table compares with full JSON. An agent that writes a good `--query` gets much less than that, see [the agent evaluation](agent-evaluation.md).

Against a small live account on 2026-12-23, `trace` took 7.0 seconds with four processes and 4.9 with eight, now the default. The same 17 reads through one AWS SDK session took 3.4. [ADR 0001](adr/0001-use-cli-adapters.md) explains why bornage still runs the AWS CLI.

## Reproduce

```sh
scripts/offline.sh > /dev/null
python3 scripts/benchmark.py
```

The script checks that `bornage aws` holds the same instance IDs, states and types as the full JSON.
