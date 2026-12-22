# Output size and local time

Synthetic data, one Linux x86_64 machine with 16 CPUs, median of 20 runs on 2026-12-22.

| 100 instances | Output | Time |
| --- | ---: | ---: |
| AWS CLI, full JSON | 401,230 bytes | 11.5 ms |
| AWS CLI, hand-written `--query` for the same three fields | 10,640 bytes | 8.2 ms |
| `bornage aws` | 9,635 bytes | 16.9 ms |
| `bornage aws --count-by instance_state` | 404 bytes | 16.8 ms |

| What uses one security group | Output | Time |
| --- | ---: | ---: |
| AWS CLI, full JSON of the 10 lists, one after another | 593,061 bytes | 41.6 ms |
| `bornage trace` | 1,858 bytes | 21.8 ms |

## What this shows

- Most of the reduction comes from choosing fields. If you already write `--query`, `bornage aws` returns about the same amount, plus scope and completeness.
- Counting and tracing return far less because the grouping and joining happen before output.
- bornage is slower for one read, because it confirms the identity first. `trace` runs its reads in parallel, four at a time by default. The AWS CLI rows run in sequence.

## What it does not show

The fake adapters start in milliseconds and use no network. The real AWS CLI takes much longer to start, so these times say nothing about production. The size of a real response depends on your resources. Tokens were not measured, because the count depends on the model.

## Reproduce

```sh
scripts/offline.sh > /dev/null
python3 scripts/benchmark.py
```

The script checks that `bornage aws` holds the same instance IDs, states and types as the full JSON.
