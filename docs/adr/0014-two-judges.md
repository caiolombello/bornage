# 0014 `verify` judges twice, and the second judge is written in Blood

- Status: accepted, replaces the part of [0013](0013-blood.md) that keeps Blood out of releases
- Date: 2026-12-24

## Context

[0013](0013-blood.md) used a program in Blood to check `verify` in the tests. It found two mistakes in the Go code. It also named three conditions for a bigger part, and none of them holds today: Blood has no promise of compatibility, the gaps of its ownership checker are open, and its CI does not cover every platform that bornage ships.

The maintainer read that and decided on 2026-12-24 to put Blood inside the tool anyway. This record says how that is done so that a young language can do little harm.

## Decision

`bornage verify` judges every subnet and VPC twice: in Go, and with the same rules written a second time in Blood. **A verdict stands only when both judges give it, for the same reasons and with the same path.**

| Go says | Blood says | The report says |
| --- | --- | --- |
| A verdict | The same | That verdict |
| A verdict | Something else | `inconclusive`, `judges_disagree:GO/BLOOD` |
| `violated` or `satisfied` | Nothing usable | `inconclusive`, `judge_failed` |
| `inconclusive` | Nothing usable | `inconclusive`, with its reasons and `judge_failed` |

So the second judge can take a verdict back and can never make one. A mistake in Blood costs an answer. It cannot turn `inconclusive` into `satisfied`. The report, the evidence and the exit code are still written by Go. `path` goes away with the verdict it belongs to, and `evidence` stays, to look it up by hand.

There is no switch to turn the second judge off. A verdict that means one thing on one machine and another on the next is worth less than 0.1 s.

**It gets what was read, not what Go made of it.** The task holds the rows of the six operations as they came from AWS or from the snapshot. A field that was not there is not there in the task either. A mistake in the graph of the Go code can therefore not hide in the input of its judge.

**It can reach nothing.** Blood compiles to a WebAssembly module of 253 KB that imports no function. [wazero](https://github.com/tetratelabs/wazero), a runtime in Go under Apache-2.0, runs it inside the bornage process: one JSON text in, one text out. The module has no file, no network, no clock, no environment and no credentials, and a memory of its own that is thrown away after each answer. It gets 512 MB and 30 seconds. A crash, an endless loop or too much memory ends in `judge_failed`. This is what makes the open gaps of the ownership checker acceptable: a wild pointer stays inside that memory.

**Nobody needs Blood to build bornage.** The module is in the repository, next to [its source](../../internal/judge/judge.blood). `go build` and `go install` work as before, on every platform.

- `scripts/blood_build.sh` builds it from a compiler with a fixed version and checksum. The same source gives the same bytes. `--write` replaces the module.
- `go test` fails when the source changed and the module did not.
- CI builds it again and compares every byte. The release workflow does so too, in a job without its token, and stops when a byte differs.

## What it costs

Measured on a Ryzen 7 5825U with synthetic snapshots, bornage 0.12.0 against this change, whole command, median of 7 runs:

| Subnets, VPCs, tables | 0.12.0 | Two judges |
| --- | --- | --- |
| 300, 1, 10 | 0.01 s, 18 MB | 0.11 s, 43 MB |
| 1,000, 5, 100 | 0.01 s, 19 MB | 0.13 s, 49 MB |
| 10,000, 1, 200 | 0.44 s, 34 MB | 0.67 s, 95 MB |
| 10,000, 50, 200 | 0.45 s, 30 MB | 0.99 s, 105 MB |

- Nearly all of the first 0.1 s compiles the module, once for each run. Other commands do not pay it.
- The program grows by 3.0 MB to 15.8 MB, nearly all of it wazero.
- One more Go dependency, without dependencies of its own except `golang.org/x/sys`.
- A change to the rules is made twice, and now a release waits for it.

The first version of the judge looked through all rows for every question. In the tests that did not matter. For 10,000 subnets it ran into the 30 seconds and every verdict was `judge_failed`. It now remembers where each ID is. It still builds no graph.

## How it is tested

- `TestVerifyAgainstBlood` is part of `go test ./...` on Linux and macOS and runs the module that ships: 20,000 random networks that may contradict themselves, 115,379 verdicts, no difference.
- The 16 mistakes of 0013 were made in the Go code again, on this version of the judge. It found all 16.
- What happens when the judges differ is tested with false judges: another verdict, another reason, another path, a missing line, the wrong ID, an unknown word, no answer. 8 mistakes made in that part on purpose were all found.
- The module imports nothing, a cancelled run ends, a broken task is refused, and it works with the interpreter of wazero, for systems that do not allow new code in memory.

## What it does not do

- It does not make `verify` a proof about AWS. Both judges follow [0012](0012-verify.md), and if that is wrong, both are.
- They were written by the same author and can share a misunderstanding.
- It does not check `evidence`, `default_route_target` and the counts and lists of a VPC, or whether the reads are what AWS holds.
- Nobody outside has audited the compiler. Its sandbox is wazero, which is a dependency like any other.

## Options

- **The verdict from Blood alone.** No. Then a mistake in Blood is a wrong `satisfied`, and there is nothing to compare it with.
- **Show both verdicts and let the reader choose.** No. A gate needs one answer.
- **A native library or a second program.** No. Both reach everything that bornage reaches, and need a build for every platform.
- **More of bornage in Blood.** No. The reasons in 0013 still hold for it.

## Consequences

- A `judges_disagree` in the field is a bug in bornage, always. The report says so little about it because the snapshot is needed to look into it.
- When Blood 0.0.22 can no longer be downloaded, the module still works and can no longer be built again. Then a newer version has to build it, or the judge goes.
- Taking the judge out is one directory, one file in the engine and one dependency. Verdicts stay the same, except for those that it took back.
- A further invariant needs both judges.
