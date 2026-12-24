# 0013 Blood is not used, for now

- Status: proposed
- Date: 2026-12-24

## Context

[Blood](https://github.com/anomalyco/blood) is a new language from the team behind OpenCode. It compiles to native code and WebAssembly, tracks effects in types, and ships property tests and a model checker in its standard packages. That sounds close to what [`verify`](0012-verify.md) does. The question was whether it could run the graph and the verdicts as an isolated engine, or serve as a tool for formal checks, while Go keeps the CLI, the catalog and everything that touches AWS.

Its authors call it an early pre-alpha and say not to use its TLS and cryptography in production. The ownership checker still accepts some unsafe programs. There is no compatibility before 1.0.

## The experiment

Version 0.0.22, the release archive for Linux on x86-64 with its checksum verified, commit `142b7c5`. It was compiled in a container without network and read synthetic snapshots only. Nothing of it is in this repository. The source is in the pull request that added this document.

The logic of `no-internet-gateway-path` was written twice as a small program that reads JSON and writes verdicts: 155 lines of Go with the standard library, 180 lines of Blood. Both were compared with the real `bornage verify --snapshot`.

**Correctness.** 30 random networks of 300 subnets each, 9,000 verdicts: 778 violated, 3,288 inconclusive, 4,934 satisfied. Status, reasons and path were the same in all three.

**Speed and memory.** Medians on a Ryzen 7 5825U, 12 to 60 runs each, in turns, on the machine itself. Memory is the median peak of five runs, in the container.

| Subnets | | Go program | Blood program |
| --- | --- | --- | --- |
| 300 | time | 2.6 ms | 1.2 ms |
| | CPU | 2.6 ms | 1.0 ms |
| | memory | 2.8 MB | 2.1 MB |
| 10,000 | time | 25.0 ms | 6.7 ms |
| | CPU | 27.1 ms | 6.5 ms |
| | memory | 8.7 MB | 5.4 MB |
| 200,000 | time | 554.5 ms | 166.9 ms |
| | CPU | 607.9 ms | 165.7 ms |
| | memory | 123 MB | 87 MB |

Blood was 2 to 4 times as fast and used 25% to 40% less memory. bornage stops at 10,000 records per operation, so the most it could gain is 18 ms. The reads from AWS before that take seconds. For 300 subnets the whole `bornage verify --snapshot` takes 21.5 ms, and `bornage version`, which does nothing, takes 12.2 ms.

What this does not show: one kernel, one machine, no profile of where Go spends its time, and a hash map in Blood with a predictable hash. Its own documentation asks for a slower one with keys that are not trusted, which these are.

**Input.** For a missing field or a `null` the decoder of Blood stopped, and `encoding/json` went on with an empty value. That is a better default. It changes nothing here, because bornage validates every value against the catalog.

**Building and shipping.**

| | Go, as today | Blood 0.0.22 |
| --- | --- | --- |
| Toolchain | Go | 241 MB unpacked, plus Clang 16 or later |
| macOS on Intel, which bornage ships | Yes | Cross-compiling only, not tested in its CI, macOS 15 or later |
| macOS on Apple silicon | Yes | macOS 15 or later |
| Linux | Static binary, any distribution | By default an x86-64-v3 processor and the glibc of the machine that builds. The program of the experiment, built on Fedora 45, needs 2.34. The compiler itself needs 2.27. The documentation lists static musl builds and older processors, which were not tried |
| One machine builds all four | Yes | Not tried |
| Program size in the experiment | 2.1 MB | 286 KB |
| Compatibility | Go 1 promise | Four releases in three days, each with a list of what breaks |

## The model checker

Blood's `verify` package explores the states of a system that takes steps: a protocol, a scheduler, a lock. It answers `Proved`, `Bounded`, `Sampled`, `Violated` or `Unknown`, and shrinks a counterexample. The distinction is a good one, and the three verdicts of `bornage verify` follow the same idea.

But a route table does not take steps. The invariant is one walk over a graph that is known in full, so there is no state space to explore. A model checker would add a layer and no assurance. It could fit a later question: is every state safe while a plan is applied, in any order that its dependencies allow? That is far down the [roadmap](../roadmap.md#verify-more), and TLA+ and Alloy can answer it as well.

## Options

- **Rewrite bornage in Blood.** No. It would throw away tested code and the format promise for a language that changes weekly.
- **An isolated engine, as a program or through WebAssembly.** No. A second toolchain, a second format between the two and a second binary to sign and ship, to save milliseconds. The WebAssembly target with WASI has no system calls yet, so a host would have to pass the data in and out.
- **For tests only,** as an independent oracle. No. It found nothing that the random networks in Go did not, and CI would need the toolchain.
- **Not now, with conditions to look again.** Chosen.

## Decision

`verify` is written in Go, in the same package and on the same graph as `trace` and `exposed`. Blood is not a dependency, not in CI and not in a release.

Look again when all of these hold:

1. A release with a promise of compatibility.
2. The known gaps of the ownership checker are closed.
3. Every platform that bornage ships is tested in its CI, including macOS on Intel for as long as bornage ships it.

and one of these:

- A measured workload of bornage in which the evaluation, not the reads, takes most of the time.
- An invariant about steps, such as the order in which a plan is applied.

## Consequences

- The verdicts live in one function that takes rows and returns records. It calls nothing, so another engine could be compared with it again in the same way.
- The slowest part of the Go program is worth a profile before anyone looks for another language.
