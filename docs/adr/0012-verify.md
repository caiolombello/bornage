# 0012 `verify` checks a statement that you name, in a model that it names

- Status: accepted
- Date: 2026-12-24

## Context

bornage lists what exists, what depends on what, what is open and what changed. Somebody who has to approve a network change, or an agent that wrote one, has a different question: does this still hold? The other commands answer it with a list to interpret. An empty list from `exposed` can mean that nothing is open, or that nobody can tell.

The same facts can answer it. This is what was there before, and what was missing:

| Layer | There since 0.11.0 or earlier | Missing |
| --- | --- | --- |
| Collect | 52 AWS operations, several targets in one command, fixed fields | Routes as prefix and target, addresses in security group rules, network ACLs, transit gateways |
| Keep | Snapshots, as files that the operator owns ([0003](0003-snapshots-are-files-you-own.md)) | `trace` and `exposed` cannot read one |
| Ask | Filters, `--count-by`, a small SELECT grammar through Steampipe | Nothing for this step |
| Relate | One graph behind `trace`, `unused` and `exposed` | A path with conditions, not only references |
| Compare | `diff`, `exposed --since` | A verdict on the change |
| Check | Nothing. `exposed` has a reason but no verdict | This decision |

## What others do

Read on 2026-12-24 from their documentation. None was run.

| Tool | What it does | Why it does not replace this |
| --- | --- | --- |
| [Network Access Analyzer](https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/how-network-access-analyzer-works.html), AWS | Automated reasoning over many resource types, with the paths that match a scope. Knows far more than bornage | The scope and the analysis are created in the account, so it is not read-only. It costs $0.002 per interface and run. It judges the account as it is now, not a saved state |
| [Reachability Analyzer](https://docs.aws.amazon.com/vpc/latest/reachability/what-is-reachability-analyzer.html), AWS | One source, one destination, every hop | The same, at $0.10 per analysis |
| [Batfish](https://github.com/batfish/batfish), Apache-2.0 | Models routers and also VPCs, network ACLs, security groups and gateways | A service in a container. It needs its own export of the account |

For packet paths across a large network, use those. bornage answers narrower statements, offline and at no cost, from facts it already reads, and says when it cannot.

## Decision

`bornage verify INVARIANT ID...` judges one statement for each subnet or VPC that you name.

```sh
bornage verify no-internet-gateway-path vpc-0123456789abcdef0 -t lab-east
bornage verify no-internet-gateway-path vpc-0123456789abcdef0 --snapshot after.json
```

**One invariant first: `no-internet-gateway-path`.** The internet has no way into the subnet through an internet gateway of its VPC. The name says what is claimed and no more. It is not called `private`, because a load balancer, a peering, a transit gateway or a VPN can still lead there.

It was chosen because six operations of the catalog are enough to decide it. "No traffic goes around the inspection VPC" and "nobody can reach this port" would be more useful. They need facts that the catalog does not have yet, and a verdict without them would be a guess.

**Three verdicts, by one rule.**

| `status` | Rule |
| --- | --- |
| `violated` | Every hop was observed: subnet, table, route, attached gateway, and no block on the VPC. `path` is the counterexample |
| `satisfied` | Every read it rests on is complete, and no route leaves the model |
| `inconclusive` | Everything else. `because` names what was missing, or what is outside the model |

Every verdict is [given twice](0014-two-judges.md), by two programs, and stands only when they agree.

A route to a firewall endpoint or to a network interface is `inconclusive`, because what sits behind it decides.

**What was seen, and what follows from it.**

- `evidence` names the operation, the resource and the field, to read again with `bornage aws`.
- `association: explicit` was observed. `association: main` is inferred, from seeing every table of the VPC and none that names the subnet. It is not inferred when that list is incomplete.
- A failed or cut read is in `sources`, with its error. A field that an older snapshot lacks gives `not_in_snapshot`.

**The model.** Any route to an internet gateway counts, over IPv4 or IPv6 and for any prefix, not only the default route. A gateway that is not attached to this VPC closes the path. So does [VPC Block Public Access](0007-exposed.md), unless an exclusion opens it for both directions. Security groups, network ACLs and addresses do not matter for this statement: it says that there is no way in whatever they are. Every report repeats what is not modelled.

"Satisfied" is a proof about this model and these reads. It is no guarantee about AWS. The reads are also not one instant: something can change between the first and the last.

**The opposite default of `exposed`.** `exposed` lists what may be open, so doubt counts as open there. In `verify` doubt is a verdict of its own. Both use the same graph and the same code for the block, and differ only in what they do with a gap.

**Snapshots are the cache.** There is no index and no database: [0001](0001-use-cli-adapters.md) and [0003](0003-snapshots-are-files-you-own.md) still hold. A saved state is judged without contacting anything. To check a change, run the same command on the snapshot from before and the one from after.

**The exit code is the gate.** It is 0 only when every status is `satisfied` and every read succeeded, and 1 otherwise. `diff` and `exposed --since` do not do that, because a difference is not a failure. The code is decided before `--limit` and `--bytes` cut the output, and what is violated comes first, so a limit cannot hide it.

**One target.** The invariant lives inside a VPC, and one exit code for several accounts would hide which one failed.

**Permissions.** No new operation. `bornage policy --verify` prints the six it needs.

The maintainer confirmed four of these on 2026-12-24: snapshots as the cache, pass or fail by exit code, one target per run, and no evaluation of IAM policies beyond full access.

## Is this a compliance rule?

[0007](0007-exposed.md) decided that `exposed` has no pass or fail, because a public web server is exposed and right. That still holds. The difference is who makes the claim: here the operator names the statement and the subnet. bornage ships no rule pack, no severity, no score and no opinion on which subnets should be closed. For a standard, use [Prowler or Powerpipe](0006-neighbours.md).

## How it is tested

- A table of cases with the expected verdict and reason for each: attached and detached gateways, main and explicit tables, each mode of the block and its exclusions, shared subnets, endpoints, and each read missing, failed or cut.
- The projection of a route table, for a route over IPv4, over IPv6, to a narrow range and to a prefix list.
- 2,000 random networks, each built from the answer it must give. Then some of the facts are taken away, in five ways. A verdict may become `inconclusive`, but never turn into the opposite.
- 20,000 random networks that may contradict themselves, judged a second time by [a program in another language](0014-two-judges.md) that was written from this document.
- The command on snapshots from before and after a route changed, on one without the needed reads, and with a limit that cuts the output.
- The synthetic account in `scripts/offline.sh`.

It has not run against a live account yet.

## Consequences

- An operator who only allowed other commands gets `inconclusive` until the policy is applied.
- A failed read gives exit code 1 even when no verdict needed it. For a gate that is the right side to err on.
- A VPC with a firewall endpoint in its tables stays `inconclusive`. That is honest and of little use, and the reason for the [next steps](../roadmap.md#verify-more).
- `verify` is not an MCP tool yet. An agent with a shell can use it.
- Further invariants reuse the verdicts, `path`, `because` and `evidence`. One that cannot say what it leaves out does not go in.
