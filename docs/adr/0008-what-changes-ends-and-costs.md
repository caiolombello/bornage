# 0008 What changed, what ends and what it costs

- Status: accepted
- Date: 2026-12-23

## Context

`exposed` and `unused` answer about now. Four questions came next: what became public since yesterday, which machines answer behind a public load balancer, what stops being supported soon, and what the unused resources cost.

## Decision

**A saved list, not a stored history.** `exposed --save FILE` writes everything it found, and `--since FILE` lists the differences. As with [snapshots](0003-snapshots-are-files-you-own.md), the file is yours and bornage keeps no copy. A type that the earlier run could not judge gives `maybe_new` instead of `new`. A type that this run cannot judge gives no `gone`. Differences do not change the exit code, because `1` already means that a read failed.

**Targets are references, but not proof of use.** `describe-target-health` connects a target group to instances, functions, other load balancers and, by VPC and address, interfaces. `trace` and `exposed` follow them. `unused` ignores them: a machine registered in a group that no load balancer uses is still unused.

**Dates come from AWS where it has an API.** EKS and RDS publish theirs. For Lambda runtimes there is only documentation, so [a script](../../scripts/runtimes.py) reads two pages into a file that ships with bornage, and a weekly workflow fails when they change. The report names the date of the file. A version without a known date is named in the note, never taken as supported.

**Prices ship with bornage.** The pricing API would need one more permission in every account and gives everyone the same answer. [A script](../../scripts/prices.py) saves what `unused` needs for each Region: volume storage, idle addresses, and the hours of NAT gateways and load balancers. A month is 730 hours.

- `monthly_usd` is the list price of the resource alone. It leaves out IOPS, throughput, traffic, the public addresses of a gateway or load balancer, discounts and tax, so it is usually a lower bound for an account without discounts.
- An unknown price is empty, never zero, and the note counts those.
- The total is worked out before any limit. Within a type the dearest come first, so a limit cuts the cheapest.

## Consequences

- Three more operations and three more actions in `bornage policy`.
- One more call for each target group in `trace` and `exposed`, up to 100.
- `monthly_usd` is a new optional property of a result, which [v1 allows](0005-v1-is-frozen.md).
- Prices and Lambda dates age with the installed version. Both say how old they are.
- Prices in Local Zones differ and are not known to bornage. A volume there gets the price of its Region. China has no prices.
