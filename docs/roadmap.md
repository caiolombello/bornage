# Roadmap

## Before v1.0

1. **More accounts.** On 2026-12-22 all nineteen operations matched the raw AWS answers in one account, through AWS CLI 2.36.14 and Steampipe 2.6.0 with its AWS plugin 1.38.2. The [sandbox](../sandbox/README.md) added instances, volumes, a load balancer, an Auto Scaling group, databases and 1,010 security groups. A role with only the policy from `bornage policy` could read everything. Throttling and lists longer than 10,000 items were checked with the real AWS CLI against a [fake AWS on the same machine](../scripts/cli_check.py), on Linux and macOS. Still open: a live account read from macOS, Regions outside the default partition and use by someone other than the author.
2. **Freeze the v1 envelope** after that.

## Next

- S3, ECS and EKS. They need a second call per item or are not regional, which the catalog cannot express yet. Load balancer listeners have the same problem, so certificates are not part of `trace`.
- One credential session per run through the AWS SDK, to make `trace` faster. See [ADR 0001](adr/0001-use-cli-adapters.md).
- Evaluate Powerpipe controls as an input, and the AWS Agent Toolkit as a neighbour.

Not planned: commands that change AWS, a way to read every account at once, and compliance rules.

## Known limits

- Reads stop at 10,000 items per operation and cannot be resumed.
- Filters on the AWS CLI path run after the read. They reduce output, not API calls.
- An early target can use the whole record budget. Later targets still show their counts.
- CloudWatch covers metric alarms only, not composite or log alarms.
- `trace` works inside one account and Region. A subnet that uses the main route table of its VPC has no edge to it, because AWS does not report one.
- `diff` cannot match rows whose name was withheld.
- Windows is not supported. Cancellation relies on Unix process groups.
