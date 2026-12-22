# Roadmap

## Before v0.1

1. **Finish the live validation.** On 2026-12-22 all eleven operations, `trace` and the MCP server ran against one small account with AWS CLI 2.36.14. The operations were compared with the raw AWS responses in two Regions and matched, and an expired SSO session, a wrong role and a wrong account were refused. A role with only the policy from `bornage policy` could run every operation and `trace`, was refused in another Region and could not read Lambda environment variables. Still open:
   - Instances, volumes, load balancers, Auto Scaling groups and databases. The account had none, so only their empty answers were seen.
   - Steampipe, throttling and accounts with more than 1000 items.
2. **Settle the name** before the first release.
3. **Publish the repository.** Enable private vulnerability reporting, protect `main`, publish `site/` and create a `release` environment with a required reviewer before the first tag.
4. **Freeze the v1 envelope** once the live validation is complete.

## Next

- S3, ECS and EKS. They need a second call per item or are not regional, which the catalog cannot express yet.
- A Homebrew cask, after the first release.
- Saved snapshots and `diff` between two runs, with expiry and encryption decided first.
- One credential session per run through the AWS SDK. See [ADR 0001](adr/0001-use-cli-adapters.md).
- Evaluate Powerpipe controls as an input, and the AWS Agent Toolkit as a neighbour.

## Known limits

- Reads stop at 1000 items per operation and cannot be resumed.
- Filters on the AWS CLI path run after the read. They reduce output, not API calls.
- An early target can use the whole record budget. Later targets still show their counts.
- CloudWatch covers metric alarms only, not composite or log alarms.
- `trace` works inside one account and Region.
- Windows is not supported. Cancellation relies on Unix process groups.
