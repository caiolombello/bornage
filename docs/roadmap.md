# Roadmap

## Before v0.1

1. **Run against a real sandbox account.** Nothing here has touched AWS. Cover SSO expiry, account and role mismatch, throttling, pagination past 1000 items and an empty account. Record the AWS CLI and Steampipe versions used.
2. **Clear the name.** No conflicting tool was found on 2026-12-22 in Homebrew, npm, PyPI, crates.io or GitHub search. No trademark search has been done. Check INPI, USPTO and EUIPO first.
3. **Publish the repository.** Enable private vulnerability reporting and create a `release` environment with a required reviewer. Run CI on macOS, which has only been cross-compiled so far.
4. **Freeze the v1 envelope** once the sandbox run confirms it.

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
