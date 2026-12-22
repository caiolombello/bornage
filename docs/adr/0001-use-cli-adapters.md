# 0001 Use local CLI adapters

- Status: accepted
- Date: 2026-12-22

## Context

Operators already have AWS profiles, SSO sessions and sometimes Steampipe. bornage should use them without collecting credentials, running a service or storing inventory.

## Options

| Option | For | Against |
| --- | --- | --- |
| AWS CLI and Steampipe as separate processes | Reuses sessions, credential helpers and SQL. Easy to fake in tests. Nothing to bundle | Start-up cost, output formats that can drift, coarse error detail |
| Steampipe SQLite extension, or export to SQLite or DuckDB | Local joins and snapshots | Sensitive files to protect and expire. Stale data. Extra packaging and license review |
| AWS SDK for Go | Typed responses, one credential session per run, precise errors | Reimplements credential edge cases. No SQL |

## Decision

Run the installed CLIs with fixed argument lists and a minimal environment. The AWS CLI applies a JMESPath projection, so dropped fields never reach bornage. It also handles retries, with three attempts in total. bornage adds no retry loop of its own.

## Consequences

- Output formats are an external contract. The first version accepted only the bare JSON array shown in the Steampipe documentation, while release 2.6 wraps rows in an object. Both are accepted now, and `scripts/check_upstream.py` checks AWS shapes and Steampipe columns in CI.
- Identity checks and reads are separate processes. Moving to the SDK would close that gap. Revisit this if it matters more than reusing the CLI.
- Persistent snapshots stay out until repeated offline joins justify keeping sensitive files.

## Provenance

[awsrun](https://github.com/fidelity/awsrun) and [Calibre](https://github.com/lesis-lat/calibre) informed the use case. No code, rules or assets were taken from them. The Steampipe AWS plugin is Apache-2.0. It is a separate installation and is not redistributed.
