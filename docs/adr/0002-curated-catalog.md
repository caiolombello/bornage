# 0002 Derive everything from a curated catalog

- Status: accepted
- Date: 2026-12-22

## Context

An allowlist of command names is not enough. A read such as `lambda list-functions` returns environment variables, which often hold secrets. Validation, SQL columns, IAM policy, MCP schemas and dependency edges also have to agree with each other.

## Options

- **Allow any `describe-*`, `list-*` or `get-*`.** Broad and cheap, but it exposes secrets and cannot validate responses.
- **Generate from the AWS service models.** Broad, but nobody has reviewed each field.
- **Write each operation and field by hand.** Narrow, but reviewed.

## Decision

`internal/catalog` declares each operation with its fields, value types, SQL expressions, references and IAM action. The AWS projection, SQL grammar, response validation, `trace` graph, `policy` output and MCP schemas all come from it. Tests reject commands that are not describe or list, and field names that look sensitive.

## Consequences

- Adding an operation is one entry plus a fixture. It is reviewed as a security change.
- Coverage grows slowly. That is the intent.
- `trace` follows only declared references, so it says what it read and never claims completeness.
- A new AWS value outside its declared type fails that scope instead of passing through.
