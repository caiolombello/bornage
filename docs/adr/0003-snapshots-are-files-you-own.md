# 0003 Snapshots are files you own

- Status: accepted
- Date: 2026-12-22

## Context

Comparing two moments of an account needs the first moment to be kept somewhere. An inventory names accounts, networks and databases. ADR 0001 rejected a store because someone would have to protect and expire it.

## Options

- **A managed store in the home directory, with expiry and encryption.** Convenient, but it collects inventory that nobody looks at. A key kept next to the data protects against nothing, and a key in a keyring breaks on servers and in CI.
- **A database.** Allows history and queries. Same problems, and more to operate.
- **One file per snapshot, at a path the operator gives.** Nothing accumulates by itself.

## Decision

`bornage snapshot FILE` writes one target to one file. bornage keeps no list of snapshots and never deletes one.

- **Where.** Only where you say. The file is created with mode 0600 and an existing file is never overwritten.
- **How long.** You decide, as with any file. `diff` prints when each side was read.
- **Encryption.** bornage has none. `-` writes to standard output and reads from standard input, so a tool such as `age` can be part of the pipe and the plain text never reaches the disk.
- **Contents.** Catalog fields only, already validated. Never a raw AWS response.

A snapshot is validated again when it is read, field by field, because a file can be edited and its values end up in a terminal or a model.

`diff` says added or removed only when both lists are complete. After a failed read it reports the failure, and after a truncated one it reports changed fields only.

## Consequences

- The MCP server offers neither command. Writing files and opening paths chosen by a model would widen what it can do.
- Rows whose name was withheld cannot be matched, so `diff` marks that operation as `not_compared`.
- Two fields that change by themselves are ignored: free addresses in a subnet and the time an alarm changed state.
- A schedule, retention or history needs a tool around bornage.
