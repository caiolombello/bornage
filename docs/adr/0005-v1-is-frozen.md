# 0005 The v1 report format is frozen

- Status: accepted
- Date: 2026-12-23

## Context

Scripts and agents parse the report. Until now its schema could still change in any release.

## Decision

From 0.4.0 on, a client that reads `bornage/v1` keeps working with every later release that writes `bornage/v1`.

| Change | Allowed in v1 |
| --- | --- |
| New optional property | Yes. Clients must ignore what they do not know |
| Optional property becomes always present | Yes |
| New error `code`, operation or record field | Yes. The schema leaves them open |
| Property removed, renamed or no longer guaranteed | No, needs v2 |
| New type, pattern or value of an existing property, such as a new entry in `truncated` | No, needs v2 |

`schema/testdata/report.v1.frozen.json` is the schema as frozen. A test compares the published schema with it and fails on anything from the lower half of the table. Do not edit the frozen copy to make the test pass.

## Not covered

- Record fields. They come from the catalog. The changelog names any that change.
- The table format, the text of hints and notes, and the snapshot file.
- The version of bornage itself. It stays below 1.0 until the open tests in the [roadmap](../roadmap.md) are done.
