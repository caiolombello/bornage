# Changelog

## Unreleased

First version, formerly the `cloudops` prototype.

- Eleven read operations through the AWS CLI, ten of them also through Steampipe SQL
- Filters, field selection and grouped counts
- `trace` for references between resources, in both directions
- `policy` for the least-privilege IAM policy
- MCP server over stdio, with targets fixed at launch
- `doctor --live`, target groups, audit log and shell completion
- Report envelope `baliza/v1` with a published JSON Schema
- Fixed: `query` rejected the output of current Steampipe releases
- Fixed: `elbv2 describe-load-balancers` was refused by the AWS CLI
