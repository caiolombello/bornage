# Changelog

## 0.1.0 2026-12-22

First release.

- Eleven read operations through the AWS CLI, ten of them also through Steampipe SQL
- Filters, field selection and grouped counts
- `trace` for references between resources, in both directions
- `policy` for the least-privilege IAM policy, which also hides Lambda environment variables
- MCP server over stdio, with targets fixed at launch
- `doctor --live`, target groups, audit log and shell completion
- Report envelope `bornage/v1` with a published JSON Schema

Known gaps:

- Steampipe SQL has only been tested against synthetic data
- Live reads of instances, volumes, load balancers, Auto Scaling groups and databases have only returned empty answers, because the test account had none
- The report envelope may still change before 1.0
