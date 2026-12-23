# Changelog

## 0.2.0 2026-12-22

- Eight more operations: route tables, internet gateways, NAT gateways, Elastic IPs, VPC endpoints, target groups, RDS clusters and ACM certificates with their expiry date
- `trace` connects load balancers, target groups and Auto Scaling groups, and follows the path from a subnet's route table to its public IP
- `snapshot` saves one target to a file, and `diff` shows what changed between two files or since one
- Reads stop at 10,000 items instead of 1,000, with larger pages
- An unknown field or filter value lists the valid ones, and `ops SERVICE` lists one service
- `trace` reports `reads`, and lists in `sources` only the reads that failed or stopped early
- Every operation compared with live AWS answers through the AWS CLI and Steampipe 2.6.0
- [Agent evaluation](docs/agent-evaluation.md) against the plain AWS CLI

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
