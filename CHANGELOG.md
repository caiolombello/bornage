# Changelog

## 0.3.0 2026-12-23

- `bornage unused` lists volumes, Elastic IPs, gateways, load balancers, target groups, network interfaces and security groups that nothing uses. It says what it cannot see, and names the types it could not judge
- `trace` starts with the route to the internet: subnet, route table, gateway and public address
- `trace` knows which subnets use the main route table of their VPC
- `trace` and `unused` list up to 20 records per type and count the rest in `by_type`. `trace --type` and `unused TYPE` list all of one type
- Filters take `!=`, `<`, `>`, `<=` and `>=`, with dates such as `not_after<2027-01-31`. An empty value finds what is not set
- Security groups report `egress_group_ids`, the groups named in outbound rules
- A missing or unknown target returns the configured ones
- The MCP server names the Region of each target when a client connects, and has a `bornage_unused` tool
- Eight AWS CLI processes at a time instead of four, which makes a live `trace` about 30% faster
- Downloads are now reproducible down to the archive
- [Agent evaluation](docs/agent-evaluation.md) repeated with 24 questions, over MCP too, and against 0.2.0. The agent skill covers the new commands and tells the agent to stay on its target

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
