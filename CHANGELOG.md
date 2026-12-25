# Changelog

## 0.13.0 2026-12-25

- `bornage verify` works out every answer twice, with [two programs that share no code](docs/adr/0014-two-judges.md). The second is written in [Blood](https://github.com/anomalyco/blood) and runs inside bornage in a WebAssembly sandbox, without files, network or credentials. An answer stands only when both agree. If not, it is `inconclusive` with `judges_disagree` or `judge_failed`
- Nothing else to install. `verify` takes about 0.1 s longer, and the program grows by 3 MB

## 0.12.0 2026-12-24

- `bornage verify no-internet-gateway-path ID...` checks that the internet has [no way into a subnet or VPC](docs/adr/0012-verify.md) through an internet gateway. The answer is `violated` with the path, `satisfied`, or `inconclusive` with the reason, and the reads behind it. The exit code is 0 only when all are satisfied
- `--snapshot` judges a saved state without calling AWS, to check a change before and after
- `bornage policy --verify` prints the six permissions it needs. They are not new
- **Fixed:** with two exclusions from VPC Block Public Access for the same subnet or VPC, `exposed` and `trace` counted only the last one, and could take something open for closed. An exclusion without its resource now makes the answer not known. This affects 0.10.0 and 0.11.0

## 0.11.0 2026-12-23

- **Fixed:** without a config, `bornage doctor` pointed at `bornage target list`, which fails too. It now points at `bornage config init`
- When the config is invalid, every command says what is wrong and where, such as `targets[0].account must be 12 digits, in quotes`, and never repeats a value from the file. When others can write to it, the message names the file
- `bornage config init --profile NAME=PROFILE` writes the config from AWS profiles that you name, with the account and role that AWS returns for each. It writes nothing unless all of them answer, says what each one needs, and never signs in or changes an existing config. Without `--profile` it writes the same starter as before
- `bornage config profiles` lists the AWS profiles on the machine, to choose from
- A session from `aws login` that ended is `session_expired`, and an AWS config that cannot be parsed is `aws_config_invalid`. Both were `adapter_failed`

## 0.10.0 2026-12-23

- **Fixed:** `vulnerable` called an image `none_known` when Amazon Inspector listed nothing for it. Inspector answers the same when it recognized nothing in the image, and for some minutes after a push. Such an image is now `not_verified` with `unconfirmed` as the reason. This affects 0.9.0, for images in Amazon ECR
- `bornage vulnerable -t TARGET` looks through [every image in the Amazon ECR registry](docs/adr/0011-known-vulnerabilities.md) of a target, whether something runs it or not. Name a CVE for all images that have it, with their tags, platform and the version that has the fix
- A vulnerability is found by its other names too, such as GHSA next to CVE
- When you name a CVE, an image with an old or incomplete examination that does not mention it is `not_verified`. Before, it counted as free of it
- `exposed` leaves out what [VPC Block Public Access](docs/adr/0007-exposed.md) keeps closed, for targets and for clusters, and says how much that is. `trace` says when that setting stops the route to the internet
- Four more operations: two for VPC Block Public Access, ECR repositories and ECR images
- The MCP tool `bornage_vulnerable` is also there for targets
- `bornage policy` needs to be applied again: it holds four new actions. `bornage policy --vulnerable` prints three more optional ones, for Amazon Inspector

## 0.9.0 2026-12-23

- `bornage vulnerable` lists the images that run in a cluster with their [known vulnerabilities](docs/adr/0011-known-vulnerabilities.md) and the version that has the fix. It asks the Trivy Operator, then Amazon Inspector or ECR. Name an image for its packages, or a CVE for the images that have it
- `--scan` examines what is left with the Trivy on your machine, and installs nothing in the cluster. It downloads the images, and only runs when you ask for it. It signs in with the profile of the linked target for its own Amazon ECR and for the images of EKS add-ons
- An image that nobody examined is `not_verified` and makes the report `partial`. So is one with an old scan, without anything recognized, or with an operating system that gets no more fixes
- `bornage outdated` lists what EKS warns about before an upgrade, such as APIs in use that the next version removes, and add-ons behind the default for the Kubernetes version
- Three more operations: EKS add-ons, EKS insights and their details. One more kind: `vulnerabilityreports`. Pods report `running_images`, with the digest that runs
- The MCP server has the tools `bornage_vulnerable` for clusters and `bornage_outdated` for targets
- A read no longer counts as failed on a busy machine when its output arrives a moment after the AWS CLI has ended
- `bornage policy` needs to be applied again for `outdated`: it holds five new actions. `bornage policy --kubernetes` needs it if the Trivy Operator runs in the cluster. `bornage policy --vulnerable` prints the two optional ones for ECR

## 0.8.0 2026-12-23

- bornage reads [Kubernetes clusters](docs/adr/0010-kubernetes.md) through `kubectl`, on EKS or not. Add them under `clusters` in the config. It confirms the cluster by the `uid` of its `kube-system` namespace, and never uses the current context
- `bornage kube KIND` lists workloads, pods with their images, nodes, services, ingresses, gateways, network policies, service accounts, roles and bindings. Environment variables, arguments and commands are dropped. Secrets and ConfigMaps cannot be read
- `trace --cluster` follows a workload to its service, load balancer, node, service account and IAM role, and back
- `exposed --cluster` lists what the internet reaches and what someone gets who takes it over, who may do everything, privileged workloads, images without a fixed tag and namespaces without network policies
- `bornage policy --kubernetes` prints a ClusterRole that may only list those kinds
- Classic load balancers are part of `trace`, `unused` and `exposed`. Before, `exposed` listed them as a network interface
- Two more operations: classic load balancers, and EKS Pod Identity associations, which are optional. You do not need to apply `bornage policy` again
- Instances report `eks_cluster_name`, load balancers report `dns_name`
- The MCP server serves clusters with `--cluster` and then has a `bornage_kube` tool. Without clusters nothing changes for a client

## 0.7.0 2026-12-23

- `exposed` shows the IAM role of open instances, functions and load balancer targets, and in `role_access` whether it allows everything. `--since` lists a role that gained or lost that
- `trace` leads from an instance, function, EKS cluster or node group to its role and back
- `unused` lists stopped instances with the price of their volumes and Elastic IPs, stopped databases with the price of their storage, and what AWS Compute Optimizer calls idle
- Two more operations: IAM roles, without the text of any policy, and idle recommendations. Their two permissions are [optional](docs/adr/0009-roles-stopped-and-idle.md): commands work without them and say what is missing. `bornage policy --optional` prints them
- You do not need to apply `bornage policy` again: without `--optional` it prints the same as in 0.6.0
- Instances report `state_changed_at`. Databases report `allocated_storage`, `storage_type` and `db_cluster_identifier`. Functions, EKS clusters and node groups report `role_name`
- New error code `not_enabled` for a service the account has not turned on
- A test checks that the policy completes none of the 93 AWS privilege escalation paths on [Pathfinding.cloud](https://pathfinding.cloud)

## 0.6.0 2026-12-23

- `bornage exposed --save FILE` keeps what it found, and `--since FILE` lists what is new, changed or gone since then
- `exposed` lists what answers behind an open load balancer: instances, functions, addresses and other load balancers. `trace` follows a target group to them too, at the price of one more call for each group
- `bornage expiring` lists certificates close to their end, and Kubernetes, database and Lambda runtime versions whose support ends soon or already ended
- `unused` shows `monthly_usd`, the AWS list price of each resource, and the total. The prices ship with bornage and need no permission. [What they leave out](docs/adr/0008-what-changes-ends-and-costs.md)
- Three more operations: load balancer target health, EKS versions and RDS engine versions. Interfaces report `private_ip_addresses`
- The MCP server has a `bornage_expiring` tool, and `bornage policy --expiring` prints what the command needs
- `bornage policy` needs to be applied again: it holds three new actions

## 0.5.0 2026-12-23

- `bornage exposed` lists what is open to the internet or to every AWS account: buckets, EBS and RDS snapshots, images, instances and other public addresses, databases, load balancers, function URLs, EKS endpoints and security groups. It joins the open rule with the public address and the route, and [names what it could not judge](docs/adr/0007-exposed.md)
- With an IAM Access Analyzer in the account, `exposed` also lists queues, topics, keys, secrets and other resources whose policy AWS found to be public
- Thirteen more operations, among them EBS snapshots, images, the publisher of each instance's image and the S3 public access settings
- Instances report `imds_v1`. Security groups report `world_open_ports` and `world_open_ports_ipv6`. Interfaces report `public_ips`, `ipv6_addresses` and `managed_by`. Databases report `port`
- An EKS endpoint open to `::/0` counts as open to the world
- `bornage snapshot` leaves out operations with a call per bucket, function or database snapshot unless you name them
- The MCP server has a `bornage_exposed` tool, and `bornage policy --exposed` prints what the command needs
- `bornage policy` needs to be applied again: it holds fifteen new actions

## 0.4.0 2026-12-23

- Six more operations: load balancer listeners, ECS clusters and services, EKS clusters and node groups, and S3 buckets of the target's Region. [Some read in steps](docs/adr/0004-read-in-steps.md)
- `trace` follows a certificate to its listener and load balancer, and an ECS service or EKS cluster to its network and target groups. It makes more calls for that: 7.3 seconds instead of 5.0 in a small live account
- `unused` lists certificates that AWS reports as not in use. A load balancer now counts as unused when it has no listener, not when it has no target group
- The `bornage/v1` report format is [frozen](docs/adr/0005-v1-is-frozen.md). A test fails on any change that would break a client
- S3 throttling is reported as `throttled`. New error code `unsupported_tool` for an AWS CLI too old to know an option
- `bornage policy` needs to be applied again: it holds ten new actions
- [How bornage relates to Powerpipe and the Agent Toolkit for AWS](docs/adr/0006-neighbours.md)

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
