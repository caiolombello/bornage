<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-on-dark.svg">
  <img src="assets/wordmark.svg" width="260" alt="bornage">
</picture>

**Read AWS inside the limits you set.**

bornage is a read-only inventory CLI and MCP server for AWS and the Kubernetes clusters in it, for people and for terminal agents such as Claude Code, Codex and Kiro. You name the accounts and clusters it may read. Every answer states which account and Region it covers, how much was read and what was left out.

*Bornage* is French for marking the limits of a piece of land.

> **Status: early.** Every operation has been compared with real AWS answers in one account. See [what is left before v1.0](docs/roadmap.md).

```console
$ bornage trace -t lab-east sg-26709591c03e9cd19
▌ lab-east  111111111111  us-east-1
DIRECTION       DEPTH   TYPE                ID                      VIA                  FROM
references      1       security_group      sg-522a3c344bb7d9096    ingress_group_ids    sg-26709591c03e9cd19
references      1       vpc                 vpc-2eaab44b18419b310   vpc_id               sg-26709591c03e9cd19
references      2       security_group      sg-f03d99596b18ed119    ingress_group_ids    sg-522a3c344bb7d9096
referenced_by   1       db_cluster          ledger                  security_group_ids   sg-26709591c03e9cd19
referenced_by   1       db_instance         ledger-1                security_group_ids   sg-26709591c03e9cd19
referenced_by   1       db_instance         ledger-2                security_group_ids   sg-26709591c03e9cd19
referenced_by   1       db_instance         orders                  security_group_ids   sg-26709591c03e9cd19
referenced_by   1       db_instance         reporting               security_group_ids   sg-26709591c03e9cd19
referenced_by   1       network_interface   eni-307aa08745350c86b   security_group_ids   sg-26709591c03e9cd19
  9 returned, 9 matched, 363 observed
```

## Try it without an AWS account

You need Go 1.26 on macOS or Linux.

```sh
scripts/offline.sh
```

The script builds bornage and four fake adapters, then runs them with an empty environment and a temporary home. Nothing can reach AWS. Pass a command to run your own, for example `scripts/offline.sh ops`.

## Install

With [Homebrew](https://brew.sh), on macOS or Linux:

```sh
brew install caiolombello/tap/bornage
```

With Go 1.26:

```sh
go install github.com/caiolombello/bornage/cmd/bornage@latest
```

Or download an archive for Linux or macOS from the [releases](https://github.com/caiolombello/bornage/releases) and check where it was built:

```sh
gh attestation verify bornage_*.tar.gz --repo caiolombello/bornage
```

The macOS binaries are not notarized, so macOS may block one downloaded with a browser. Homebrew and `go install` build from source, which avoids that.

## Set up a real account

You need the [AWS CLI v2](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) and a named profile that assumes a role. IAM users and root are refused. [Steampipe](https://steampipe.io) with its [AWS plugin](https://hub.steampipe.io/plugins/turbot/aws) is only needed for SQL.

1. [Install bornage](#install)
2. Create a role for bornage. `bornage policy` prints the least-privilege policy. With `--optional` it also allows three reads that [commands can do without](docs/adr/0009-roles-stopped-and-idle.md): what IAM roles allow, what AWS Compute Optimizer calls idle, and which roles EKS Pod Identity gives out.
3. Sign in with your usual command, such as `aws sso login`. bornage never signs in for you.
4. Choose the profiles bornage may read. `bornage config profiles` lists those on your machine.

   ```sh
   bornage config init --profile sandbox --profile prod=company-production
   ```

   This asks AWS for the account and role behind each profile and writes `~/.config/bornage/config.json`. `prod` is the name you give to that target. Add `--region` for profiles without a Region. If one profile does not answer, nothing is written and the report says what each one needs. An existing config is never changed.
5. Read the accounts and roles it prints. They should be the ones you mean, with the role from step 2.
6. Run `bornage doctor --live -t NAME` to confirm the account and role.

You can also write the file by hand. `bornage config init` without a profile writes one to fill in, like [config.example.json](config.example.json).

Each target binds one name to one account, Region and role.

| Key | Meaning |
| --- | --- |
| `name` | What you type after `--target` |
| `profile` | AWS CLI profile to use |
| `account` | Expected account ID. A profile that resolves elsewhere is refused |
| `region` | One Region. Add another target for another Region |
| `role` | Expected role name, without its path. For SSO use the full `AWSReservedSSO_NAME_SUFFIX`, as shown by `aws sts get-caller-identity` |
| `connection` | Optional Steampipe connection name, required for `query` |

Three optional top-level keys: `clusters` is [explained below](#read-a-kubernetes-cluster), `groups` names lists of targets for `--group`, and `audit_log` is an absolute path that receives one JSON line per run. There is no default target and no wildcard. The file must not be writable by group or others. When something is wrong with it, `bornage doctor` says what and where.

## Read a Kubernetes cluster

bornage reads any cluster through [kubectl](https://kubernetes.io/docs/tasks/tools/), on EKS or not. Add it to the config:

```json
"clusters": [
  {
    "name": "platform",
    "context": "arn:aws:eks:us-east-1:111111111111:cluster/platform",
    "uid": "0f0e0d0c-0b0a-4908-8706-050403020100",
    "target": "lab-east",
    "eks_cluster": "platform"
  }
]
```

| Key | Meaning |
| --- | --- |
| `name` | What you type after `--cluster` |
| `context` | Context in the kubeconfig. The current context is never used |
| `uid` | From `kubectl --context CONTEXT get namespace kube-system -o jsonpath='{.metadata.uid}'`. A context that leads to another cluster is refused |
| `kubeconfig` | Optional absolute path, `~/.kube/config` by default |
| `target` | Optional target the cluster runs in. Links load balancers, nodes and IAM roles |
| `eks_cluster` | Optional name of the cluster in EKS. Adds the roles from EKS Pod Identity |

Give bornage its own user. `bornage policy --kubernetes` prints a ClusterRole that may list 20 kinds and nothing else. It does not include Secrets or ConfigMaps. An administrator applies it once and gives it to a group:

```sh
bornage policy --kubernetes | kubectl --context ADMIN_CONTEXT apply -f -
kubectl --context ADMIN_CONTEXT create clusterrolebinding bornage-read-only \
  --clusterrole bornage-read-only --group bornage-readers
```

In EKS an [access entry](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html) puts an IAM role into that group. The role of the target will do:

```sh
aws eks create-access-entry --cluster-name platform --kubernetes-groups bornage-readers \
  --principal-arn arn:aws:iam::111111111111:role/BornageReadOnly --profile ADMIN_PROFILE --region us-east-1
aws eks update-kubeconfig --name platform --profile lab --region us-east-1
```

Keep `--profile` in the last command. It writes the profile into the kubeconfig, and bornage does not pass `AWS_PROFILE` on. Then check with `bornage doctor --live -c platform`.

```sh
# Which images run, and how often
bornage kube -c platform pods --count-by images

# From a workload to its load balancer and its IAM role
bornage trace -c platform deployment/shop/web

# What the internet reaches, what someone gets there, and what is dangerous inside
bornage exposed -c platform

# Which images have known vulnerabilities, and which version has the fix
bornage vulnerable -c platform
bornage vulnerable -c platform nginx:1.29
bornage vulnerable -c platform CVE-2025-30204
```

`cluster_access` tells what a service account may do in the cluster. [What the values mean, and how the two sides are joined](docs/adr/0010-kubernetes.md).

### Known vulnerabilities

With a cluster, `vulnerable` is about the images that run there. With a target, it is about every image in the Amazon ECR registry of that account and Region:

```sh
# Every image in the registry, the worst first
bornage vulnerable -t lab-east

# Which of them have this CVE, with their tags and the version that has the fix
bornage vulnerable -t lab-east CVE-2025-30204
```

It uses what is already there: the reports of the [Trivy Operator](https://github.com/aquasecurity/trivy-operator) in the cluster, and Amazon Inspector or basic scanning for images in the Amazon ECR of the linked target. `bornage policy --vulnerable` prints the permissions for ECR and Inspector.

With neither, or for what they did not cover, add `--scan`. It runs the [Trivy](https://trivy.dev) on your machine, 0.72 or later, and installs nothing in the cluster:

```sh
bornage vulnerable -c platform --scan
bornage vulnerable -t lab-east shop/web:3.1.0 --scan
```

It downloads the images from their registries, and a database once a day, one to two gigabytes on disk. It takes up to five minutes. Run it again to go on, because Trivy remembers what it examined. For private registries, sign in first with `docker login`, or `podman login` on Linux. For Amazon ECR in the account and Region of the linked target, and for the images of EKS itself, its role needs [AmazonEC2ContainerRegistryPullOnly](https://docs.aws.amazon.com/AmazonECR/latest/userguide/security-iam-awsmanpol.html), which `bornage policy` never includes.

| `status` | Meaning |
| --- | --- |
| `vulnerable` | Known vulnerabilities, counted by severity. `fixable` counts the critical and high ones with a fix |
| `none_known` | A recent, complete examination found nothing. An empty answer of Amazon Inspector is not enough, because it looks the same when Inspector recognized nothing |
| `not_verified` | Nobody examined it, or the answer proves nothing. `why` tells the reason. It is not good news |

[How the three sources are used, and what counts as proof](docs/adr/0011-known-vulnerabilities.md).

## Commands

| Command | Purpose |
| --- | --- |
| `bornage aws SERVICE OPERATION` | Read one [catalog](internal/catalog/catalog.go) operation through the AWS CLI |
| `bornage query SQL` | Read through Steampipe with a small SELECT grammar |
| `bornage kube KIND` | List one [kind](internal/catalog/kube.go) of object in a Kubernetes cluster through kubectl |
| `bornage trace ID` | Follow references from one resource, in both directions, and its route to the internet. `--cluster` starts in a cluster |
| `bornage unused [TYPE]...` | List volumes, addresses, gateways, load balancers, certificates and security groups that nothing uses, stopped instances and databases, and idle resources, with their monthly price |
| `bornage exposed [TYPE]...` | List what is open to the internet or to every AWS account: buckets, snapshots, images, instances, databases, load balancers, function URLs, EKS endpoints and security groups. Shows what the role of an instance or function allows. `--since` lists what changed, `--cluster` judges a cluster |
| `bornage expiring [TYPE]...` | List certificates close to their end, and Kubernetes, database and Lambda runtime versions whose support ends soon or already ended |
| `bornage outdated [TYPE]...` | List what EKS warns about before an upgrade, and add-ons behind the default for the Kubernetes version |
| `bornage vulnerable [IMAGE\|CVE]` | List the images that run in a cluster, or that Amazon ECR keeps, with their known vulnerabilities and fixes. `--scan` examines what nothing else did |
| `bornage verify INVARIANT ID...` | Check a statement about subnets or VPCs, live or in a snapshot: `violated` with the path, `satisfied` or `inconclusive`. Exit code 0 only if all are satisfied |
| `bornage snapshot FILE` | Save the inventory of one target to a file |
| `bornage diff BEFORE [AFTER]` | Compare two snapshots, or one with the account now |
| `bornage ops` | List operations, and the fields of one |
| `bornage target list` | List configured targets and clusters |
| `bornage doctor` | Check config and adapters. `--live` also checks identity |
| `bornage policy` | Print the IAM policy for the catalog, some operations, `trace` and `unused`, `exposed`, `expiring`, `outdated`, `vulnerable` or `verify`. `--optional` adds three reads. `--kubernetes` prints a ClusterRole |
| `bornage mcp` | Serve the selected targets and clusters to an MCP client over stdio |
| `bornage schema` | Print the JSON Schema of reports |
| `bornage config profiles` | List the AWS profiles on this machine, to choose from |
| `bornage config init` | Write a config from the profiles you name with `--profile`, or a starter to edit |
| `bornage completion SHELL` | Print shell completion, including target names |

```sh
# Count before you list
bornage aws -g sandbox ec2 describe-instances --count-by instance_state

# Filter and choose fields
bornage aws -t lab-east rds describe-db-instances -w publicly_accessible=true --fields engine,multi_az

# Filter by what is not there, and by date. Keep the quotes
bornage aws -t lab-east ec2 describe-volumes -w 'state!=in-use' -w 'create_time<2026-01-01'
bornage aws -t lab-east acm list-certificates -w 'not_after<=2027-01-31'

# What nothing uses, and its price
bornage unused -g sandbox

# What anyone can reach or copy
bornage exposed -g sandbox

# What became public since Monday
bornage exposed -t lab-east --save monday.json
bornage exposed -t lab-east --since monday.json

# What stops being supported in the next six months
bornage expiring -g sandbox --within 180

# What EKS warns about before an upgrade
bornage outdated -g sandbox

# Instances that still accept IMDSv1, and images from a publisher AWS does not name
bornage aws -t lab-east ec2 describe-instances -w imds_v1=true
bornage aws -t lab-east ec2 describe-instance-image-metadata -w image_public=true -w image_owner_alias=

# SQL, rewritten with the target's connection, account and Region
bornage query -t lab-east "select volume_id, size from aws_ebs_volume where state = 'available' limit 20"

# What changed since yesterday
bornage snapshot -t lab-east yesterday.json
bornage diff yesterday.json -t lab-east

# Does no subnet of this VPC have a way in through an internet gateway?
bornage verify no-internet-gateway-path vpc-0123456789abcdef0 -t lab-east

# The same question about a saved state, without calling AWS
bornage verify no-internet-gateway-path vpc-0123456789abcdef0 --snapshot yesterday.json
```

Filters take `=`, `!=`, `<`, `>`, `<=` and `>=`. On a list, `=` means that it contains the value. An empty value means not set, so `'instance_id='` finds what has no instance. `!=` is the exact opposite of `=`, which includes rows without a value. A date stands for that whole day in UTC. Without quotes the shell reads `<` and `>` as redirection.

`unused` judges only what bornage reads. It does not see launch templates, other accounts or other Regions, and it lists a type under `not_checked` when a read it needs did not finish. Check before you delete.

`monthly_usd` is the AWS list price of the resource alone, without IOPS, throughput, traffic, discounts or tax. For a stopped instance it covers the volumes and Elastic IPs, for a stopped database the storage. For `idle` it is the estimate of AWS Compute Optimizer, which the total leaves out. The prices ship with bornage, and the report says from which day. [What they leave out](docs/adr/0008-what-changes-ends-and-costs.md).

`exposed` describes configuration, which can be intended. It is not a compliance scan: for severities and standards use [Prowler or Powerpipe](docs/adr/0007-exposed.md). A type under `not_checked` is unknown, not safe. Queues, topics, keys and other policies are covered when the account has an [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-getting-started.html) in that Region.

`role_access` tells what someone gets who takes over an open instance or function. `full` allows every action on every resource. `not_full` can still be a lot, and empty means not known. [How it is decided](docs/adr/0009-roles-stopped-and-idle.md).

`verify` gives one `status` for each subnet or VPC that you name:

| `status` | Meaning |
| --- | --- |
| `violated` | Every hop of the way in was observed. `path` lists them |
| `satisfied` | Every fact the answer rests on was observed, and no route leads to an open internet gateway |
| `inconclusive` | Something was not seen or is outside the model. `because` names it. It is not good news |

`evidence` names the reads behind the answer. Satisfied does not mean private: a load balancer, a peering, a transit gateway or a VPN can still lead there. [What the model covers](docs/adr/0012-verify.md).

Every answer is worked out twice, by two programs that share no code: one in Go, and one in [Blood](https://github.com/anomalyco/blood) that runs in a sandbox and reaches nothing. When they differ, the status is `inconclusive` with `judges_disagree`, and that is a bug to [report](https://github.com/caiolombello/bornage/issues). [How that works](docs/adr/0014-two-judges.md).

A snapshot, like the file from `exposed --save`, is a plain file with mode 0600. bornage keeps no copy, no history and no key. [Why, and how to encrypt it](docs/adr/0003-snapshots-are-files-you-own.md).

## Use it from an agent

Over MCP, with targets and budgets fixed by you at launch:

```json
{
  "mcpServers": {
    "bornage": {
      "command": "bornage",
      "args": ["mcp", "--target", "lab-east", "--bytes", "16384"]
    }
  }
}
```

A client can narrow the targets but never add one. Repeat `--cluster` for the clusters it may read. For agents that run shell commands, copy [skills/bornage](skills/bornage/SKILL.md) into the agent's skills directory.

## Read a report

The format is a table on a terminal and compact JSON elsewhere. Choose with `--format table|compact|json|jsonl`. The [JSON Schema](schema/report.v1.json) defines the envelope, which [stays compatible](docs/adr/0005-v1-is-frozen.md).

- `observed`, `matched` and `returned` count rows read, rows left after filters and records shown.
- `truncated` names the limit that cut a result: `source` (10,000 items per read), `records` (`--limit`, or 20 per type in `trace`, `unused`, `exposed`, `expiring` and `outdated`) or `bytes` (`--bytes`).
- `by_type` counts every match in a long `trace`, `unused`, `exposed` or `expiring` report. Name a type to list all of it.
- `partial` is true when anything failed or was cut.
- `error` belongs to one scope and has a stable `code`, a `hint` and `retryable`. Other scopes still answer.
- `freshness` is `live`, `may_be_cached` for Steampipe, or `local`.

Exit codes: `0` success, including truncated results. `1` a scope, source or check failed, with the report on stdout. For `verify` also any status other than `satisfied`. `2` usage or configuration error, with a message on stderr and nothing on stdout.

Record and byte limits reduce what you receive. They do not reduce what AWS is asked for.

## Learn more

- [Security model](SECURITY.md)
- [Does it help an agent? Measured, including where it does not](docs/agent-evaluation.md)
- [Measured output size and time](docs/benchmark.md)
- [Roadmap and known limits](docs/roadmap.md)
- Decisions: [CLI adapters](docs/adr/0001-use-cli-adapters.md), [curated catalog](docs/adr/0002-curated-catalog.md), [snapshots](docs/adr/0003-snapshots-are-files-you-own.md), [reads in steps](docs/adr/0004-read-in-steps.md), [frozen v1 format](docs/adr/0005-v1-is-frozen.md), [Powerpipe and the AWS Agent Toolkit](docs/adr/0006-neighbours.md), [what `exposed` covers](docs/adr/0007-exposed.md), [changes, end dates and prices](docs/adr/0008-what-changes-ends-and-costs.md), [roles and idle resources](docs/adr/0009-roles-stopped-and-idle.md), [Kubernetes](docs/adr/0010-kubernetes.md), [known vulnerabilities](docs/adr/0011-known-vulnerabilities.md), [`verify`](docs/adr/0012-verify.md), [Blood, tried out](docs/adr/0013-blood.md), [two judges](docs/adr/0014-two-judges.md)
- [Contributing](CONTRIBUTING.md) and [brand](docs/brand.md)

[Apache-2.0](LICENSE). Not affiliated with Amazon Web Services, Aqua Security, Turbot or the Cloud Native Computing Foundation.
