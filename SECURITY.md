# Security model

bornage reads infrastructure metadata for people and for agents that may be manipulated. It assumes the caller can be wrong or hostile, that adapter output is untrusted, and that the operator's machine and configuration are trusted.

## What you must provide

- **A dedicated read-only IAM role.** This is the main control. `bornage policy` prints the actions the catalog needs, limited to your Regions. It leaves out three that are optional: with `--optional` the role can read every IAM policy in the account, without a limit on the Region, because IAM has none. Most of the actions support no resource-level restriction, and the rest must cover every bucket and snapshot. It also denies `kms:Decrypt`, because Lambda otherwise returns decrypted environment variables to anyone who may list functions. The Steampipe plugin may need more. Review that separately.
- **A reader for each cluster.** `bornage policy --kubernetes` prints a ClusterRole that may list 20 kinds. Kubernetes cannot hide part of an object, so this user can see environment variables in pods and jobs. bornage drops them, but whoever holds the credentials can read them. Do not point bornage at an administrator context.
- **A trusted host.** bornage trusts `HOME`, `PATH`, the adapters, the AWS config with its credential helpers, and its own config file.
- **Isolation from the agent.** An agent with a general shell can run `aws` directly or edit the config, and where there is no config it can write one with `bornage config init`. If you rely on bornage as a boundary, give the agent the MCP server or a tool allowlist, and keep the config, the audit log and `PATH` out of its reach.

## What bornage enforces

| Risk | Control |
| --- | --- |
| Changing AWS or reading secrets | A fixed [catalog](internal/catalog/catalog.go) of describe and list operations, five that read whether something is public, and two optional ones for IAM roles and idle resources, and five for what ECR and Amazon Inspector know about images. In a cluster only `kubectl get --raw` with one of 20 fixed list paths. Secrets, ConfigMaps, logs and `exec` have none. Unknown operations stop before any process starts |
| Reading the wrong account | Explicit targets only. On the AWS CLI path, STS must return the configured account and role before anything else is read. A cluster must have the configured `uid` on its `kube-system` namespace. The current context of kubectl is never used |
| Flag, shell or SQL injection | Fixed argument lists and no shell. Where one AWS answer feeds the next call, each value must match an ARN or name pattern. SQL is parsed into catalog fields and typed values, then written again. No caller text is forwarded |
| Leaking fields | Only declared fields are requested, and each value is validated. Environment variables, user data, ECS task definitions, the text of IAM policies, descriptions, database user names and tags other than `Name` are never requested as output. AWS still sends full responses to the AWS CLI process, which drops these fields before bornage reads them. kubectl cannot do that: whole objects reach the memory of bornage, which keeps only declared fields. Environment variables, arguments, commands, volume sources, user names in bindings and other annotations are dropped there |
| Leaking diagnostics | Adapter stderr is held in memory to choose an error code, then discarded. Usage errors never repeat your input |
| A scan that reaches further than asked | Trivy only starts with `--scan` or `scan: true`, with fixed arguments and an image name that matches a pattern. It gets the AWS profile of the linked target only for images in the Amazon ECR of that account and Region and in the registry where AWS keeps the add-ons of EKS for that Region, and an empty AWS configuration otherwise. It starts in `/`, so it reads no settings or ignore files of yours. Versions before 0.72 are refused |
| Injection through labels | Names outside a plain alphabet become `[withheld]` |
| Resource exhaustion | 10,000 items per read, 100 calls per step of a read, 32 MiB per process, 16 targets, 8 processes, a deadline, and record and byte budgets. Cancelling kills the whole process group |
| Inherited credentials or endpoints | Adapters start with a short, fixed environment. Access keys, proxies, custom config paths and endpoint overrides are not passed on |
| Tampered scope | A config writable by group or others is refused |
| A scope nobody chose | With `--profile`, `config init` takes only profiles named one by one, 16 at most, and never changes an existing config. It writes the account and role that STS returns, for the operator to check. Both `config` commands read no target and leave no line in the audit log. The MCP server has neither |
| Edited snapshots and findings | `diff`, `verify --snapshot` and `exposed --since` validate every value in a file as strictly as an adapter reply. Files are created with mode 0600 and never overwritten |
| A second judge from a young compiler | The part of `verify` written in Blood is a WebAssembly module that imports nothing. It runs in memory of its own, with 512 MB and 30 seconds, and gets only the six reads that it judges. It can turn a verdict into `inconclusive` and never the other way. CI and the release build it again from source and compare every byte |
| Unrecorded use | With `audit_log` set, bornage does not run if the log cannot be opened. Entries hold scope, operation, counts and error codes. They hold no records and no filter values |

The MCP server applies the same rules. It serves only the targets and clusters chosen at launch, runs one call at a time, cannot write or open files, and does not reveal profile, role or connection names.

## What it does not solve

- **Steampipe resolves its own credentials.** For `query`, the configured role is not verified. Returned rows must match the account and Region, but a wrong connection that returns no rows looks like an empty account. Bind each connection to one profile and one Region, and avoid aggregators.
- **Bucket answers name no account.** AWS does not say who owns a listed bucket, and the same goes for bucket settings and database snapshot sharing. The identity check before the read is what ties them to the target.
- **Labels can still persuade.** A plain sentence in a `Name` tag passes validation. Clients must treat names as data.
- **Time of check.** The profile could change between the identity check and the read. Do not edit profiles during a run.
- **The audit log is a local file.** The user who runs bornage can alter it. Forward it if you need evidence.
- **`trace` and `unused` see references, not every dependency.** They follow only the catalog's fields, inside one account and Region. Launch templates are not read, for example. Do not treat an empty `trace` or an entry in `unused` as permission to delete.
- **`exposed` is not a security audit.** It reads configuration and sends nothing to the resources. It does not check network ACLs, firewalls, object permissions, CloudFront or API Gateway. About IAM it only says whether a role allows everything: `not_full` does not mean harmless. An empty list means nothing was found in the types it could judge, and `not_checked` names the others.
- **`verify` proves a statement about its model, not about AWS.** `satisfied` for `no-internet-gateway-path` says that no route leads to an internet gateway that lets the internet in. Load balancers, peering, transit gateways, VPN and the other ways that the report names are not looked at. The reads are not one instant. A snapshot is as true as the file: whoever can edit it decides the verdict. Two programs work out every verdict, but from the same rules.
- **`exposed --cluster` reads what Kubernetes was told, not what it enforces.** It does not check admission controllers, whether the network plugin applies network policies, the policies that Cilium or Calico add, firewalls outside AWS, or ports that a pod opens directly on its node. `cluster_access: not_full` can still mean the right to create pods.
- **A kubeconfig can start programs.** kubectl runs the credential plugin named in it, often `aws eks get-token`. bornage chooses the file and the context, not what they contain.
- **`vulnerable` repeats what a scanner knows.** `none_known` means nothing is known today, not that an image is safe. Whoever can write `VulnerabilityReport` objects in the cluster decides what they say. Findings that a suppression rule in Amazon Inspector hides are not shown.
- **`--scan` leaves the machine.** Trivy contacts the registry of each image and the hosts of its database, mostly `mirror.gcr.io` and `ghcr.io`. A registry learns that you asked for an image. Trivy reads the sign-in that `docker login` or `podman login` left, and unpacks images made by others, so keep it current. If `~/.docker/config.json` names a credential helper, Trivy starts it. An agent with the MCP server can start a scan of the images that already run in the clusters you serve, and of those in the Amazon ECR registry of the targets you serve, and of no others. Leave Trivy out of its `PATH` to rule that out.
- **Optional reads are tried every time.** Without the permission, `trace` and `exposed` leave a denied `GetAccountAuthorizationDetails` in CloudTrail, `unused` a denied `GetIdleRecommendations`, and `trace` and `exposed` of a linked cluster a denied `ListPodIdentityAssociations`. Tell whoever watches those events.
- **A route is not reachability.** `to_internet` shows where the IPv4 default route leads. Security groups, network ACLs and firewalls are not evaluated.
- **Shared resources.** Subnets, VPCs, security groups and interfaces may belong to another account through resource sharing. Their `owner_id` is available but not enforced.
- **End dates and prices can be old.** Lambda dates and list prices ship with bornage and name their day. Update bornage to renew them.
- **Reports, snapshots and saved findings are sensitive.** bornage does not encrypt or expire them. Account IDs, resource IDs and names appear by design. Decide where they may go.

Behind a corporate proxy or a custom CA the adapters may fail, because those variables are not forwarded.

## Supply chain

Releases are built by a [workflow](.github/workflows/release.yml) with pinned actions, checksums, SBOMs and build attestations. [Third-party notices](THIRD_PARTY_NOTICES.txt) cover the linked modules. The AWS CLI, Steampipe, kubectl and Trivy are not bundled.

## Reporting a vulnerability

[Report it privately](https://github.com/caiolombello/bornage/security/advisories/new) on GitHub. Reproduce with `scripts/offline.sh`. Never send real configuration, credentials or inventory.
