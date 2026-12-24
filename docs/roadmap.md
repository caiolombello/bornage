# Roadmap

## Where this goes

bornage answers questions about infrastructure for people and for agents, from facts that it can show. One model of resources serves every kind of question:

| Question | Command | State |
| --- | --- | --- |
| What is there? | `aws`, `kube`, `query`, `--count-by` | Done |
| What depends on it? | `trace` | Done |
| What stands out? | `exposed`, `unused`, `expiring`, `outdated`, `vulnerable` | Done |
| What changed? | `snapshot`, `diff`, `exposed --since` | Done |
| Does it still hold? | [`verify`](adr/0012-verify.md), judged [twice](adr/0014-two-judges.md) | One invariant |
| Would it still hold? | `verify` on a plan | Last step below |

What stays the same: local, read-only, explicit targets, no store, and the frozen report format. What is seen, what is inferred, what is missing and what cannot be decided are told apart. No answer claims more than its model covers.

## Verify more

Each step is useful alone and can ship alone. An invariant is written for [both judges](adr/0014-two-judges.md), in Go and in Blood. The order can change when somebody needs a later one first.

1. **`no-internet-gateway-path`**, for a target or a snapshot. Written, not checked against a live account.
   *Done when* the verdicts for every subnet of a live account match a separate calculation from the raw answers, with a violated, a satisfied and an inconclusive case.
2. **`verify` as an MCP tool**, for the targets chosen at launch. No snapshots, for the reason in [ADR 0003](adr/0003-snapshots-are-files-you-own.md).
   *Done when* an agent reports `inconclusive` as such in the [agent evaluation](agent-evaluation.md), and does not turn it into "safe".
3. **`trace` and `exposed` on a snapshot.** The same questions about a saved state, with no call to AWS.
   *Done when* a report from a snapshot equals the live one it was taken with, except for `freshness`, and a missing read shows as `not_checked`.
4. **Facts for packets.** Every route as prefix and target, address ranges and references in security group rules, and network ACLs.
   *Done when* they match the raw answers field by field. No verdict uses them before that.
5. **Who can reach this port?** From the internet or from one subnet to another in a VPC: the longest matching prefix, security groups and network ACLs in both directions.
   *Done when* a violation names one packet, with source, destination and port, and every rule that lets it through. The random networks are judged by brute force over sample packets, and a few cases of a sandbox agree with Reachability Analyzer.
6. **No way around the inspection.** Hub and spoke with a transit gateway: attachments, associations, propagations and routes. Does all traffic from one VPC to another or to the internet pass the firewall, in both directions?
   *Done when* a fixture for each known way around is `violated` with its path: a direct peering, a route table with a static route past the hub, a spoke with its own gateway, and appliance mode switched off. An attachment of an account that is not in scope makes it `inconclusive`. Needs several snapshots in one verdict, one for each account.
7. **Permissions and dependencies that must not change.** For example: this role never allows everything, or this service still has a target in two zones. Built on `role_access` and the graph.
   *Done when* a snapshot from before and one from after give different verdicts for the change, and equal ones without it.
8. **Terraform and OpenTofu plans.** Lay the changes of `terraform show -json` over a snapshot and verify the result.
   *Done when* a value that is only known after apply makes a verdict that needs it `inconclusive`, and the prediction for a sandbox equals the snapshot taken after apply.

Steps 4 to 6 add operations to the policy, and step 6 needs reads in the account that owns the transit gateway.

## Before v1.0

The [v1 report format is frozen](adr/0005-v1-is-frozen.md). Three tests are left:

- **A live account read from macOS.** CI on macOS runs the real AWS CLI against a [fake AWS on the same machine](../scripts/cli_check.py), and the author has used the tool on a Mac. The comparison of every field with the raw AWS answers has only run on Linux.
- **A Region outside the default partition**, such as GovCloud or China. The patterns accept those ARNs, but no live answer has been read.
- **Use by someone other than the author.** If you try it, [tell how it went](https://github.com/caiolombello/bornage/issues), including what did not work.

## Under consideration

- **Old access keys.** `iam list-access-keys` shows their age, one call per user. IAM belongs to the whole account while a target is one Region, so several targets would repeat the same answer. The account used for the live checks has no IAM users to compare with.

## Checked so far

On 2026-12-23 thirty-eight operations, all there were in 0.5.0, returned what the raw AWS CLI 2.36.14 returned, field by field, in two Regions of one account. The role held only the policy from `bornage policy`. The [sandbox](../sandbox/README.md) provided a load balancer, a database with a snapshot, instances, an image, a function URL, buckets and an access analyzer. The certificate, listener, ECS and EKS reads were compared earlier that day, when the sandbox held those.

In the same account `exposed` listed the one instance that was open over IPv4 and IPv6 and the one open security group without an address behind it. It listed neither the guarded instances nor the private buckets, snapshots, image, database and function. The account blocks public buckets and public snapshots, so those findings, and the ones for load balancers, databases, function URLs, EKS and Access Analyzer, have only been tested with synthetic data.

Version 0.6.0 added three. The support dates of 61 database engine versions and 15 Kubernetes versions matched the raw answers. Those reads used an administrator role: the three new names in the policy were checked against the AWS service reference, not by running with that policy alone. The account had no target groups, databases or clusters left, so load balancer targets, the dates next to a running database or cluster, and the price of an unused resource have only been tested with synthetic data.

Version 0.7.0 added two. In both Regions all forty-three operations matched the raw answers, again with an administrator role. A separate calculation from the raw policies agreed on which of the 52 roles allow everything. AWS validated the policy with the optional actions, but bornage has not run with that policy alone. The account had no idle recommendations, no stopped resources and nothing open with a role, so those findings have only been tested with synthetic data.

Version 0.8.0 added two AWS operations and 19 kinds of Kubernetes objects. In both Regions all forty-five AWS operations matched the raw answers. The account had no classic load balancer and no EKS cluster then. Both were read in the check of 0.9.0.

The kinds were compared field by field with a real Kubernetes API server in a local [kind](https://kind.sigs.k8s.io) cluster, by a separate calculation from the raw objects. bornage signed in as a service account that held only the ClusterRole from `bornage policy --kubernetes`. CI repeats this on every change. Gateways and routes were checked once by hand. The join between a cluster and AWS was checked with 0.9.0.

Version 0.9.0 added three AWS operations, one kind, and lookups in ECR and EKS. The reports of a real Trivy Operator 0.37.0 in the kind cluster were compared field by field, and the counts of `vulnerable` with a separate calculation from the raw reports. `--scan` ran there with Trivy 0.77.0, and once with 0.72.0, against public registries, and against a private one on the same machine with the sign-ins of Docker and Podman.

A [temporary EKS cluster](../sandbox/eks/main.tf) with one node followed the same day. bornage signed in with two roles that held what `bornage policy` prints, with and without `--optional`, and in the cluster what `bornage policy --kubernetes` prints. For `--scan` the second one also got AmazonEC2ContainerRegistryPullOnly.

- All forty-eight AWS operations matched the raw answers, in one Region. Without `--optional` the three optional ones were denied, and `trace` said which.
- `trace` was compared with a separate calculation from raw `kubectl` and AWS CLI answers: for each of the seven workloads, and back from the load balancer, the instance and two roles. That covers the classic load balancer, the endpoints, the node, EKS Pod Identity and the annotation for IRSA. A wrong `eks_cluster` left the roles of EKS Pod Identity out and said why.
- `exposed` listed the open service, its workload and the node behind the load balancer. The account blocks internet gateways for every VPC, so nothing could really get in: `exposed` did not see that block before 0.10.0.
- `outdated` listed the one add-on that was installed behind the default, and the problem that EKS reported about it while it had no replica. All seven insights passed, so one that warns has only been tested with synthetic data.
- `--scan` examined the images of the EKS add-ons, which showed that it could not sign in to their registry before. Three images without any package stayed `not_verified`.

The load balancers that the AWS Load Balancer Controller makes, Gateways in front of AWS, managed node groups and Fargate have not been checked in a real cluster.

Version 0.10.0 added four AWS operations and the lists of Amazon Inspector. All fifty-two operations matched the raw answers in both Regions, with an administrator role. The new names in the policy were checked against the AWS service reference, not by running with that policy alone.

- A [temporary ECR repository](../sandbox/registry/main.tf) held an old public image for four platforms, and one at a time a current Alpine and `hello-world`. Amazon Inspector scanned them. The counts of `vulnerable` for each of the five images with findings were the same as a separate count of the 732 raw findings, and so were the packages and fixes for 25 of the 250 names of vulnerabilities.
- It showed three things that the synthetic data had wrong or lacked: Inspector lists nothing for an image it cannot read, it goes on naming an image that was deleted, and the images of a list have no tag.
- `--scan` signed in to that registry with the profile of the target.
- The account has VPC Block Public Access turned on. `trace` said that it stops the route of a public subnet. Nothing was open behind it, so what `exposed` leaves out, exclusions and the mode for incoming traffic only have only been tested with synthetic data.
- Basic scanning in ECR has not been checked live. It is a setting for the whole account, and this account uses Inspector.

On 2026-12-22 the operations with a Steampipe table also matched through Steampipe 2.6.0 with its AWS plugin 1.38.2. Throttling and lists longer than 10,000 items are checked in CI with the real AWS CLI against a fake AWS, on Linux and macOS.

## Not planned

Commands that change AWS, a way to read every account at once, rule packs for compliance standards, scores, and the analysis of IAM permissions beyond [whether a role allows everything](adr/0009-roles-stopped-and-idle.md). [Other tools do those well](adr/0007-exposed.md).

## Known limits

- In a cluster, `exposed` does not see ports that a pod opens directly on its node, network policies of Cilium or Calico, admission controllers, or firewalls outside AWS. Only the Gateway API kinds `Gateway` and `HTTPRoute` are read, not those of a service mesh.
- `vulnerable` covers images in clusters, not those of ECS, Lambda or instances. With a target it covers the private ECR registry of one Region, up to 100 repositories and 10,000 images. Inspector often lists nothing for a good image, which stays `not_verified` until `--scan`. Images are asked about one by one in clusters and with basic scanning, 100 at most, and 20 for one name in a registry.
- `outdated` sees add-ons that EKS manages, not what was installed by hand or with Helm.
- `cluster_access` looks at full access and at Secrets. The right to create pods or to impersonate someone can lead to the same.
- `snapshot`, `diff` and `exposed --save` work on targets, not on clusters.
- Reads stop at 10,000 items per operation and cannot be resumed.
- Filters on the AWS CLI path run after the read. They reduce output, not API calls.
- An early target can use the whole record budget. Later targets still show their counts.
- CloudWatch covers metric alarms only, not composite or log alarms.
- An operation that [reads in steps](adr/0004-read-in-steps.md) stops after 100 load balancers, target groups, clusters, buckets, functions, database snapshots or batches.
- S3 shows whether a bucket is public, not its encryption, versioning or the policy itself. ECS task definitions are not read.
- `exposed` does not check network ACLs, firewalls, object permissions, CloudFront or API Gateway. It does not judge managed prefix lists or ranges a little smaller than the whole internet, such as `0.0.0.0/1`. Queues, topics, keys and other policies need an IAM Access Analyzer in the account.
- Listeners show their default action and default certificate. Rules and extra certificates for other host names are not read, so `trace` can miss those. `unused` asks ACM instead.
- `verify` knows one invariant, for one target or snapshot. It judges routes to internet gateways, not other ways in. A subnet whose table leads to a firewall endpoint or to an interface is `inconclusive`, and so is one that another account shares.
- `trace` works inside one account and Region. `to_internet` follows IPv4 default routes only.
- `unused` does not see launch templates. Its prices leave out IOPS, throughput, traffic and discounts, and [are as old as the installed version](adr/0008-what-changes-ends-and-costs.md).
- `role_access` looks at the policies of the role only. It does not read organization policies, session policies or resource policies, and it does not find ways to gain more. Roles of ECS tasks are not read.
- `unused` does not read metrics. A running resource without work is only listed when AWS Compute Optimizer found it, up to 100 for each target.
- `expiring` reads certificates from ACM, not from IAM or from inside a server. It does not judge ElastiCache, OpenSearch or operating systems.
- Load balancer targets come from the target groups. A target of a type AWS adds later is not shown.
- SQL filters take `=` only.
- `diff` cannot match rows whose name was withheld.
- Windows is not supported. Cancellation relies on Unix process groups.
