# 0007 `exposed` lists what is open, not what is wrong

- Status: accepted
- Date: 2026-12-23

## Context

bornage already read open security group rules, public databases and open EKS endpoints, one filter each. It said nothing about buckets, snapshots or images, and no answer put the pieces together. A rule open to every address means little until you know whether an address and a route sit behind it.

## What others do

Read on 2026-12-23 from their source and documentation. None was run against an account.

| Tool | What it is for | Taken from it |
| --- | --- | --- |
| [Prowler](https://github.com/prowler-cloud/prowler), Apache-2.0 | 687 AWS checks, 138 of them tagged `internet-exposed`, with severities and compliance frameworks | An open port weighs more with a public address and a public subnet. Account and bucket settings of S3 are read together |
| [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-resources.html), AWS | Proves from the policies who outside the account can reach 15 resource types. Free for external access | Its public findings, as they are |
| [whoAMI-scanner](https://github.com/DataDog/whoAMI-scanner), Datadog, Apache-2.0 | Instances started from images of unverified publishers | The question, as an operation with a filter |
| [AWS Perimeter mod](https://github.com/turbot/steampipe-mod-aws-perimeter) for Powerpipe, Apache-2.0 | Public access, sharing and network exposure as controls | Nothing directly. The closest in scope |
| [MKAT](https://github.com/DataDog/managed-kubernetes-auditing-toolkit), Datadog, Apache-2.0 | Inside EKS clusters: pod identities, credentials, metadata access | Nothing. bornage does not enter clusters |

No code was copied.

## Decision

`bornage exposed` answers one question: what can anyone reach or copy? It reports configuration as a list with a reason. It has no severity, no score and no pass or fail, because a public web server is exposed and right. For a verdict against a standard, run Prowler or Powerpipe.

- **Rule and path together.** An instance is listed when a public address, a route from an internet gateway and an open rule meet, separately for IPv4 and IPv6. An open rule without an address behind it is listed as a `security_group`, which is the next thing to go wrong.
- **S3 decides like S3.** The stricter of the account and bucket settings wins. If the account blocks everything, no bucket is read, which saves up to three calls for each.
- **Policies are left to AWS.** bornage does not parse resource policies. Access Analyzer covers queues, topics, keys, secrets, repositories and file systems. Without an analyzer that type is not checked, and the note says how to get one.
- **Silence is the dangerous mistake.** A type without records reads as safe. When a read fails, stops early, or misses a security group or route table, the type goes to `not_checked`. What was found is still listed. One bucket that denies a call does not hide the others.
- **An account setting can close what a route opens.** Since 0.10.0 `exposed` leaves out what [VPC Block Public Access](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa.html) keeps closed, and the note counts it, because one change of that setting opens it again. Exclusions of a VPC or subnet count, but not the ones for outgoing traffic only. When the setting cannot be read, is still changing, or belongs to the account that shares the subnet, everything stays listed. `trace` keeps the route in `to_internet` and says that it is stopped.
- **Not configured is an answer.** S3 reports a missing bucket policy or block as an error. bornage turns exactly those two errors into a row without values.

## Consequences

- Thirteen more operations and fifteen more actions in `bornage policy`. `bornage policy --exposed` prints only what the command needs. Five operations start with `get`. A test names each one, so that a future `get-secret-value` cannot slip in.
- In a small account the command took 7 to 9 seconds for 19 reads.
- What needs a call for each bucket, function or database snapshot stops after 100 of them, as in [ADR 0004](0004-read-in-steps.md), and is left out of `bornage snapshot` unless named.
- Not seen: network ACLs, firewalls, object permissions, CloudFront, API Gateway, managed prefix lists, and ranges a little smaller than the whole internet. Targets behind a load balancer [came in 0.6.0](0008-what-changes-ends-and-costs.md).
- IAM is left out for now. The age of access keys may [come next](../roadmap.md). Permissions and escalation paths will not, because [Prowler](https://github.com/prowler-cloud/prowler), [Cloudsplaining](https://github.com/salesforce/cloudsplaining) and [pathfinding.cloud](https://pathfinding.cloud) go deep there.
