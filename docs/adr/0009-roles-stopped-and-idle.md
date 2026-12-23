# 0009 Roles, stopped resources and optional permissions

- Status: accepted
- Date: 2026-12-23

## Context

An open instance matters more when its role can do everything. [Pathfinding.cloud](https://pathfinding.cloud), a Datadog project, describes 93 ways to get from a few AWS permissions to full access, and most of them pass through the role of an instance, a function or another service. bornage knew the instance and the open port, but not the role.

`unused` had a gap too. It listed what is not attached, but not what is attached to something that is switched off or does no work.

## Decision

**A role is a node with four facts.** `iam get-account-authorization-details` reads every role in one or two calls. The answer holds the text of the policies. The AWS CLI process turns it into the names of the attached policies, the ones among them that allow every action on every resource, whether an inline policy does, and whether a permissions boundary applies. The policy text stops there. Trust policies are not used.

**`trace` follows the role, `exposed` shows it.** Instances, functions, EKS clusters and node groups point to their role. `exposed` adds `role` and `role_access` to instances, functions and load balancer targets:

| `role_access` | Meaning |
| --- | --- |
| `full` | A policy allows `*` on `*` without a condition |
| `full_within_boundary` | The same, but a permissions boundary limits it |
| `not_full` | No such policy. The role can still reach a lot, or give itself more |
| empty | There is no role, or it was not read |

There is no value for "safe". Finding the paths between permissions is the work of [Prowler](https://github.com/prowler-cloud/prowler), which includes the Pathfinding.cloud ones, and of IAM Access Analyzer.

**Two permissions are optional.** `iam:GetAccountAuthorizationDetails` shows the caller every policy in the account, and `compute-optimizer:GetIdleRecommendations` needs a service that is off by default. `bornage policy` leaves both out and `--optional` includes them. Without them every command works, the note says what is missing, and the exit code stays `0`. The report is not `partial` either, unless `idle` was asked for by name. Any other failure of those reads is still a failure.

**The policy may not complete a known path.** A test compares every action bornage can ask for, optional ones included, with [what the 93 paths require](../../internal/catalog/testdata/escalation_paths.json). It completes none. It shares one action with them, `ec2:DescribeInstances`, which one path uses to find an instance before it sends an SSH key. The test fails when another one is shared.

**Stopped and idle resources are unused.**

- `stopped_instance` costs its volumes and Elastic IPs. The price is empty when one of them is unknown or a volume belongs to a second instance too. Instances in a warm pool of an Auto Scaling group are stopped on purpose.
- `stopped_database` costs its storage. AWS starts it again after seven days. The storage of an Aurora cluster is billed by use, so its price is empty.
- `idle` repeats what AWS Compute Optimizer found from metrics, except a volume, instance, database or NAT gateway that another type already lists. Its `monthly_usd` is an estimate by AWS and is left out of the total.

bornage does not read metrics itself. A threshold for "no traffic" would be a judgement, and AWS already makes one.

## Consequences

- Two more operations, forty-three in total. Nobody has to apply the policy again.
- Without the permission, each `trace` and `exposed` leaves one denied call in CloudTrail, and so does each `unused` for idle resources. Some detection rules watch for the IAM one.
- IAM has no Regions. AWS counts its requests as made to `us-east-1`, so the policy allows that action without the condition on the Region.
- The AWS CLI does not page the idle recommendations. bornage reads up to 100 and says when there are more.
- A role often has the name of the function that uses it. A trace by name alone picks the function, `role/NAME` picks the role.
- The role of an ECS task is not shown. It is in the task definition, next to the environment variables.
