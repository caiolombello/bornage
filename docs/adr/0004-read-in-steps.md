# 0004 Some operations read in steps

- Status: accepted
- Date: 2026-12-23

## Context

The catalog had one AWS call per operation. ECS, EKS and load balancer listeners do not fit: AWS answers only for a parent, or only for names it is given. S3 lists the buckets of all Regions at once.

## Options

- **Leave them out.** `trace` then ends at the load balancer, and nothing says which certificate it uses.
- **Resource Explorer or AWS Config.** One call for many services, but both must be switched on in the account first, and they answer from an index that can be behind.
- **Let the caller pass the parent.** Two questions instead of one, and a caller value becomes an AWS argument.
- **Declare the steps in the catalog.** bornage lists the parents, then reads each one.

## Decision

An operation may declare steps. Each step lists values, and each value becomes one fixed argument of the calls after it.

- A value from AWS is checked against an ARN or name pattern before it is used. Nothing the caller typed is ever part of a step.
- One operation makes at most 100 calls per step. Beyond that the read is reported as truncated at the source, and the counts are lower bounds.
- Operations that run together share the answer of a step, so `trace` lists the ECS clusters once.
- All AWS CLI processes of a run share one limit, 8 by default.
- A parent deleted between two calls is skipped. Any other failure fails the operation, because half a list looks like a whole one.
- `bornage policy` includes the action of every step.

S3 needs no steps. `--bucket-region` limits the list to the target's Region.

## What it costs

Measured on 2026-12-23 against a small live account with two load balancers, one ECS cluster and one EKS cluster:

- `trace` went from 5.0 to 7.3 seconds, the average of three runs.
- 32 calls for one parent each took 5.1 seconds, eight at a time. At that rate, 100 calls take about 16 seconds.
- `ecs describe-services` and `eks describe-nodegroup` have two steps, so at their limit they make about 200 calls, which would take about 32 seconds.

The default deadline is 30 seconds. An account with around a hundred ECS or EKS clusters, or a `trace` over hundreds of parents, needs a longer `--timeout`, up to 5 minutes. A run that hits the deadline reports the failed reads.

[ADR 0001](0001-use-cli-adapters.md) says to look at the AWS SDK again if a run needs hundreds of calls. Such an account is now the reason to do it. None has been seen yet.

## Consequences

- A listener is a part of its load balancer. `trace` therefore goes from a certificate up to the load balancer, and from a load balancer down to its certificates.
- A `trace` makes at least five more calls than before, and one more for each load balancer, ECS cluster with services, EKS cluster and node group.
- Bucket records name no account, so only the identity check ties them to the target. Public access settings need up to three calls per bucket. Since [ADR 0007](0007-exposed.md) they are separate operations.
- ECS task definitions are never read, because they hold environment variables. A service shows only which definition it runs.
