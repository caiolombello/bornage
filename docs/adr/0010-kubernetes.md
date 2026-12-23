# 0010 Kubernetes clusters through kubectl

- Status: accepted
- Date: 2026-12-23

## Context

bornage could say that an EKS cluster exists and that its endpoint is open. What runs in it, which image, behind which load balancer and with which IAM role, was out of sight. The questions that matter in an incident cross that border: what answers behind this load balancer, and what does someone get who takes it over?

[Trivy](https://github.com/aquasecurity/trivy), [Kubescape](https://github.com/kubescape/kubescape) and [kube-bench](https://github.com/aquasecurity/kube-bench) check a cluster against long lists of rules. [MKAT](https://github.com/DataDog/managed-kubernetes-auditing-toolkit) finds the ways from a pod to AWS in EKS. bornage does not compete with those. It adds the join with the AWS side and the same report, limits and doubts as everywhere else.

## Decision

**A cluster is a named entry in the config, never the current context.** `kubectl` acts on whatever context was used last. bornage always passes the kubeconfig and the context, and turns off the user's kubectl preferences.

**The UID of `kube-system` is the identity of a cluster.** A context can be renamed, or point somewhere else after a kubeconfig is generated again. That UID is made with the cluster and stays. bornage reads it before anything else, and stops at `cluster_mismatch`. This is what STS is for a target.

**Only lists, only by fixed path.** Every read is `kubectl get --raw PATH` for one of the 19 kinds in the [catalog](../../internal/catalog/kube.go), with pages of 500. `get --raw` can only read. No caller text reaches the path. Secrets, ConfigMaps, logs, `exec` and `proxy` have no entry, and a test keeps it that way.

**What is not needed has no place to go.** Kubernetes has no way to ask for some fields only, so kubectl returns whole objects. bornage decodes each one into a type that has no place for environment variables, arguments, commands or any label and annotation other than the seven it uses. This differs from AWS, where the AWS CLI process drops them: here the text passes through the memory of bornage before it is dropped.

**The reader is a ClusterRole with one verb.** `bornage policy --kubernetes` prints it: `list` on those kinds. Kubernetes gives `list` on a kind as a whole, so the reader itself can see environment variables in pods. A password there is visible to it, although not to who reads the report.

**`trace` crosses the border when the config links the cluster to a target.**

| From | To | By |
| --- | --- | --- |
| Load balancer | Service, Ingress or Gateway | the DNS name in its status |
| Service | Workload | the endpoints that Kubernetes itself computed |
| Node | Instance | the provider ID |
| Service account | IAM role | the annotation for IRSA, or EKS Pod Identity |

EKS Pod Identity is only used when one of the nodes is an instance that AWS tags as part of the EKS cluster in the config. Otherwise a wrong name would show the roles of another cluster, so they are left out and the note says it. A role of another account appears with its whole ARN, because the target cannot say anything about it.

**`exposed --cluster` answers nine questions**, in this order: which services, ingresses and gateways the internet reaches, which workloads answer there, which permissions everyone has, which service accounts in use can do everything or read every Secret, which workloads go beyond the [baseline level](https://kubernetes.io/docs/concepts/security/pod-security-standards/#baseline) of the Pod Security Standards, which images have the tag `latest` or none, and which namespaces run pods without a NetworkPolicy. A public workload shows all of that in one record, next to its IAM role.

What cannot be judged is named in `not_checked`. A load balancer with a host name in a cluster without a target is unknown, not closed.

`cluster_access` tells what the service account may do:

| `cluster_access` | Meaning |
| --- | --- |
| `full` | Every verb on every resource, in the whole cluster |
| `all_secrets` | May read every Secret, which usually leads to the rest |
| `full_in_namespace` | The first, but only inside a namespace |
| `no_token` | The pod gets no credentials for the cluster, neither by default nor from a volume |
| `not_full` | None of these. It can still be a lot, such as creating pods |
| empty | Not every role or binding could be read |

## Consequences

- Nothing changes for a config without clusters: no kubectl, no new output, and an MCP client does not see the tools.
- Two AWS operations were needed, forty-five in total. Classic load balancers, because a Service of type LoadBalancer creates one by default on older clusters, and EKS Pod Identity. The first shares its permission with the operation for the newer load balancers. The second is optional, as in [ADR 0009](0009-roles-stopped-and-idle.md).
- Names in a cluster belong to whoever may create an object there. One with unusual characters becomes `[withheld]` and does not stop the read.
- `list` pages through the API server. A cluster with 5,000 pods takes ten requests for them. bornage stops at 10,000 objects of a kind and says so.
- When a kubeconfig uses `aws eks get-token`, kubectl starts the AWS CLI by itself, with the profile written in the kubeconfig. The UID still decides whether it is the right cluster. `AWS_PROFILE` is not passed on, so the kubeconfig must name the profile.
- Known vulnerabilities of the images came later, see [ADR 0011](0011-known-vulnerabilities.md).
