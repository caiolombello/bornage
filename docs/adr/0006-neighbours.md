# 0006 Powerpipe and the AWS Agent Toolkit are neighbours

- Status: accepted
- Date: 2026-12-23

The roadmap asked whether bornage should use Powerpipe controls as an input, and how it relates to the Agent Toolkit for AWS. This is based on their documentation and source. Neither was run against an account.

## Powerpipe

[Powerpipe](https://github.com/turbot/powerpipe) runs controls against Steampipe. The [AWS Compliance mod](https://github.com/turbot/steampipe-mod-aws-compliance) holds over a thousand of them, and a run can be [exported as JSON](https://powerpipe.io/docs/reference/cli/benchmark#output-formats). Powerpipe is AGPL-3.0, the mod Apache-2.0.

**Decision: not an input.** Use Powerpipe directly for compliance.

- Every control returns a resource, a status and a `reason`, a sentence that its SQL builds. bornage lets out only declared fields it can validate, and a sentence is neither.
- Controls name their own tables, many outside the catalog. The policy from `bornage policy` would not cover them, and the operator could no longer see what may be read.
- It would repeat an existing report. bornage would add a scope check and remove detail.

The two work together without any code. Powerpipe names a failing security group, `bornage trace` shows what uses it.

## Agent Toolkit for AWS

[The toolkit](https://docs.aws.amazon.com/agent-toolkit/latest/userguide/what-is-agent-toolkit.html) is AWS's own way to connect agents, Apache-2.0 and free of charge. It has skills, documentation search and the managed AWS MCP Server. That server's [`run_script`](https://docs.aws.amazon.com/agent-toolkit/latest/userguide/understanding-mcp-server-tools.html) tool runs Python written by the agent, with the operator's IAM permissions.

**Decision: a neighbour, and often the better choice.**

| You want | Use |
| --- | --- |
| To build, deploy or debug on AWS | Agent Toolkit |
| Any AWS service, or current AWS documentation | Agent Toolkit |
| IAM conditions that apply only to calls made by agents | Agent Toolkit. It sets `aws:ViaAWSMCPService`, bornage calls look like any AWS CLI call |
| A fixed list of reads and fields, whatever the agent asks | bornage |
| Each answer to state its account, Region and completeness | bornage |
| Calls from your machine to AWS APIs only, with no server between | bornage |

A careful script in the toolkit can answer everything bornage can. The difference is who decides what is read: there the IAM role and the agent, here also a catalog. An agent that holds both can bypass bornage, as with a plain shell.

bornage has not been measured against the toolkit. The [agent evaluation](../agent-evaluation.md) compares it with the AWS CLI.
