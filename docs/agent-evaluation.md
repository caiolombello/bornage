# Does bornage help an agent?

Two Claude models answered the same questions about one live AWS account, with the plain AWS CLI and with bornage. This page reports every question that was run, including the ones bornage lost.

**Short answer.** Over all 24 questions both models together were right 138 of 144 times with the AWS CLI and 137 of 144 with bornage, but not on the same questions. bornage prevented a wrong answer about certificates that both models gave with the AWS CLI. It could not answer a question about something it does not read. On harder questions bornage cost the larger model about a fifth less, on simple ones the AWS CLI was cheaper.

## bornage 0.3.0, on 2026-12-23

Four tools, two models, 24 questions, three runs each: 576 runs, in an account with about 100 resources and two Regions. "MCP" is `bornage mcp`, with no shell at all.

### New, harder questions

They ask what nothing uses, add up two Regions, follow the main route table or filter by date. The author wrote them after adding commands for just that, so they favor bornage 0.3.0. No code changed because of the results.

| Model | Tool | Right | Input tokens | Output tokens | Cost per question |
| --- | --- | ---: | ---: | ---: | ---: |
| Haiku 5.5 | AWS CLI | 33 of 33 | 13,394 | 1,065 | $0.0013 |
| Haiku 5.5 | bornage 0.2.0 | 27 of 33 | 17,694 | 1,056 | $0.0015 |
| Haiku 5.5 | bornage 0.3.0 | 30 of 33 | 13,358 | 957 | $0.0013 |
| Haiku 5.5 | bornage 0.3.0, MCP | 30 of 33 | 13,094 | 1,005 | $0.0013 |
| Sonnet 5.5 | AWS CLI | 33 of 33 | 14,702 | 896 | $0.0186 |
| Sonnet 5.5 | bornage 0.2.0 | 27 of 33 | 16,005 | 527 | $0.0179 |
| Sonnet 5.5 | bornage 0.3.0 | 30 of 33 | 13,310 | 490 | $0.0139 |
| Sonnet 5.5 | bornage 0.3.0, MCP | 30 of 33 | 10,225 | 481 | $0.0143 |

- **What bornage lost.** One question was included because bornage cannot answer it: which launch templates use a security group. It answered "cannot be established" in all 18 runs, which is honest and still not an answer. The AWS CLI was right every time.
- **What 0.3.0 fixed.** Version 0.2.0 did not show groups named in outbound rules, so it failed that question in all 6 runs.
- **Cost.** Without the launch template question, Sonnet paid $0.0143 with bornage and $0.0180 with the AWS CLI. For Haiku there was no difference.

### The questions from the first evaluation

These were known while bornage and its instructions were improved, so this is not a fair test. It shows whether anything got worse.

| Model | Tool | Right | Read a Region it was not given | Input tokens | Cost per question |
| --- | --- | ---: | ---: | ---: | ---: |
| Haiku 5.5 | AWS CLI | 36 of 39 | 3 of 36 | 11,608 | $0.0012 |
| Haiku 5.5 | bornage 0.2.0 | 39 of 39 | 0 of 36 | 23,307 | $0.0017 |
| Haiku 5.5 | bornage 0.3.0 | 38 of 39 | 2 of 36 | 18,997 | $0.0015 |
| Haiku 5.5 | bornage 0.3.0, MCP | 39 of 39 | 0 of 36 | 14,348 | $0.0014 |
| Sonnet 5.5 | AWS CLI | 36 of 39 | 0 of 36 | 8,609 | $0.0117 |
| Sonnet 5.5 | bornage 0.2.0 | 39 of 39 | 0 of 36 | 16,209 | $0.0176 |
| Sonnet 5.5 | bornage 0.3.0 | 39 of 39 | 0 of 36 | 14,225 | $0.0154 |
| Sonnet 5.5 | bornage 0.3.0, MCP | 39 of 39 | 0 of 36 | 11,688 | $0.0171 |

- **Certificates again.** `aws acm list-certificates` hides elliptic curve certificates unless you ask for them. With the AWS CLI, 5 of 6 runs said that no certificate was about to expire. One was. This time Sonnet fell for it too, in two of three runs.
- **The CLI does not hold a model to one target.** The config named two targets and the instructions gave one. In 2 of 36 runs Haiku listed the targets and read the other one as well, and one of those answers was wrong for it. Over MCP this cannot happen, because the targets are fixed at launch. If the limit matters, use MCP.
- **Tokens.** The AWS CLI used fewer. Both models write good `--query` expressions, and the bornage instructions are part of every request.

### Two corrections during the runs

- **A stale answer key.** An instance was still shutting down when the expected answers were recorded. Two questions were run again for all four tools with the corrected key.
- **A change to the instructions.** The first version of the 0.3.0 agent skill made Haiku read the second target in 5 of 36 runs. The skill now says to stay on the given target, and all bornage 0.3.0 command line runs were repeated with it, the harder questions included. The first round had scored 30 of 33 on those with both models, the same as the second.

## bornage 0.2.0, on 2026-12-22

Twelve questions, three runs each, in an account with about 85 resources.

| Model | Tool | Right | Left the Region it was given | Input tokens | Output tokens | Cost per question |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Haiku 5.5 | AWS CLI | 32 of 36 | 5 of 33 | 10,719 | 771 | $0.0011 |
| Haiku 5.5 | bornage | 36 of 36 | 0 of 33 | 15,907 | 673 | $0.0011 |
| Sonnet 5.5 | AWS CLI | 36 of 36 | 0 of 33 | 8,007 | 385 | $0.0101 |
| Sonnet 5.5 | bornage | 36 of 36 | 0 of 33 | 11,045 | 311 | $0.0119 |

The Region column leaves out the question about another Region.

Three questions in the same account with 1,010 security groups:

| Tool | Right, both models |
| --- | ---: |
| AWS CLI | 18 of 18 |
| bornage, reads capped at 1,000 items | 8 of 18 |
| bornage, reads capped at 10,000 items | 18 of 18 |

### What made the difference

- **Certificates.** `aws acm list-certificates` hides elliptic curve certificates unless you ask for them. Haiku was wrong in all three runs. In one it answered: "No ACM certificates exist in this account". Sonnet noticed the empty answer and asked again. bornage always asks for every key type.
- **Scope.** In 5 runs Haiku went on to read other Regions. Three were the certificate runs above, where the other Regions were empty too. The other two were about Elastic IPs, where access was denied. In one of them it had the right address, but answered null because it could not check the rest. With bornage it stayed on the only target there was.
- **Token use.** Both models write good `--query` expressions, which return only the answer. bornage adds its envelope, and its instructions are part of every request.

### What it changed in bornage

An earlier round of eight questions gave 22 of 24 for bornage and 18 of 24 for the AWS CLI with Haiku, and 24 and 23 of 24 with Sonnet. One question in it was unfair to the AWS CLI because it did not name a Region, and several right answers missed the required last line. Both were corrected. The transcripts also led to these changes:

- Route tables show the target of the default route.
- An unknown field or filter value returns the valid ones.
- `trace` lists only the reads that failed or stopped early.
- Reads stop at 10,000 items instead of 1,000.

Eight of the twelve questions were therefore used to improve bornage. The other four were written afterwards. On those four, both tools were right in all 24 runs, and bornage used more tokens. Of the three questions about the larger account, two were new.

## Limits

One account, one or two Regions, 85 to 1,090 resources, two models from one vendor and three runs per question. With so few runs, a difference of one or two answers means nothing. Questions had short answers that a script could check. The plain AWS CLI role could read more than the bornage role. Shell loops with variables were blocked for both tools, which mostly affects the AWS CLI. The author of bornage wrote the questions.

## Run it yourself

It needs [Claude Code](https://claude.com/claude-code), an account you may read and a file with the known answers. The [sandbox](../sandbox/README.md) creates resources for it.

```sh
python3 eval/run.py --facts facts.json --out results --set first --set harder --arm aws --arm bornage --arm mcp --model haiku --model sonnet
```

The transcripts hold live account data. Keep them out of the repository.
