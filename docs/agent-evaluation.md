# Does bornage help an agent?

On 2026-12-22 two Claude models answered the same questions about one live AWS account, once with the AWS CLI and once with bornage. This page reports every question that was run, including the ones bornage lost.

**Short answer.** The larger model was right every time with both tools, and the AWS CLI used fewer tokens. The smaller model was more often right with bornage, at the same cost. bornage did not save tokens in a small account.

## Results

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

## What made the difference

- **Certificates.** `aws acm list-certificates` hides elliptic curve certificates unless you ask for them. Haiku was wrong in all three runs. In one it answered: "No ACM certificates exist in this account". Sonnet noticed the empty answer and asked again. bornage always asks for every key type.
- **Scope.** In 5 runs Haiku went on to read other Regions. Three were the certificate runs above, where the other Regions were empty too. The other two were about Elastic IPs, where access was denied. In one of them it had the right address, but answered null because it could not check the rest. With bornage there is no way to leave the target.
- **Token use.** Both models write good `--query` expressions, which return only the answer. bornage adds its envelope, and its instructions are part of every request.

## What it changed in bornage

An earlier round of eight questions gave 22 of 24 for bornage and 18 of 24 for the AWS CLI with Haiku, and 24 and 23 of 24 with Sonnet. One question in it was unfair to the AWS CLI because it did not name a Region, and several right answers missed the required last line. Both were corrected. The transcripts also led to these changes:

- Route tables show the target of the default route.
- An unknown field or filter value returns the valid ones.
- `trace` lists only the reads that failed or stopped early.
- Reads stop at 10,000 items instead of 1,000.

Eight of the twelve questions were therefore used to improve bornage. The other four were written afterwards. On those four, both tools were right in all 24 runs, and bornage used more tokens. Of the three questions about the larger account, two were new.

## Limits

One account, one Region, 85 to 1,090 resources, two models from one vendor and three runs per question. Questions had short answers that a script could check. The plain AWS CLI role could read more than the bornage role. Shell loops with variables were blocked for both tools, which mostly affects the AWS CLI. The author of bornage wrote the questions.

## Run it yourself

It needs [Claude Code](https://claude.com/claude-code), an account you may read and a file with the known answers. The [sandbox](../sandbox/README.md) creates resources for it.

```sh
python3 eval/run.py --facts facts.json --out results --model haiku --model sonnet
```

The transcripts hold live account data. Keep them out of the repository.
