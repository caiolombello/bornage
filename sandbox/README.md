# Live check

Terraform for a small, short-lived estate with at least one of almost everything bornage reads. Use it to compare bornage with real AWS answers. It costs about one US dollar for a few hours, in two Regions. Destroy it the same day.

In this directory nothing accepts traffic from the internet. The one rule open to the world sits on an internal load balancer.

```sh
cd sandbox
bornage policy -t TARGET -t TARGET_IN_SECOND_REGION > policy.json
cat > local.auto.tfvars <<'VARS'
profile     = "a profile that may create resources"
account     = "000000000000"
policy_file = "policy.json"
principal   = "ARN of the role you are signed in with"
VARS
terraform init
terraform apply
cd ..
pip install jmespath
python3 scripts/live_check.py TARGET
cd sandbox && terraform destroy
```

[exposed](exposed/main.tf) is a separate, smaller estate for `bornage exposed`, used the same way from its own directory. One instance accepts two ports from every address, and nothing listens on them. Its buckets, snapshots, image and function stay private. A public bucket is only tested with synthetic data.

`live_check.py` reads every operation with the AWS CLI, with bornage and, if the target has a connection, through Steampipe. It prints counts and field names, never an ID.

- `tags` and `instance_profile` help in organizations that require them.
- `extra.tf` holds what the harder [evaluation](../docs/agent-evaluation.md) questions ask about. `second_region` is `sa-east-1` unless you change it.
- `services.tf` holds the bucket, the ECS service and the EKS cluster. They change the answers of the evaluation, so ask the questions first and add this file afterwards.
- `extra_security_groups = 1005` checks a list longer than one page. Security groups are free.
- The state and `*.tfvars` are ignored by Git. The state holds a throwaway certificate key.
