# Two read-only roles. "policy" holds exactly what `bornage policy` prints, to
# prove that it is enough. "eval" adds ViewOnlyAccess, so an agent that uses
# the plain AWS CLI is not held back by a policy written for bornage.

variable "policy_file" {
  type        = string
  description = "Output of: bornage policy -t TARGET"
}

variable "principal" {
  type        = string
  description = "IAM role ARN that may assume the two roles"
}

resource "aws_iam_role" "this" {
  for_each             = toset(["policy", "eval"])
  name                 = "${local.name}-${each.key}"
  max_session_duration = 14400
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = var.principal }
    }]
  })
}

resource "aws_iam_role_policy" "this" {
  for_each = aws_iam_role.this
  name     = "bornage"
  role     = each.value.name
  policy   = file(var.policy_file)
}

resource "aws_iam_role_policy_attachment" "eval" {
  role       = aws_iam_role.this["eval"].name
  policy_arn = "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"
}

output "facts" {
  description = "Known answers for eval/run.py"
  value = {
    vpc            = aws_vpc.this.id
    instance       = aws_instance.this.id
    default_group  = aws_vpc.this.default_security_group_id
    public_subnets = aws_subnet.public[*].id
    cluster        = aws_rds_cluster.this.cluster_identifier
    endpoint       = aws_vpc_endpoint.logs.id
    subnet         = aws_subnet.private[0].id
    edge_group     = aws_security_group.edge.id
    data_group     = aws_security_group.data.id
    app_group      = aws_security_group.app.id
    orphan         = aws_ebs_volume.orphan.id
    idle_ip        = aws_eip.idle.public_ip
    egress_ip      = aws_eip.nat.public_ip
    certificate    = one(tls_self_signed_cert.this.dns_names)
    db_instances   = [aws_db_instance.this.identifier, aws_rds_cluster_instance.this.identifier]
    balancer       = aws_lb.this.name
  }
}
