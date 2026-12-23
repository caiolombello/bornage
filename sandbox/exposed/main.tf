# A small estate for the live check of `bornage exposed`. Not an example to
# copy. See ../README.md. Destroy it the same day.
#
# One instance accepts two ports from every address, and nothing listens on
# them. Nothing else is open: buckets, snapshots and the function stay private.

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
    random  = { source = "hashicorp/random", version = "~> 3.7" }
  }
}

variable "profile" {
  type        = string
  description = "AWS profile that may create the resources"
}

variable "account" {
  type        = string
  description = "Account the profile must resolve to"
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account))
    error_message = "Use the 12 digit account ID."
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "instance_profile" {
  type        = string
  default     = null
  description = "Existing instance profile, for organizations that only allow approved ones"
}

variable "policy_file" {
  type        = string
  description = "Output of: bornage policy -t TARGET"
}

variable "principal" {
  type        = string
  description = "IAM role ARN that may assume the read-only role"
}

provider "aws" {
  profile             = var.profile
  region              = var.region
  allowed_account_ids = [var.account]
  default_tags {
    tags = merge({ sandbox = "bornage", ephemeral = "true" }, var.tags)
  }
}

locals {
  name = "bornage-exposed"
}

data "aws_availability_zones" "this" {
  state = "available"
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

data "aws_ami" "this" {
  owners      = ["amazon"]
  most_recent = true
  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-kernel-*-arm64"]
  }
}

# Network. Subnet 0 has a route from the internet, 1 and 2 have none.

resource "aws_vpc" "this" {
  cidr_block                       = "10.78.0.0/16"
  assign_generated_ipv6_cidr_block = true
  tags                             = { Name = local.name }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = local.name }
}

resource "aws_subnet" "this" {
  count             = 3
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(aws_vpc.this.cidr_block, 8, count.index)
  ipv6_cidr_block   = cidrsubnet(aws_vpc.this.ipv6_cidr_block, 8, count.index)
  availability_zone = data.aws_availability_zones.this.names[count.index % 2]
  tags              = { Name = "${local.name}-${count.index}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
  route {
    ipv6_cidr_block = "::/0"
    gateway_id      = aws_internet_gateway.this.id
  }
  tags = { Name = local.name }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.this[0].id
  route_table_id = aws_route_table.public.id
}

# Nothing listens on these ports. SSH stays closed.
resource "aws_security_group" "open" {
  name   = "${local.name}-open"
  vpc_id = aws_vpc.this.id
  ingress {
    from_port   = 8443
    to_port     = 8443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port        = 9100
    to_port          = 9101
    protocol         = "udp"
    ipv6_cidr_blocks = ["::/0"]
  }
}

# The same rules, only behind something without a public address.
resource "aws_security_group" "quiet" {
  name   = "${local.name}-quiet"
  vpc_id = aws_vpc.this.id
  ingress {
    from_port   = 8443
    to_port     = 8443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "closed" {
  name   = "${local.name}-closed"
  vpc_id = aws_vpc.this.id
  ingress {
    from_port = 5432
    to_port   = 5432
    protocol  = "tcp"
    self      = true
  }
}

# Some organizations require tags on the interface that comes with an instance.
resource "aws_launch_template" "this" {
  name = local.name
  dynamic "tag_specifications" {
    for_each = ["instance", "network-interface", "volume"]
    content {
      resource_type = tag_specifications.value
      tags          = merge({ sandbox = "bornage" }, var.tags)
    }
  }
}

resource "aws_instance" "this" {
  for_each = {
    open    = { subnet = 0, group = aws_security_group.open.id, public = true }
    guarded = { subnet = 0, group = aws_security_group.closed.id, public = true }
    twin    = { subnet = 1, group = aws_security_group.quiet.id, public = false }
  }
  ami                         = data.aws_ami.this.id
  instance_type               = "t4g.nano"
  subnet_id                   = aws_subnet.this[each.value.subnet].id
  vpc_security_group_ids      = [each.value.group]
  associate_public_ip_address = each.value.public
  ipv6_address_count          = 1
  iam_instance_profile        = var.instance_profile
  launch_template {
    id      = aws_launch_template.this.id
    version = aws_launch_template.this.latest_version
  }
  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    encrypted = true
  }
  tags = { Name = "${local.name}-${each.key}" }
}

resource "aws_lb" "this" {
  name               = local.name
  load_balancer_type = "network"
  internal           = true
  subnets            = [aws_subnet.this[1].id]
  security_groups    = [aws_security_group.closed.id]
}

# Things that can be shared with everyone, and are not.

resource "aws_ebs_volume" "this" {
  availability_zone = data.aws_availability_zones.this.names[0]
  size              = 1
  encrypted         = true
}

resource "aws_ebs_snapshot" "this" {
  volume_id = aws_ebs_volume.this.id
  tags      = { Name = local.name }
}

resource "aws_ami" "this" {
  name                = local.name
  architecture        = "arm64"
  virtualization_type = "hvm"
  ena_support         = true
  root_device_name    = "/dev/xvda"
  ebs_block_device {
    device_name = "/dev/xvda"
    snapshot_id = aws_ebs_snapshot.this.id
  }
}

resource "random_id" "this" {
  byte_length = 4
}

# Without a block of its own, and with a policy that is not public.
resource "aws_s3_bucket" "this" {
  for_each      = toset(["plain", "policy"])
  bucket        = "${local.name}-${each.key}-${random_id.this.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "plain" {
  bucket                  = aws_s3_bucket.this["plain"].id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this["policy"].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = "${aws_s3_bucket.this["policy"].arn}/*"
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_db_subnet_group" "this" {
  name       = local.name
  subnet_ids = aws_subnet.this[*].id
}

resource "aws_db_instance" "this" {
  identifier                  = local.name
  engine                      = "postgres"
  instance_class              = "db.t4g.micro"
  allocated_storage           = 20
  storage_encrypted           = true
  username                    = "bornage"
  manage_master_user_password = true
  db_subnet_group_name        = aws_db_subnet_group.this.name
  vpc_security_group_ids      = [aws_security_group.closed.id]
  publicly_accessible         = false
  backup_retention_period     = 0
  skip_final_snapshot         = true
  apply_immediately           = true
}

resource "aws_db_snapshot" "this" {
  db_instance_identifier = aws_db_instance.this.identifier
  db_snapshot_identifier = local.name
}

data "archive_file" "this" {
  type        = "zip"
  output_path = "${path.module}/function.zip"
  source {
    filename = "index.py"
    content  = "def handler(event, context):\n    return {}\n"
  }
}

resource "aws_iam_role" "function" {
  name = "${local.name}-function"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }]
  })
}

resource "aws_lambda_function" "this" {
  function_name    = local.name
  role             = aws_iam_role.function.arn
  runtime          = "python3.13"
  handler          = "index.handler"
  filename         = data.archive_file.this.output_path
  source_code_hash = data.archive_file.this.output_base64sha256
}

# Only signed requests from this account get in.
resource "aws_lambda_function_url" "this" {
  function_name      = aws_lambda_function.this.function_name
  authorization_type = "AWS_IAM"
}

resource "aws_accessanalyzer_analyzer" "this" {
  analyzer_name = local.name
  type          = "ACCOUNT"
}

# Holds exactly what `bornage policy` prints, to prove that it is enough.
resource "aws_iam_role" "policy" {
  name = "bornage-sandbox-policy"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = var.principal } }]
  })
}

resource "aws_iam_role_policy" "policy" {
  name   = "bornage"
  role   = aws_iam_role.policy.name
  policy = file(var.policy_file)
}

output "want" {
  description = "What `bornage exposed` must and must not list"
  value = {
    instance           = aws_instance.this["open"].id
    not_instance       = [aws_instance.this["guarded"].id, aws_instance.this["twin"].id]
    security_group     = aws_security_group.quiet.id
    not_security_group = [aws_security_group.open.id, aws_security_group.closed.id]
  }
}
