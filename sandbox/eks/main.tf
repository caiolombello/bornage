# A small EKS estate for the live check of what crosses the border between a
# cluster and AWS. Not an example to copy. See ../README.md. Destroy it the
# same day.
#
# The control plane costs 0.10 US dollars per hour. Only `api_cidr` reaches its
# public endpoint. The load balancer comes from workloads.yaml, so delete that
# first: Terraform does not know about it.

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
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

variable "api_cidr" {
  type        = string
  description = "The one address that may reach the public endpoint, as a.b.c.d/32"
  validation {
    condition     = can(cidrnetmask(var.api_cidr)) && endswith(var.api_cidr, "/32")
    error_message = "Use a single IPv4 address with /32."
  }
}

variable "kubernetes_version" {
  type        = string
  description = "An older version in standard support. Extended support costs six times as much"
}

variable "coredns_version" {
  type        = string
  description = "A version of coredns older than the default for this Kubernetes version"
}

variable "policy_files" {
  type        = map(string)
  description = "plain: output of `bornage policy -t TARGET`. optional: the same with --optional"
}

variable "principal" {
  type        = string
  description = "IAM role ARN that may assume the read-only roles"
}

provider "aws" {
  profile             = var.profile
  region              = var.region
  allowed_account_ids = [var.account]
  default_tags {
    tags = local.tags
  }
}

locals {
  name = "bornage-eks"
  tags = merge({ sandbox = "bornage", ephemeral = "true" }, var.tags)
}

data "aws_availability_zones" "this" {
  state = "available"
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

data "aws_ami" "node" {
  owners      = ["amazon"]
  most_recent = true
  filter {
    name   = "name"
    values = ["amazon-eks-node-al2023-arm64-standard-${var.kubernetes_version}-*"]
  }
}

# Network. The node reaches AWS through private endpoints, not through the
# internet gateway, because an account can block those for every VPC. The
# gateway and the public subnets are only there for the load balancer. The
# security group of the cluster lets nothing in from outside.

resource "aws_vpc" "this" {
  cidr_block           = "10.79.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = local.name }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = local.name }
}

resource "aws_subnet" "this" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(aws_vpc.this.cidr_block, 8, count.index)
  availability_zone = data.aws_availability_zones.this.names[count.index]
  tags = {
    Name                                  = "${local.name}-${count.index}"
    "kubernetes.io/role/elb"              = "1"
    "kubernetes.io/cluster/${local.name}" = "shared"
  }
}

resource "aws_route_table" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = local.name }
}

resource "aws_route" "internet" { # on its own, because GuardDuty adds routes to the table
  route_table_id         = aws_route_table.this.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "this" {
  count          = 2
  subnet_id      = aws_subnet.this[count.index].id
  route_table_id = aws_route_table.this.id
}

resource "aws_vpc_endpoint" "gateway" { # layers of images come from S3
  vpc_id          = aws_vpc.this.id
  service_name    = "com.amazonaws.${var.region}.s3"
  route_table_ids = [aws_route_table.this.id]
  tags            = { Name = "${local.name}-s3" }
}

resource "aws_vpc_endpoint" "interface" { # 0.01 US dollars per hour each
  for_each            = toset(["ec2", "ecr.api", "ecr.dkr", "eks-auth", "ssm", "ssmmessages", "sts"])
  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${var.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = [aws_subnet.this[0].id]
  security_group_ids  = [aws_eks_cluster.this.vpc_config[0].cluster_security_group_id]
  tags                = { Name = "${local.name}-${each.key}" }
}

# Cluster

resource "aws_iam_role" "service" {
  for_each = {
    cluster = "eks.amazonaws.com"
    node    = "ec2.amazonaws.com"
  }
  name = "${local.name}-${each.key}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = each.value } }]
  })
}

resource "aws_iam_role_policy_attachment" "service" {
  for_each = {
    AmazonEKSClusterPolicy             = "cluster"
    AmazonEKSWorkerNodePolicy          = "node"
    AmazonEKS_CNI_Policy               = "node"
    AmazonEC2ContainerRegistryPullOnly = "node"
    AmazonSSMManagedInstanceCore       = "node"
  }
  role       = aws_iam_role.service[each.value].name
  policy_arn = "arn:aws:iam::aws:policy/${each.key}"
}

resource "aws_eks_cluster" "this" {
  name                          = local.name
  version                       = var.kubernetes_version
  role_arn                      = aws_iam_role.service["cluster"].arn
  bootstrap_self_managed_addons = false
  access_config {
    authentication_mode                         = "API"
    bootstrap_cluster_creator_admin_permissions = true
  }
  upgrade_policy {
    support_type = "STANDARD"
  }
  vpc_config {
    subnet_ids              = aws_subnet.this[*].id
    endpoint_private_access = true # the node joins through this one
    endpoint_public_access  = true
    public_access_cidrs     = [var.api_cidr]
  }
  depends_on = [aws_iam_role_policy_attachment.service, aws_route_table_association.this]
}

# One node that nobody manages for us. A managed node group makes an instance
# profile of its own, and an organization can allow only approved ones. This
# one is managed by Systems Manager, and its name says so. Whether a managed
# node group works in such an organization was not tried.

resource "aws_iam_instance_profile" "node" {
  name = "${local.name}-node-SSM"
  role = aws_iam_role.service["node"].name
}

resource "aws_eks_access_entry" "node" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.service["node"].arn
  type          = "EC2_LINUX"
}

resource "aws_launch_template" "node" {
  name = local.name
  dynamic "tag_specifications" { # default_tags do not reach what a launch creates
    for_each = ["instance", "network-interface", "volume"]
    content {
      resource_type = tag_specifications.value
      tags          = local.tags
    }
  }
}

resource "aws_instance" "node" {
  ami                    = data.aws_ami.node.id
  instance_type          = "t4g.medium" # smaller ones have no room for the pods
  subnet_id              = aws_subnet.this[0].id
  vpc_security_group_ids = [aws_eks_cluster.this.vpc_config[0].cluster_security_group_id]
  iam_instance_profile   = aws_iam_instance_profile.node.name
  launch_template {
    id      = aws_launch_template.node.id
    version = aws_launch_template.node.latest_version
  }
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
  root_block_device {
    encrypted   = true
    volume_type = "gp3"
    volume_size = 20
  }
  user_data = <<-YAML
    ---
    apiVersion: node.eks.aws/v1alpha1
    kind: NodeConfig
    spec:
      cluster:
        name: ${aws_eks_cluster.this.name}
        apiServerEndpoint: ${aws_eks_cluster.this.endpoint}
        certificateAuthority: ${aws_eks_cluster.this.certificate_authority[0].data}
        cidr: ${aws_eks_cluster.this.kubernetes_network_config[0].service_ipv4_cidr}
  YAML
  tags = {
    Name                                  = "${local.name}-node"
    "kubernetes.io/cluster/${local.name}" = "owned"
  }
  depends_on = [aws_eks_access_entry.node, aws_eks_addon.this["vpc-cni"], aws_vpc_endpoint.gateway, aws_vpc_endpoint.interface]
}

# Add-ons. coredns stays behind the default on purpose.

resource "aws_eks_addon" "this" {
  for_each     = toset(["vpc-cni", "kube-proxy", "eks-pod-identity-agent"])
  cluster_name = aws_eks_cluster.this.name
  addon_name   = each.key
}

resource "aws_eks_addon" "coredns" {
  cluster_name         = aws_eks_cluster.this.name
  addon_name           = "coredns"
  addon_version        = var.coredns_version
  configuration_values = jsonencode({ replicaCount = 1 })
  depends_on           = [aws_instance.node]
}

# Roles for pods, without any permission: one through EKS Pod Identity, one
# named by an annotation.

resource "aws_iam_role" "pod" {
  for_each = toset(["identity", "annotated"])
  name     = "${local.name}-pod-${each.key}"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { Service = "pods.eks.amazonaws.com" } }]
  })
}

resource "aws_eks_pod_identity_association" "this" {
  cluster_name    = aws_eks_cluster.this.name
  namespace       = "shop"
  service_account = "web"
  role_arn        = aws_iam_role.pod["identity"].arn
}

# Hold exactly what `bornage policy` prints, to prove that it is enough. The
# access entry puts them into the group that the README names.

resource "aws_iam_role" "reader" {
  for_each             = var.policy_files
  name                 = "${local.name}-reader-${each.key}"
  max_session_duration = 14400
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = var.principal } }]
  })
}

resource "aws_iam_role_policy" "reader" {
  for_each = var.policy_files
  name     = "bornage"
  role     = aws_iam_role.reader[each.key].name
  policy   = file(each.value)
}

resource "aws_iam_role_policy_attachment" "reader" { # for `vulnerable --scan`, not part of `bornage policy`
  role       = aws_iam_role.reader["optional"].name
  policy_arn = "arn:aws:iam::aws:policy/AmazonEC2ContainerRegistryPullOnly"
}

resource "aws_eks_access_entry" "reader" {
  for_each          = aws_iam_role.reader
  cluster_name      = aws_eks_cluster.this.name
  principal_arn     = each.value.arn
  kubernetes_groups = ["bornage-readers"]
}

output "want" {
  description = "Known answers for the checks"
  value = {
    cluster  = aws_eks_cluster.this.name
    instance = aws_instance.node.id
    roles    = { for k, v in aws_iam_role.pod : k => v.name }
    readers  = { for k, v in aws_iam_role.reader : k => v.arn }
  }
}
