# What the harder evaluation questions ask about: resources nothing uses, a
# busy subnet, a subnet on the main route table and a second Region.

variable "second_region" {
  type    = string
  default = "sa-east-1"
}

# Unused resources. None of these is referenced by anything else.

resource "aws_security_group" "unused" {
  name   = "${local.name}-unused"
  vpc_id = aws_vpc.this.id
}

resource "aws_ebs_volume" "spare" {
  availability_zone = local.azs[0]
  encrypted         = true
  size              = 3
  type              = "gp3"
}

resource "aws_internet_gateway" "spare" {
  tags = { Name = "${local.name}-spare" }
}

resource "aws_lb_target_group" "idle" {
  name     = "${local.name}-idle"
  port     = 80
  protocol = "HTTP"
  vpc_id   = aws_vpc.this.id
}

resource "aws_lb" "idle" {
  name               = "${local.name}-idle"
  internal           = true
  load_balancer_type = "network"
  subnets            = [aws_subnet.private[0].id]
}

# A group that only a launch template names. bornage does not read launch
# templates, so it calls this one unused.

resource "aws_security_group" "template" {
  name   = "${local.name}-template"
  vpc_id = aws_vpc.this.id
}

resource "aws_launch_template" "cold" {
  name_prefix            = "${local.name}-cold"
  image_id               = data.aws_ami.this.id
  instance_type          = "t4g.nano"
  vpc_security_group_ids = [aws_security_group.template.id]
}

# A group that names another one in an outbound rule only.

resource "aws_security_group" "sender" {
  name   = "${local.name}-sender"
  vpc_id = aws_vpc.this.id
  egress {
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]
  }
}

# A busy subnet, and one that falls back to the main route table.

resource "aws_network_interface" "crowd" {
  count           = 30
  subnet_id       = aws_subnet.private[0].id
  security_groups = [aws_security_group.app.id]
}

resource "aws_default_route_table" "this" {
  default_route_table_id = aws_vpc.this.default_route_table_id
  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.this.id
  }
}

resource "aws_subnet" "fallback" {
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(aws_vpc.this.cidr_block, 8, 20)
  availability_zone = local.azs[0]
}

resource "aws_network_interface" "fallback" {
  subnet_id       = aws_subnet.fallback.id
  security_groups = [aws_security_group.sender.id]
}

# Second Region

data "aws_availability_zones" "second" {
  region = var.second_region
  state  = "available"
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

resource "aws_vpc" "second" {
  region     = var.second_region
  cidr_block = "10.78.0.0/16"
  tags       = { Name = "${local.name}-second" }
}

resource "aws_internet_gateway" "second" {
  region = var.second_region
  vpc_id = aws_vpc.second.id
}

resource "aws_default_route_table" "second" {
  region                 = var.second_region
  default_route_table_id = aws_vpc.second.default_route_table_id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.second.id
  }
}

resource "aws_route_table" "closed" {
  region = var.second_region
  vpc_id = aws_vpc.second.id
}

resource "aws_subnet" "second" { # 0 and 1 use the main route table, 2 has its own without a way out
  count             = 3
  region            = var.second_region
  vpc_id            = aws_vpc.second.id
  cidr_block        = cidrsubnet(aws_vpc.second.cidr_block, 8, count.index)
  availability_zone = data.aws_availability_zones.second.names[0]
}

resource "aws_route_table_association" "closed" {
  region         = var.second_region
  subnet_id      = aws_subnet.second[2].id
  route_table_id = aws_route_table.closed.id
}

resource "aws_ebs_volume" "second" {
  count             = 2
  region            = var.second_region
  availability_zone = data.aws_availability_zones.second.names[0]
  encrypted         = true
  size              = 4 + count.index
  type              = "gp3"
}

resource "aws_eip" "second" {
  region = var.second_region
  domain = "vpc"
}

# Certificates with later expiry dates, one per Region and one far away.

locals {
  later = {
    soon   = { region = var.region, days = 50 }
    second = { region = var.second_region, days = 60 }
    far    = { region = var.second_region, days = 300 }
  }
}

resource "tls_private_key" "later" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "later" {
  for_each              = local.later
  private_key_pem       = tls_private_key.later.private_key_pem
  validity_period_hours = each.value.days * 24
  allowed_uses          = ["digital_signature", "server_auth"]
  dns_names             = ["${each.key}.example.com"]
  subject {
    common_name = "${each.key}.example.com"
  }
}

resource "aws_acm_certificate" "later" {
  for_each         = local.later
  region           = each.value.region
  private_key      = tls_private_key.later.private_key_pem
  certificate_body = tls_self_signed_cert.later[each.key].cert_pem
}

output "harder_facts" {
  description = "Known answers for the questions in the second half of eval/questions.json"
  value = {
    second_vpc      = aws_vpc.second.id
    interface       = aws_network_interface.fallback.id
    template_group  = aws_security_group.template.id
    unused_groups   = [aws_security_group.unused.id, aws_security_group.template.id]
    unattached_size = aws_ebs_volume.orphan.size + aws_ebs_volume.spare.size + sum(aws_ebs_volume.second[*].size)
    orphans         = [aws_ebs_volume.orphan.id, aws_ebs_volume.spare.id]
    idle_ips        = [aws_eip.idle.public_ip, aws_eip.second.public_ip]
    second_public   = slice(aws_subnet.second[*].id, 0, 2)
    app_mentions    = [aws_security_group.data.id, aws_security_group.sender.id]
    lonely_targets  = [aws_lb_target_group.idle.name]
    lonely_balancer = [aws_lb.idle.name]
    later_certs     = ["soon.example.com", "second.example.com"]
    subnet_users    = [aws_lb.this.name, aws_lb.idle.name, aws_vpc_endpoint.logs.id]
    templates       = [aws_launch_template.cold.name]
  }
}
