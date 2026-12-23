# One private repository for the live check of `bornage vulnerable -t`. Not an
# example to copy. See ../README.md. Destroy it the same day.
#
# It changes no setting of the registry. Whether Amazon Inspector or basic
# scanning looks at the images is up to the account.

terraform {
  required_version = ">= 1.11"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 6.0" }
  }
}

variable "profile" {
  type        = string
  description = "AWS profile that may create the repository"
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

provider "aws" {
  profile             = var.profile
  region              = var.region
  allowed_account_ids = [var.account]
  default_tags {
    tags = merge({ sandbox = "bornage" }, var.tags)
  }
}

resource "aws_ecr_repository" "this" {
  name         = "bornage/sandbox"
  force_delete = true # the images go with it
}

output "repository" {
  value = aws_ecr_repository.this.repository_url
}
