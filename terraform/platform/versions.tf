terraform {
  required_version = ">= 1.10.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.0"
    }
  }

  # Remote, encrypted, versioned state with native S3 locking.
  # Account-specific values are supplied at init time so nothing sensitive lives in git:
  #   terraform init -backend-config="bucket=<state_bucket>" \
  #                  -backend-config="region=<region>" -backend-config="kms_key_id=<state_kms_key_arn>"
  backend "s3" {
    key          = "platform/terraform.tfstate"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { Project = var.project, ManagedBy = "terraform", Stack = "platform" }
  }
}
