variable "region" {
  type    = string
  default = "ap-south-1"
}
variable "project" {
  type    = string
  default = "secure-devsecops"
}
variable "github_owner" {
  description = "GitHub user/org that owns the repo (OIDC trust is pinned to it)."
  type        = string
}
variable "github_repo" {
  description = "Repository name (OIDC trust is pinned to it)."
  type        = string
}
variable "state_bucket" {
  description = "Name of the Terraform state bucket (from bootstrap output)."
  type        = string
}
variable "state_kms_key_arn" {
  description = "KMS key ARN protecting the state (from bootstrap output)."
  type        = string
}
variable "vpc_cidr" {
  type    = string
  default = "10.20.0.0/16"
}
variable "azs" {
  description = "Exactly two availability zones."
  type        = list(string)
  default     = ["ap-south-1a", "ap-south-1b"]
  validation {
    condition     = length(var.azs) == 2
    error_message = "Provide exactly two AZs."
  }
}
variable "enable_interface_endpoints" {
  description = "Private AWS API endpoints (billed hourly). Set false between demos; app/db subnets have NO internet route."
  type        = bool
  default     = true
}
variable "log_retention_days" {
  type    = number
  default = 365
}
variable "ecr_force_delete" {
  description = "Allow terraform destroy to delete the ECR repo even if it contains images."
  type        = bool
  default     = false
}

variable "environments" {
  description = "Runtime environments to build. Use [\"staging\"] between demos to halve the cost."
  type        = set(string)
  default     = ["staging", "production"]
  validation {
    condition     = alltrue([for e in var.environments : contains(["staging", "production"], e)])
    error_message = "environments may only contain staging and/or production."
  }
}
variable "domain_names" {
  description = "Optional public DNS name per environment (needs route53_zone_id). Empty = demo mode, self-signed certificate."
  type        = map(string)
  default     = {}
}
variable "route53_zone_id" {
  type    = string
  default = ""
}
variable "instance_type" {
  type    = string
  default = "t3.micro"
}
variable "db_instance_class" {
  type    = string
  default = "db.t4g.micro"
}
variable "deletion_protection" {
  description = "ALB + RDS deletion protection. Set true for any long-lived environment."
  type        = bool
  default     = false
}
variable "skip_final_snapshot" {
  type    = bool
  default = true
}
variable "alert_topic_arn" {
  description = "SNS topic from the bootstrap stack (output alert_topic_arn). Alarms without a destination are useless, so this is required."
  type        = string
  validation {
    condition     = can(regex("^arn:aws[a-z-]*:sns:", var.alert_topic_arn))
    error_message = "alert_topic_arn must be an SNS topic ARN."
  }
}
