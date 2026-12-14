variable "project" { type = string }
variable "environment" { type = string }
variable "region" { type = string }

variable "vpc_id" { type = string }
variable "public_subnet_ids" { type = list(string) }
variable "app_subnet_ids" { type = list(string) }
variable "db_subnet_ids" { type = list(string) }

variable "kms_key_arn" { type = string }
variable "boundary_arn" { type = string }
variable "ecr_repository_arn" { type = string }
variable "ecr_repository_url" { type = string }
variable "s3_prefix_list_id" { type = string }
variable "endpoints_security_group_id" { type = string }
variable "endpoints_enabled" {
  description = "Private AWS API endpoints must exist: the app subnet has no internet route."
  type        = bool
}
variable "session_log_group_arn" { type = string }

variable "instance_type" {
  type    = string
  default = "t3.micro"
}
variable "db_instance_class" {
  type    = string
  default = "db.t4g.micro"
}
variable "db_multi_az" {
  type    = bool
  default = false
}
variable "domain_name" {
  description = "Public DNS name for the ALB. Empty = demo mode with a self-signed certificate."
  type        = string
  default     = ""
}
variable "route53_zone_id" {
  type    = string
  default = ""
}
variable "log_retention_days" {
  type    = number
  default = 365
}
variable "deletion_protection" {
  description = "ALB + RDS deletion protection. Turn ON for anything long-lived."
  type        = bool
  default     = false
}
variable "skip_final_snapshot" {
  type    = bool
  default = true
}
variable "secret_recovery_days" {
  description = "0 = delete immediately (lets a demo environment be recreated the same day)."
  type        = number
  default     = 0
}

variable "alert_topic_arn" {
  description = "SNS topic (created in the bootstrap stack) that every alarm publishes to."
  type        = string
  validation {
    condition     = can(regex("^arn:aws[a-z-]*:sns:", var.alert_topic_arn))
    error_message = "alert_topic_arn must be an SNS topic ARN (bootstrap output alert_topic_arn)."
  }
}
variable "trusted_proxy_cidrs" {
  description = "CIDRs of the load balancer subnets. Only these may set X-Forwarded-For (rate limits and audit logs use the real client IP)."
  type        = list(string)
}
