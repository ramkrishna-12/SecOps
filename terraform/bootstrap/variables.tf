variable "region" {
  type    = string
  default = "ap-south-1"
}
variable "project" {
  type    = string
  default = "secure-devsecops"
}
variable "alert_email" {
  description = "Where security alarms are sent. The subscription must be confirmed by clicking the link AWS emails."
  type        = string
  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be a valid email address."
  }
}
variable "log_retention_days" {
  description = "Retention for the CloudTrail CloudWatch log group and audit S3 objects (spec 13.3: defined retention)."
  type        = number
  default     = 400
}
variable "enable_guardduty" {
  description = "Threat detection (30-day free trial, then billed per usage)."
  type        = bool
  default     = true
}
