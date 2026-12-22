output "state_bucket" { value = aws_s3_bucket.state.bucket }
output "state_kms_key_arn" { value = aws_kms_key.state.arn }
output "state_kms_key_id" { value = aws_kms_key.state.key_id }
output "region" { value = var.region }
output "alert_topic_arn" {
  description = "Set as GitHub repository variable ALERT_TOPIC_ARN (the platform stack's alarms publish here)"
  value       = aws_sns_topic.alerts.arn
}
output "cloudtrail_log_group" { value = aws_cloudwatch_log_group.trail.name }
output "cloudtrail_bucket" { value = aws_s3_bucket.trail.bucket }
output "backup_vault" { value = aws_backup_vault.main.name }
output "backup_role_arn" { value = aws_iam_role.backup.arn }
