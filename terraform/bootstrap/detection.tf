# ---- Managed threat detection + event-driven alerts --------------------------------------------------------

resource "aws_guardduty_detector" "main" {
  #checkov:skip=CKV2_AWS_3: that check is about AWS Organizations-wide enablement; this is a single account (EX-005)
  count                        = var.enable_guardduty ? 1 : 0
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
}

resource "aws_guardduty_detector_feature" "features" {
  for_each    = var.enable_guardduty ? toset(["S3_DATA_EVENTS", "EBS_MALWARE_PROTECTION", "RDS_LOGIN_EVENTS"]) : toset([])
  detector_id = aws_guardduty_detector.main[0].id
  name        = each.key
  status      = "ENABLED"
}

# Finds resources shared outside the account (public S3 buckets, cross-account roles/keys...).
resource "aws_accessanalyzer_analyzer" "account" {
  analyzer_name = "${var.project}-account"
  type          = "ACCOUNT"
}

locals {
  detection_rules = {
    guardduty-findings = {
      description = "GuardDuty finding of medium severity or higher"
      pattern = jsonencode({
        source        = ["aws.guardduty"]
        "detail-type" = ["GuardDuty Finding"]
        detail        = { severity = [{ numeric = [">=", 4] }] }
      })
    }
    access-analyzer-findings = {
      description = "A resource is now shared outside the account (public S3 exposure, cross-account access)"
      pattern = jsonencode({
        source        = ["aws.access-analyzer"]
        "detail-type" = ["Access Analyzer Finding"]
        detail        = { status = ["ACTIVE"] }
      })
    }
    ecr-critical-vulnerability = {
      description = "ECR scan found a CRITICAL vulnerability in a pushed image"
      pattern = jsonencode({
        source        = ["aws.ecr"]
        "detail-type" = ["ECR Image Scan"]
        detail        = { "finding-severity-counts" = { CRITICAL = [{ exists = true }] } }
      })
    }
    backup-or-restore-failed = {
      description = "AWS Backup job failed"
      pattern = jsonencode({
        source        = ["aws.backup"]
        "detail-type" = ["Backup Job State Change", "Restore Job State Change", "Copy Job State Change"]
        detail        = { state = ["FAILED", "EXPIRED", "ABORTED"] }
      })
    }
  }
}

resource "aws_cloudwatch_event_rule" "detect" {
  for_each      = local.detection_rules
  name          = "${var.project}-${each.key}"
  description   = "${each.value.description}. Runbook: docs/runbooks/alert-response.md#${each.key}"
  event_pattern = each.value.pattern
}

resource "aws_cloudwatch_event_target" "detect" {
  for_each = local.detection_rules
  rule     = aws_cloudwatch_event_rule.detect[each.key].name
  arn      = aws_sns_topic.alerts.arn
}
