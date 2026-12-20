# =====================================================================================
# Detection foundation (spec 13). Lives in the HUMAN-applied bootstrap stack on purpose:
# a compromised CI pipeline must not be able to edit or delete the audit trail, the
# alarms, or the backups. It also survives `terraform destroy` of the demo environments.
# =====================================================================================

locals {
  trail_name      = "${var.project}-trail"
  trail_arn       = "arn:${data.aws_partition.current.partition}:cloudtrail:${var.region}:${local.account_id}:trail/${local.trail_name}"
  logs_arn_prefix = "arn:${data.aws_partition.current.partition}:logs:${var.region}:${local.account_id}"
}

data "aws_iam_policy_document" "security_kms" {
  #checkov:skip=CKV_AWS_109: key policy; "*" resource means "this key" and the account-root statement is the AWS-mandated admin grant (EX-003)
  #checkov:skip=CKV_AWS_111: same - key policy, resource "*" is the key itself (EX-003)
  #checkov:skip=CKV_AWS_356: same - key policy, resource "*" is the key itself (EX-003)
  statement {
    sid       = "AccountAdmin"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${local.account_id}:root"]
    }
  }
  statement {
    sid       = "CloudTrailEncryptsLogs"
    actions   = ["kms:GenerateDataKey*", "kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:${data.aws_partition.current.partition}:cloudtrail:*:${local.account_id}:trail/*"]
    }
  }
  statement {
    sid       = "CloudWatchLogsEncryptsLogGroups"
    actions   = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["logs.${var.region}.amazonaws.com"]
    }
    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["${local.logs_arn_prefix}:log-group:*"]
    }
  }
  statement {
    sid       = "AlarmsEventsAndBackupPublishToEncryptedTopic"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com", "events.amazonaws.com", "backup.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
  statement {
    sid       = "BackupServiceRoleUsesVaultKey"
    actions   = ["kms:CreateGrant", "kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.backup.arn]
    }
  }
}