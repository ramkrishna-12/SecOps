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

resource "aws_kms_key" "security" {
  description             = "${var.project} audit trail, alerting and backups"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = data.aws_iam_policy_document.security_kms.json
}

resource "aws_kms_alias" "security" {
  name          = "alias/${var.project}-security"
  target_key_id = aws_kms_key.security.key_id
}

# ---- CloudTrail bucket: write-only for the service, delete needs MFA ------------------------------
resource "aws_s3_bucket" "trail" {
  #checkov:skip=CKV_AWS_144: cross-region replication not required at demo scale; versioning + KMS + deny-delete cover integrity (EX-002)
  #checkov:skip=CKV2_AWS_62: event notifications not needed on the trail bucket (EX-002)
  bucket = "${var.project}-cloudtrail-${local.account_id}"
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "trail" {
  bucket = aws_s3_bucket.trail.id
  rule { object_ownership = "BucketOwnerEnforced" }
}

resource "aws_s3_bucket_versioning" "trail" {
  bucket = aws_s3_bucket.trail.id
  versioning_configuration { status = "Enabled" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id
  rule {
    bucket_key_enabled = true
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.security.arn
    }
  }
}

resource "aws_s3_bucket_logging" "trail" {
  bucket        = aws_s3_bucket.trail.id
  target_bucket = aws_s3_bucket.logs.id
  target_prefix = "cloudtrail-bucket-access/"
  depends_on    = [aws_s3_bucket_policy.logs]
}

resource "aws_s3_bucket_lifecycle_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id
  rule {
    id     = "retain-then-expire"
    status = "Enabled"
    filter {}
    expiration { days = var.log_retention_days }
    noncurrent_version_expiration { noncurrent_days = 90 }
    abort_incomplete_multipart_upload { days_after_initiation = 7 }
  }
}