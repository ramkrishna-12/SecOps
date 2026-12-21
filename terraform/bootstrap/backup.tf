# =====================================================================================
# Backups (spec 14). Separate from the workload account-of-record on purpose:
#  - lives in the human-applied stack: no workload role, no CI role (all bounded away from
#    the `backup:*` API) can touch the vault;
#  - outlives `terraform destroy` of the environments, so a torn-down database can be restored;
#  - recovery points cannot be deleted without an MFA-authenticated session.
# RDS ALSO keeps its own 7-day automated backups with point-in-time recovery (RPO ~5 min).
# =====================================================================================

data "aws_iam_policy_document" "backup_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["backup.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "backup" {
  name               = "${var.project}-aws-backup"
  assume_role_policy = data.aws_iam_policy_document.backup_trust.json
}

resource "aws_iam_role_policy_attachment" "backup" {
  for_each = toset([
    "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup",
    "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForRestores",
  ])
  role       = aws_iam_role.backup.name
  policy_arn = each.value
}

resource "aws_backup_vault" "main" {
  name        = "${var.project}-vault"
  kms_key_arn = aws_kms_key.security.arn
}

data "aws_iam_policy_document" "vault" {
  statement {
    sid    = "NoDeletionWithoutMfa"
    effect = "Deny"
    actions = [
      "backup:DeleteRecoveryPoint", "backup:UpdateRecoveryPointLifecycle",
      "backup:PutBackupVaultAccessPolicy", "backup:DeleteBackupVault", "backup:DeleteBackupVaultAccessPolicy",
    ]
    resources = ["*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "BoolIfExists"
      variable = "aws:MultiFactorAuthPresent"
      values   = ["false"]
    }
  }
}

resource "aws_backup_vault_policy" "main" {
  backup_vault_name = aws_backup_vault.main.name
  policy            = data.aws_iam_policy_document.vault.json
}

resource "aws_backup_vault_notifications" "main" {
  backup_vault_name   = aws_backup_vault.main.name
  sns_topic_arn       = aws_sns_topic.alerts.arn
  backup_vault_events = ["BACKUP_JOB_FAILED", "RESTORE_JOB_FAILED", "COPY_JOB_FAILED"]
  depends_on          = [aws_sns_topic_policy.alerts]
}

resource "aws_backup_plan" "daily" {
  #checkov:skip=CKV_AWS_166: cross-region copy not required at demo scale; the vault is KMS-encrypted and deletion needs MFA (EX-005)
  name = "${var.project}-daily"
  rule {
    rule_name                = "daily-35-days"
    target_vault_name        = aws_backup_vault.main.name
    schedule                 = "cron(0 20 * * ? *)" # 01:30 IST
    start_window             = 60
    completion_window        = 240
    enable_continuous_backup = false
    lifecycle {
      delete_after = 35
    }
  }
}

# Anything tagged Backup=daily (the RDS instances carry it) is protected automatically.
resource "aws_backup_selection" "tagged" {
  name         = "tagged-backup-daily"
  iam_role_arn = aws_iam_role.backup.arn
  plan_id      = aws_backup_plan.daily.id
  selection_tag {
    type  = "STRINGEQUALS"
    key   = "Backup"
    value = "daily"
  }
}
