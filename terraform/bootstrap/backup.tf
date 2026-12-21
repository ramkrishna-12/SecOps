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
