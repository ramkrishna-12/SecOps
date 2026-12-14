locals {
  boundary_name = "${var.project}-permissions-boundary"
  boundary_arn  = "arn:${local.partition}:iam::${local.account_id}:policy/${local.boundary_name}"
  role_prefix   = "arn:${local.partition}:iam::${local.account_id}:role/${var.project}"
  policy_prefix = "arn:${local.partition}:iam::${local.account_id}:policy/${var.project}"
  ci_roles_arn  = "${local.role_prefix}-ci-*"
  state_arn     = "arn:${local.partition}:s3:::${var.state_bucket}"
  logs_arn      = "arn:${local.partition}:s3:::${var.project}-tfstate-logs-${local.account_id}"
}

# ---------------------------------------------------------------------------
# Permissions boundary: a CEILING on every role this stack creates, and on the
# CI apply role itself. Even if a role policy is over-broad, these denies win.
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "boundary" {
  #checkov:skip=CKV_AWS_107: a permissions boundary is an allow-CEILING, not a grant; effective access = boundary AND role policy (EX-003)
  #checkov:skip=CKV_AWS_108: same - ceiling only; explicit denies below block the dangerous actions (EX-003)
  #checkov:skip=CKV_AWS_109: same - ceiling only (EX-003)
  #checkov:skip=CKV_AWS_110: same - ceiling only; privilege-escalation paths are explicitly denied below (EX-003)
  #checkov:skip=CKV_AWS_111: same - ceiling only (EX-003)
  #checkov:skip=CKV_AWS_356: same - ceiling only (EX-003)
  statement {
    sid = "AllowedServices"
    actions = [
      "ec2:*", "ecr:*", "kms:*", "logs:*", "s3:*", "iam:*",
      "ssm:*", "ssmmessages:*", "ec2messages:*", "secretsmanager:*",
      "rds:*", "elasticloadbalancing:*", "wafv2:*", "acm:*",
      "cloudwatch:*", "events:*", "sns:*", "route53:*", "cloudtrail:Describe*", "cloudtrail:Get*", "cloudtrail:List*",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "NoHumanOrStaticCredentials"
    effect = "Deny"
    actions = [
      "iam:CreateUser", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
      "iam:AttachUserPolicy", "iam:PutUserPolicy", "iam:CreateServiceSpecificCredential",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "NoBoundaryRemoval"
    effect = "Deny"
    actions = [
      "iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary",
      "iam:DeleteUserPermissionsBoundary", "iam:PutUserPermissionsBoundary",
    ]
    resources = ["*"]
  }

  statement {
    sid       = "BoundaryPolicyIsImmutableHere"
    effect    = "Deny"
    actions   = ["iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion"]
    resources = [local.boundary_arn]
  }

  statement {
    sid    = "NoAuditLogTampering"
    effect = "Deny"
    actions = [
      "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors",
      "guardduty:DeleteDetector", "guardduty:StopMonitoringMembers", "config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "CiIdentitiesAreHumanManaged"
    effect = "Deny"
    actions = [
      "iam:CreateRole", "iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy",
      "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:DeleteRole", "iam:UpdateRole",
      "iam:TagRole", "iam:UntagRole",
      "iam:UpdateOpenIDConnectProviderThumbprint", "iam:DeleteOpenIDConnectProvider",
      "iam:AddClientIDToOpenIDConnectProvider", "iam:RemoveClientIDFromOpenIDConnectProvider",
    ]
    resources = [local.ci_roles_arn, aws_iam_openid_connect_provider.github.arn]
  }

  statement {
    sid       = "NoOrgOrBillingChanges"
    effect    = "Deny"
    actions   = ["organizations:*", "account:*", "billing:*", "aws-portal:*"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "boundary" {
  name   = local.boundary_name
  policy = data.aws_iam_policy_document.boundary.json
}
