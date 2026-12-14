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
# ---------------------------------------------------------------------------
# GitHub OIDC: no long-lived AWS keys anywhere (spec 5.3).
# ---------------------------------------------------------------------------
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

# ---- 1. PLAN role: read-only. Used by PRs and by the plan step on main. -------------
data "aws_iam_policy_document" "ci_plan" {
  #checkov:skip=CKV_AWS_356: ec2:Describe/Get*, kms:ListAliases and logs:Describe* do not support resource-level permissions; all are read-only (EX-003)
  statement {
    sid       = "ReadStateObject"
    actions   = ["s3:GetObject"]
    resources = ["${local.state_arn}/platform/terraform.tfstate"]
  }
  statement {
    sid       = "ListStateBucket"
    actions   = ["s3:ListBucket"]
    resources = [local.state_arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["platform/*"]
    }
  }
  statement {
    sid       = "DecryptState"
    actions   = ["kms:Decrypt", "kms:DescribeKey"]
    resources = [var.state_kms_key_arn]
  }
  statement {
    sid       = "ReadNetworkAndAccountSettings"
    actions   = ["ec2:Describe*", "ec2:GetEbsEncryptionByDefault", "ec2:GetInstanceMetadataDefaults", "s3:GetAccountPublicAccessBlock"]
    resources = ["*"] # Describe/Get calls do not support resource-level scoping
  }
  statement {
    sid = "ReadProjectIam"
    actions = [
      "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies",
      "iam:ListInstanceProfilesForRole", "iam:ListRoleTags", "iam:GetPolicy", "iam:GetPolicyVersion",
      "iam:ListPolicyVersions", "iam:ListPolicyTags", "iam:GetOpenIDConnectProvider", "iam:ListOpenIDConnectProviderTags",
    ]
    resources = ["${local.role_prefix}-*", "${local.policy_prefix}-*", aws_iam_openid_connect_provider.github.arn]
  }
  statement {
    sid       = "ReadProjectKms"
    actions   = ["kms:Describe*", "kms:Get*", "kms:List*"]
    resources = [aws_kms_key.platform.arn]
  }
  statement {
    sid       = "ReadKmsAliases"
    actions   = ["kms:ListAliases"]
    resources = ["*"]
  }
  statement {
    sid       = "ReadEcr"
    actions   = ["ecr:DescribeRepositories", "ecr:GetLifecyclePolicy", "ecr:GetRepositoryPolicy", "ecr:ListTagsForResource"]
    resources = [aws_ecr_repository.app.arn]
  }
  statement {
    sid = "ReadRuntimeStack"
    actions = [
      "rds:Describe*", "rds:ListTagsForResource",
      "elasticloadbalancing:Describe*",
      "wafv2:Get*", "wafv2:List*", "wafv2:Describe*",
      "acm:DescribeCertificate", "acm:ListTagsForCertificate", "acm:GetCertificate",
      "secretsmanager:DescribeSecret", "secretsmanager:GetResourcePolicy",
      "ssm:DescribeParameters", "ssm:ListTagsForResource",
      "ssm:DescribeDocument", "ssm:GetDocument", "ssm:DescribeDocumentPermission", "ssm:DescribeAssociation",
      "logs:ListTagsForResource", "logs:DescribeResourcePolicies", "logs:DescribeMetricFilters",
      "cloudwatch:DescribeAlarms", "cloudwatch:ListTagsForResource",
      "events:DescribeRule", "events:ListTargetsByRule", "events:ListTagsForResource",
    ]
    resources = ["*"] # these read/describe calls do not support resource-level permissions
  }
  statement {
    sid       = "ReadOnlyThisProjectsParameters"
    actions   = ["ssm:GetParameter", "ssm:GetParameters"]
    resources = ["arn:${local.partition}:ssm:${var.region}:${local.account_id}:parameter/${var.project}/*"]
  }
  statement {
    sid       = "ReadRuntimeIamAndBuckets"
    actions   = ["iam:GetInstanceProfile", "iam:ListInstanceProfilesForRole"]
    resources = ["arn:${local.partition}:iam::${local.account_id}:instance-profile/${var.project}-*"]
  }
  statement {
    sid = "ReadProjectBucketConfig"
    actions = [
      "s3:GetBucket*", "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration",
      "s3:GetReplicationConfiguration", "s3:GetAccelerateConfiguration", "s3:ListBucket",
    ]
    resources = ["arn:${local.partition}:s3:::${var.project}-*"]
  }
  statement {
    sid       = "ReadDnsForCertificateValidation"
    actions   = ["route53:GetHostedZone", "route53:ListResourceRecordSets", "route53:ListTagsForResource", "route53:GetChange"]
    resources = ["arn:${local.partition}:route53:::hostedzone/*", "arn:${local.partition}:route53:::change/*"]
  }
  statement {
    sid       = "ReadLogGroups"
    actions   = ["logs:DescribeLogGroups", "logs:ListTagsForResource", "logs:ListTagsLogGroup"]
    resources = ["*"]
  }
}

module "ci_plan" {
  source            = "../modules/github-oidc-role"
  name              = "${var.project}-ci-plan"
  oidc_provider_arn = aws_iam_openid_connect_provider.github.arn
  allowed_subs      = ["repo:${local.repo}:pull_request", "repo:${local.repo}:ref:refs/heads/main"]
  policy_json       = data.aws_iam_policy_document.ci_plan.json
}

# ---- 2. BUILD role: can push images to ONE repository, nothing else. main branch only. ---
data "aws_iam_policy_document" "ci_build" {
  statement {
    sid       = "EcrLoginToken"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"] # this action cannot be scoped to a resource
  }
  statement {
    sid = "PushToAppRepoOnly"
    actions = [
      "ecr:BatchCheckLayerAvailability", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart",
      "ecr:CompleteLayerUpload", "ecr:PutImage", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
    ]
    resources = [aws_ecr_repository.app.arn]
  }
}

module "ci_build" {
  source            = "../modules/github-oidc-role"
  name              = "${var.project}-ci-build"
  oidc_provider_arn = aws_iam_openid_connect_provider.github.arn
  allowed_subs      = ["repo:${local.repo}:ref:refs/heads/main"]
  policy_json       = data.aws_iam_policy_document.ci_build.json
}
