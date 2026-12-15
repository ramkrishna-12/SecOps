variable "name" { type = string }
variable "oidc_provider_arn" { type = string }
variable "allowed_subs" {
  description = "Exact GitHub OIDC `sub` claims allowed to assume this role (no wildcards)."
  type        = list(string)
  validation {
    condition     = length(var.allowed_subs) > 0 && alltrue([for s in var.allowed_subs : !strcontains(s, "*")])
    error_message = "allowed_subs must be non-empty and must not contain wildcards."
  }
}
variable "policy_json" { type = string }
variable "permissions_boundary_arn" {
  type    = string
  default = null
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [var.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = var.allowed_subs
    }
  }
}

resource "aws_iam_role" "this" {
  name                 = var.name
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  permissions_boundary = var.permissions_boundary_arn
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "this" {
  name   = "${var.name}-policy"
  role   = aws_iam_role.this.id
  policy = var.policy_json
}

output "arn" { value = aws_iam_role.this.arn }
output "name" { value = aws_iam_role.this.name }
