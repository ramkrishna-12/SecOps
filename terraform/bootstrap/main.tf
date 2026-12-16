data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  state_name = "${var.project}-tfstate-${local.account_id}"
  logs_name  = "${var.project}-tfstate-logs-${local.account_id}"
  deny_http  = "DenyInsecureTransport"
}

# ---- KMS key for state encryption ------------------------------------------
data "aws_iam_policy_document" "state_kms" {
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
}
