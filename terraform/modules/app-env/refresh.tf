# =====================================================================================
# Keep the running container's credentials fresh.
#  - The moment Secrets Manager reports a successful rotation, EventBridge runs the refresh document.
#  - A weekly association is the safety net if that event is ever missed.
# =====================================================================================

data "aws_iam_policy_document" "events_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

data "aws_iam_policy_document" "events_refresh" {
  statement {
    sid       = "RunOnlyTheRefreshDocument"
    actions   = ["ssm:SendCommand"]
    resources = [aws_ssm_document.refresh.arn]
  }
  statement {
    sid       = "OnlyOnThisEnvironmentsInstances"
    actions   = ["ssm:SendCommand"]
    resources = ["arn:${local.partition}:ec2:${var.region}:${local.account_id}:instance/*"]
    condition {
      test     = "StringEquals"
      variable = "ssm:resourceTag/Environment"
      values   = [var.environment]
    }
  }
}

resource "aws_iam_role" "events_refresh" {
  name                 = "${local.name}-events-refresh"
  assume_role_policy   = data.aws_iam_policy_document.events_trust.json
  permissions_boundary = var.boundary_arn
}

resource "aws_iam_role_policy" "events_refresh" {
  name   = "send-refresh-command"
  role   = aws_iam_role.events_refresh.id
  policy = data.aws_iam_policy_document.events_refresh.json
}

resource "aws_cloudwatch_event_rule" "secret_rotated" {
  name        = "${local.name}-secret-rotated"
  description = "A Secrets Manager rotation succeeded: restart the app on its current image to pick up the new credentials"
  event_pattern = jsonencode({
    source        = ["aws.secretsmanager"]
    "detail-type" = ["AWS Service Event via CloudTrail"]
    detail        = { eventName = ["RotationSucceeded"] }
  })
}

resource "aws_cloudwatch_event_target" "refresh" {
  rule     = aws_cloudwatch_event_rule.secret_rotated.name
  arn      = aws_ssm_document.refresh.arn
  role_arn = aws_iam_role.events_refresh.arn
  run_command_targets {
    key    = "tag:Environment"
    values = [var.environment]
  }
}

resource "aws_ssm_association" "weekly_refresh" {
  name                = aws_ssm_document.refresh.name
  association_name    = "${local.name}-weekly-refresh"
  schedule_expression = "cron(30 3 ? * SUN *)"
  targets {
    key    = "tag:Environment"
    values = [var.environment]
  }
}
