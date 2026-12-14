# ---- Account-level pieces the runtime needs -----------------------------------------------------

# Session Manager: every administrative session is logged to an encrypted log group,
# idle sessions expire, and there is no shared account.
resource "aws_cloudwatch_log_group" "ssm_sessions" {
  name              = "/${var.project}/ssm-sessions"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.platform.arn
}

resource "aws_ssm_document" "session_preferences" {
  #checkov:skip=CKV_AWS_112: sessions are TLS 1.2 encrypted by default and fully logged to a KMS-encrypted log group; a session KMS key would add kms grants for every human admin that I cannot validate here (EX-006)
  name            = "SSM-SessionManagerRunShell"
  document_type   = "Session"
  document_format = "JSON"
  content = jsonencode({
    schemaVersion = "1.0"
    description   = "Session Manager preferences: logged, time-limited, no shared accounts"
    sessionType   = "Standard_Stream"
    inputs = {
      s3BucketName                = ""
      s3KeyPrefix                 = ""
      s3EncryptionEnabled         = true
      cloudWatchLogGroupName      = aws_cloudwatch_log_group.ssm_sessions.name
      cloudWatchEncryptionEnabled = true
      cloudWatchStreamingEnabled  = true
      idleSessionTimeout          = "20"
      maxSessionDuration          = "60"
      runAsEnabled                = false
      runAsDefaultUser            = ""
      shellProfile                = { linux = "", windows = "" }
    }
  })
}

# WAF can only deliver to log groups that carry this resource policy.
data "aws_iam_policy_document" "waf_logs" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["arn:${local.partition}:logs:${var.region}:${local.account_id}:log-group:aws-waf-logs-*:*"]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:logs:${var.region}:${local.account_id}:*"]
    }
  }
}

resource "aws_cloudwatch_log_resource_policy" "waf" {
  policy_name     = "${var.project}-waf-log-delivery"
  policy_document = data.aws_iam_policy_document.waf_logs.json
}

# ---- One complete, isolated stack per environment ------------------------------------------------
module "env" {
  source   = "../modules/app-env"
  for_each = var.environments

  project     = var.project
  environment = each.key
  region      = var.region

  vpc_id            = aws_vpc.main.id
  public_subnet_ids = aws_subnet.public[*].id
  app_subnet_ids    = aws_subnet.app[*].id
  db_subnet_ids     = aws_subnet.db[*].id

  kms_key_arn                 = aws_kms_key.platform.arn
  boundary_arn                = aws_iam_policy.boundary.arn
  ecr_repository_arn          = aws_ecr_repository.app.arn
  ecr_repository_url          = aws_ecr_repository.app.repository_url
  s3_prefix_list_id           = aws_vpc_endpoint.s3.prefix_list_id
  endpoints_security_group_id = aws_security_group.endpoints.id
  endpoints_enabled           = var.enable_interface_endpoints
  session_log_group_arn       = aws_cloudwatch_log_group.ssm_sessions.arn
  alert_topic_arn             = var.alert_topic_arn
  trusted_proxy_cidrs         = local.public_cidrs

  instance_type       = var.instance_type
  db_instance_class   = var.db_instance_class
  domain_name         = lookup(var.domain_names, each.key, "")
  route53_zone_id     = var.route53_zone_id
  log_retention_days  = var.log_retention_days
  deletion_protection = var.deletion_protection
  skip_final_snapshot = var.skip_final_snapshot

  depends_on = [aws_vpc_endpoint.interface, aws_cloudwatch_log_resource_policy.waf, aws_ssm_document.session_preferences]
}
