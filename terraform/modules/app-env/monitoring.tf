# =====================================================================================
# Per-environment detection (spec 13.2): application audit events, edge, database, host.
# Every alarm publishes to the bootstrap-owned SNS topic; descriptions link to the runbook.
# =====================================================================================

resource "aws_cloudwatch_log_group" "os_auth" {
  name              = "/${var.project}/${var.environment}/os-auth"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
}

locals {
  runbook = "Runbook: docs/runbooks/alert-response.md#"

  # JSON audit events written by app/audit.py and shipped by the container log driver.
  app_filters = {
    failed-authentication = {
      description = "Repeated failed logins or rate-limited login attempts (brute force / credential stuffing)"
      threshold   = 10
      pattern     = "{ ($.event = \"auth.failure\") || ($.event = \"auth.rate_limited\") }"
    }
    admin-access-denied = {
      description = "A non-admin or non-MFA session tried an admin function (privilege-escalation attempt)"
      threshold   = 3
      pattern     = "{ ($.event = \"authz.denied\") && (($.reason = \"role\") || ($.reason = \"mfa_required\")) }"
    }
    authorization-denials-spike = {
      description = "Many authorization denials (probing other users' data, CSRF failures)"
      threshold   = 20
      pattern     = "{ $.event = \"authz.denied\" }"
    }
    invalid-session-tokens = {
      description = "Tampered or forged session tokens presented"
      threshold   = 5
      pattern     = "{ $.event = \"authn.rejected\" }"
    }
    mfa-activation-failures = {
      description = "Repeated wrong MFA codes while enrolling"
      threshold   = 3
      pattern     = "{ $.event = \"mfa.activation_failed\" }"
    }
  }

  # Standard CloudWatch metrics.
  infra_alarms = {
    alb-5xx-errors = {
      description = "The load balancer is returning 5xx errors"
      namespace   = "AWS/ApplicationELB"
      metric      = "HTTPCode_ELB_5XX_Count"
      statistic   = "Sum"
      dimensions  = { LoadBalancer = aws_lb.this.arn_suffix }
      period      = 300
      evaluation  = 1
      threshold   = 10
      operator    = "GreaterThanOrEqualToThreshold"
    }
    app-5xx-errors = {
      description = "The application is returning 5xx errors"
      namespace   = "AWS/ApplicationELB"
      metric      = "HTTPCode_Target_5XX_Count"
      statistic   = "Sum"
      dimensions  = { LoadBalancer = aws_lb.this.arn_suffix }
      period      = 300
      evaluation  = 1
      threshold   = 10
      operator    = "GreaterThanOrEqualToThreshold"
    }
    unhealthy-targets = {
      description = "The load balancer sees no healthy application target"
      namespace   = "AWS/ApplicationELB"
      metric      = "UnHealthyHostCount"
      statistic   = "Maximum"
      dimensions  = { LoadBalancer = aws_lb.this.arn_suffix, TargetGroup = aws_lb_target_group.app.arn_suffix }
      period      = 60
      evaluation  = 2
      threshold   = 1
      operator    = "GreaterThanOrEqualToThreshold"
    }
    waf-blocked-requests-spike = {
      description = "The WAF is blocking an unusual volume of requests (attack in progress?)"
      namespace   = "AWS/WAFV2"
      metric      = "BlockedRequests"
      statistic   = "Sum"
      dimensions  = { WebACL = aws_wafv2_web_acl.this.name, Rule = "ALL", Region = var.region }
      period      = 300
      evaluation  = 1
      threshold   = 100
      operator    = "GreaterThanOrEqualToThreshold"
    }
    database-cpu-high = {
      description = "Database CPU above 80% for 15 minutes"
      namespace   = "AWS/RDS"
      metric      = "CPUUtilization"
      statistic   = "Average"
      dimensions  = { DBInstanceIdentifier = aws_db_instance.this.identifier }
      period      = 300
      evaluation  = 3
      threshold   = 80
      operator    = "GreaterThanOrEqualToThreshold"
    }
    database-storage-low = {
      description = "Database free storage below 2 GiB"
      namespace   = "AWS/RDS"
      metric      = "FreeStorageSpace"
      statistic   = "Minimum"
      dimensions  = { DBInstanceIdentifier = aws_db_instance.this.identifier }
      period      = 300
      evaluation  = 1
      threshold   = 2147483648
      operator    = "LessThanThreshold"
    }
    host-status-check-failed = {
      description = "The application instance failed an EC2 status check"
      namespace   = "AWS/EC2"
      metric      = "StatusCheckFailed"
      statistic   = "Maximum"
      dimensions  = { InstanceId = aws_instance.app.id }
      period      = 60
      evaluation  = 2
      threshold   = 1
      operator    = "GreaterThanOrEqualToThreshold"
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "app" {
  for_each       = local.app_filters
  name           = "${local.name}-${each.key}"
  log_group_name = aws_cloudwatch_log_group.app.name
  pattern        = each.value.pattern
  metric_transformation {
    name          = each.key
    namespace     = "${var.project}/${var.environment}/App"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "app" {
  for_each            = local.app_filters
  alarm_name          = "${local.name}-${each.key}"
  alarm_description   = "${each.value.description}. ${local.runbook}${each.key}"
  namespace           = "${var.project}/${var.environment}/App"
  metric_name         = each.key
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = each.value.threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  actions_enabled     = true
  alarm_actions       = [var.alert_topic_arn]
  depends_on          = [aws_cloudwatch_log_metric_filter.app]
}

# Any failed login or any sshd activity at the OS level: there is no SSH daemon, so sshd lines are themselves an alert.
resource "aws_cloudwatch_log_metric_filter" "os_auth" {
  name           = "${local.name}-os-auth-failures"
  log_group_name = aws_cloudwatch_log_group.os_auth.name
  pattern        = "?\"Failed password\" ?\"Invalid user\" ?\"authentication failure\" ?\"Failed publickey\" ?\"sshd[\""
  metric_transformation {
    name          = "os-auth-failures"
    namespace     = "${var.project}/${var.environment}/Host"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "os_auth" {
  alarm_name          = "${local.name}-os-auth-failures"
  alarm_description   = "Operating-system authentication failure or sshd activity on a host with no SSH. ${local.runbook}os-auth-failures"
  namespace           = "${var.project}/${var.environment}/Host"
  metric_name         = "os-auth-failures"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  actions_enabled     = true
  alarm_actions       = [var.alert_topic_arn]
  depends_on          = [aws_cloudwatch_log_metric_filter.os_auth]
}

resource "aws_cloudwatch_metric_alarm" "infra" {
  for_each            = local.infra_alarms
  alarm_name          = "${local.name}-${each.key}"
  alarm_description   = "${each.value.description}. ${local.runbook}${each.key}"
  namespace           = each.value.namespace
  metric_name         = each.value.metric
  statistic           = each.value.statistic
  dimensions          = each.value.dimensions
  period              = each.value.period
  evaluation_periods  = each.value.evaluation
  threshold           = each.value.threshold
  comparison_operator = each.value.operator
  treat_missing_data  = "notBreaching"
  actions_enabled     = true
  alarm_actions       = [var.alert_topic_arn]
}
