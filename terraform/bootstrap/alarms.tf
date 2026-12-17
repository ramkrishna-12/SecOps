# =====================================================================================
# CloudTrail -> metric filters -> alarms -> SNS   (spec 13.2 mandatory detections)
# Every alarm's description points at its entry in docs/runbooks/alert-response.md.
# CloudWatch limits a filter pattern to 1024 characters; a precondition enforces it at plan time.
# =====================================================================================

locals {
  # Alarms that fire when any of a list of API calls is seen.
  event_groups = {
    iam-policy-changes = {
      description = "IAM policy or role-trust change (privilege escalation / unexpected permission change)"
      threshold   = 1
      events = [
        "DeleteGroupPolicy", "DeleteRolePolicy", "DeleteUserPolicy", "PutGroupPolicy", "PutRolePolicy",
        "PutUserPolicy", "CreatePolicy", "DeletePolicy", "CreatePolicyVersion", "DeletePolicyVersion",
        "SetDefaultPolicyVersion", "AttachRolePolicy", "DetachRolePolicy", "AttachUserPolicy",
        "DetachUserPolicy", "AttachGroupPolicy", "DetachGroupPolicy", "UpdateAssumeRolePolicy",
        "PutRolePermissionsBoundary", "DeleteRolePermissionsBoundary",
      ]
    }
    access-key-creation = {
      description = "Static credentials were created (this platform uses roles/OIDC only)"
      threshold   = 1
      events      = ["CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "CreateServiceSpecificCredential"]
    }
    audit-logging-changes = {
      description = "CloudTrail was created, changed, stopped or deleted (audit logging disabled?)"
      threshold   = 1
      events      = ["CreateTrail", "UpdateTrail", "DeleteTrail", "StartLogging", "StopLogging", "PutEventSelectors", "PutInsightSelectors"]
    }
    security-controls-disabled = {
      description = "A security control was disabled or deleted (GuardDuty, WAF, flow logs, KMS key, analyzer, alarms, backups)"
      threshold   = 1
      events = [
        "DeleteDetector", "StopMonitoringMembers", "DisassociateWebACL", "DeleteWebACL", "DeleteLoggingConfiguration",
        "DeleteFlowLogs", "DisableKey", "ScheduleKeyDeletion", "DisableKeyRotation", "DeleteAnalyzer",
        "DeleteAlarms", "DisableAlarmActions", "DeleteMetricFilter", "DeleteBackupVaultAccessPolicy",
        "DeleteBackupPlan", "DeleteRecoveryPoint", "DeleteBackupVault", "DeleteDBInstanceAutomatedBackup",
        "DeleteBucketEncryption",
      ]
    }
    s3-exposure-changes = {
      description = "S3 bucket policy/ACL/public-access-block changed (possible public exposure)"
      threshold   = 1
      events = [
        "PutBucketAcl", "PutBucketPolicy", "DeleteBucketPolicy", "PutBucketPublicAccessBlock",
        "DeleteBucketPublicAccessBlock", "PutAccountPublicAccessBlock", "DeleteAccountPublicAccessBlock",
      ]
    }
    security-group-changes = {
      description = "Security group created, deleted or rules changed (expected during an approved infra-prod apply)"
      threshold   = 1
      events = [
        "AuthorizeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupIngress",
        "RevokeSecurityGroupEgress", "CreateSecurityGroup", "DeleteSecurityGroup", "ModifySecurityGroupRules",
      ]
    }
    network-path-changes = {
      description = "Route/gateway/NACL/VPC change (the app and db subnets must never gain an internet route)"
      threshold   = 1
      events = [
        "CreateNetworkAcl", "CreateNetworkAclEntry", "DeleteNetworkAcl", "DeleteNetworkAclEntry",
        "ReplaceNetworkAclEntry", "ReplaceNetworkAclAssociation", "AttachInternetGateway", "CreateInternetGateway",
        "DeleteInternetGateway", "DetachInternetGateway", "CreateNatGateway", "CreateRoute", "CreateRouteTable",
        "DeleteRoute", "DeleteRouteTable", "ReplaceRoute", "ReplaceRouteTableAssociation", "DisassociateRouteTable",
        "CreateVpc", "DeleteVpc", "ModifyVpcAttribute", "CreateVpcPeeringConnection", "AcceptVpcPeeringConnection",
      ]
    }
  }

  # Alarms with a hand-written filter pattern.
  pattern_filters = {
    unauthorized-api-calls = {
      description = "Repeated AccessDenied / UnauthorizedOperation (probing for permissions)"
      threshold   = 10
      pattern     = "{ ($.errorCode = \"*UnauthorizedOperation\") || ($.errorCode = \"AccessDenied*\") }"
    }
    console-login-without-mfa = {
      description = "Console sign-in by an IAM user without MFA"
      threshold   = 1
      pattern     = "{ ($.eventName = \"ConsoleLogin\") && ($.additionalEventData.MFAUsed != \"Yes\") && ($.userIdentity.type = \"IAMUser\") && ($.responseElements.ConsoleLogin = \"Success\") }"
    }
    root-account-usage = {
      description = "The root account was used (it must not be used for daily operations)"
      threshold   = 1
      pattern     = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
    }
    unexpected-compute-creation = {
      description = "EC2 instance launched by anything other than the approved apply role"
      threshold   = 1
      pattern     = "{ ($.eventName = RunInstances) && ($.userIdentity.arn != \"*:assumed-role/${var.project}-ci-apply/*\") }"
    }
    compute-in-unapproved-region = {
      description = "EC2 launched outside ${var.region} (classic cryptomining pattern)"
      threshold   = 1
      pattern     = "{ ($.eventName = RunInstances) && ($.awsRegion != \"${var.region}\") }"
    }
    unexpected-secret-read = {
      description = "A secret value was read by someone other than an application instance role (human reads are legitimate but must be audited)"
      threshold   = 1
      pattern     = "{ ($.eventSource = \"secretsmanager.amazonaws.com\") && ($.eventName = GetSecretValue) && ($.userIdentity.arn != \"*:assumed-role/${var.project}-*-app/*\") }"
    }
    secret-access-denied = {
      description = "An identity was DENIED access to a secret (attempted credential theft?)"
      threshold   = 1
      pattern     = "{ ($.eventSource = \"secretsmanager.amazonaws.com\") && ($.errorCode = \"AccessDenied*\") }"
    }
    unauthorized-deployment = {
      description = "SSM SendCommand by anything other than a pipeline deploy role (deployment outside the approved workflow)"
      threshold   = 1
      pattern     = "{ ($.eventSource = \"ssm.amazonaws.com\") && ($.eventName = SendCommand) && ($.userIdentity.arn != \"*:assumed-role/${var.project}-ci-deploy-*/*\") }"
    }
    public-security-group-ingress = {
      description = "A security group rule opened to 0.0.0.0/0 or ::/0 (the ALB's 443/80 rules trigger this once at build time)"
      threshold   = 1
      pattern     = "{ ($.eventName = \"AuthorizeSecurityGroupIngress\") && (($.requestParameters.ipPermissions.items[*].ipRanges.items[*].cidrIp = \"0.0.0.0/0\") || ($.requestParameters.ipPermissions.items[*].ipv6Ranges.items[*].cidrIpv6 = \"::/0\")) }"
    }
  }

  trail_filters = merge(
    { for k, v in local.event_groups : k => {
      description = v.description
      threshold   = v.threshold
      pattern     = "{ ${join(" || ", [for e in v.events : "($.eventName = ${e})"])} }"
    } },
    local.pattern_filters,
  )
}

resource "aws_cloudwatch_log_metric_filter" "trail" {
  for_each       = local.trail_filters
  name           = "${var.project}-${each.key}"
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = each.value.pattern

  metric_transformation {
    name          = each.key
    namespace     = "${var.project}/Security"
    value         = "1"
    default_value = "0"
  }

  lifecycle {
    precondition {
      condition     = length(each.value.pattern) <= 1024
      error_message = "Filter pattern for ${each.key} exceeds CloudWatch's 1024-character limit; split it."
    }
  }
}

resource "aws_cloudwatch_metric_alarm" "trail" {
  for_each            = local.trail_filters
  alarm_name          = "${var.project}-${each.key}"
  alarm_description   = "${each.value.description}. Runbook: docs/runbooks/alert-response.md#${each.key}"
  namespace           = "${var.project}/Security"
  metric_name         = each.key
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = each.value.threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  actions_enabled     = true
  alarm_actions       = [aws_sns_topic.alerts.arn]
  depends_on          = [aws_cloudwatch_log_metric_filter.trail]
}
