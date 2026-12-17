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
