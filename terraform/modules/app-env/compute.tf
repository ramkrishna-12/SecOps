data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-kernel-6.1-x86_64"]
  }
  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

# ---- Instance identity: least privilege, bounded -----------------------------------------------
data "aws_iam_policy_document" "ec2_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "app" {
  #checkov:skip=CKV_AWS_356: ssm/ssmmessages/ec2messages agent actions and ecr:GetAuthorizationToken do not support resource-level permissions (EX-003)
  #checkov:skip=CKV_AWS_111: the SSM-agent write actions (UpdateInstanceInformation, PutInventory...) are the same set as AWS's AmazonSSMManagedInstanceCore and cannot be resource-scoped (EX-003)
  statement {
    sid = "SsmAgentAndSessionManager"
    actions = [
      "ssm:UpdateInstanceInformation", "ssm:ListInstanceAssociations", "ssm:ListAssociations",
      "ssm:DescribeAssociation", "ssm:GetDocument", "ssm:DescribeDocument", "ssm:GetManifest",
      "ssm:GetDeployablePatchSnapshotForInstance", "ssm:PutInventory", "ssm:PutComplianceItems",
      "ssm:PutConfigurePackageResult", "ssm:UpdateAssociationStatus", "ssm:UpdateInstanceAssociationStatus",
      "ssmmessages:CreateControlChannel", "ssmmessages:CreateDataChannel",
      "ssmmessages:OpenControlChannel", "ssmmessages:OpenDataChannel",
      "ec2messages:AcknowledgeMessage", "ec2messages:DeleteMessage", "ec2messages:FailMessage",
      "ec2messages:GetEndpoint", "ec2messages:GetMessages", "ec2messages:SendReply",
    ]
    resources = ["*"]
  }
  statement {
    sid       = "WriteSessionAndContainerLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = ["${var.session_log_group_arn}:*", "${aws_cloudwatch_log_group.app.arn}:*", "${aws_cloudwatch_log_group.os_auth.arn}:*"]
  }
  statement {
    sid       = "DescribeLogGroupsForSessionManager"
    actions   = ["logs:DescribeLogGroups"]
    resources = ["*"]
  }
  statement {
    sid       = "EcrLoginToken"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  statement {
    sid       = "PullAppImageOnly"
    actions   = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
    resources = [var.ecr_repository_arn]
  }
  statement {
    sid       = "ReadThisEnvironmentsSecretsOnly"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    resources = [aws_secretsmanager_secret.app.arn, aws_db_instance.this.master_user_secret[0].secret_arn]
  }
  statement {
    sid       = "ReadThisEnvironmentsConfig"
    actions   = ["ssm:GetParametersByPath", "ssm:GetParameters", "ssm:GetParameter"]
    resources = ["arn:${local.partition}:ssm:${var.region}:${local.account_id}:parameter${local.config_path}", "arn:${local.partition}:ssm:${var.region}:${local.account_id}:parameter${local.config_path}/*"]
  }
  statement {
    sid       = "DecryptSecretsViaSecretsManagerOnly"
    actions   = ["kms:Decrypt"]
    resources = [var.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "app" {
  name                 = "${local.name}-app"
  assume_role_policy   = data.aws_iam_policy_document.ec2_trust.json
  permissions_boundary = var.boundary_arn
}

resource "aws_iam_role_policy" "app" {
  name   = "app-runtime"
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.app.json
}

resource "aws_iam_instance_profile" "app" {
  name = "${local.name}-app"
  role = aws_iam_role.app.name
}

# ---- The instance: private, no SSH, no public IP, IMDSv2, encrypted ------------------------------
resource "aws_instance" "app" {
  ami                         = data.aws_ami.al2023.id
  instance_type               = var.instance_type
  subnet_id                   = var.app_subnet_ids[0]
  vpc_security_group_ids      = [aws_security_group.app.id]
  iam_instance_profile        = aws_iam_instance_profile.app.name
  associate_public_ip_address = false
  monitoring                  = true
  ebs_optimized               = true
  # No key_name: there is no SSH key to lose. Administration = SSM Session Manager (MFA'd identity, logged).

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 only
    http_put_response_hop_limit = 1          # containers cannot reach the metadata service
  }

  root_block_device {
    encrypted             = true
    kms_key_id            = var.kms_key_arn
    volume_type           = "gp3"
    volume_size           = 20
    delete_on_termination = true
  }

  user_data_replace_on_change = true
  user_data                   = <<-EOT
    #!/bin/bash
    set -euo pipefail
    # Packages come from the Amazon Linux repos in S3 through the S3 gateway endpoint (no internet).
    dnf install -y docker rsyslog audit amazon-cloudwatch-agent
    # OS authentication/audit logs (spec 13.1): rsyslog writes /var/log/secure, auditd watches sensitive paths,
    # the CloudWatch agent ships both to an encrypted log group where alarms watch them.
    systemctl enable --now rsyslog
    cat > /etc/audit/rules.d/hardening.rules <<'RULES'
    -w /etc/docker/ -p wa -k docker-config
    -w /opt/app/ -p wa -k app-state
    -w /etc/passwd -p wa -k identity
    -w /etc/shadow -p wa -k identity
    -w /etc/sudoers -p wa -k sudo-config
    -w /etc/sudoers.d/ -p wa -k sudo-config
    RULES
    augenrules --load || true
    systemctl enable --now auditd || true
    cat > /opt/aws/amazon-cloudwatch-agent/etc/amazon-cloudwatch-agent.json <<'JSON'
    {"logs":{"logs_collected":{"files":{"collect_list":[
      {"file_path":"/var/log/secure","log_group_name":"${aws_cloudwatch_log_group.os_auth.name}","log_stream_name":"{instance_id}/secure"},
      {"file_path":"/var/log/audit/audit.log","log_group_name":"${aws_cloudwatch_log_group.os_auth.name}","log_stream_name":"{instance_id}/audit"}
    ]}}}}
    JSON
    /opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl -a fetch-config -m ec2 -s -c file:/opt/aws/amazon-cloudwatch-agent/etc/amazon-cloudwatch-agent.json
    # Docker daemon hardening
    mkdir -p /etc/docker
    cat > /etc/docker/daemon.json <<'JSON'
    {"no-new-privileges": true, "live-restore": true, "userland-proxy": false}
    JSON
    systemctl enable --now docker
    # No SSH at all: the only way in is SSM Session Manager.
    systemctl disable --now sshd || true
    install -d -m 700 /opt/app
  EOT

  tags = { Name = "${local.name}-app", Environment = var.environment }

  lifecycle {
    ignore_changes = [ami] # OS updates come from SSM patching, not from replacing the instance
    precondition {
      condition     = var.endpoints_enabled
      error_message = "enable_interface_endpoints must be true: the app subnet has no internet route."
    }
  }
}

# Automated OS patching (spec 10.2): weekly, with reboot if required. The container has a restart policy.
resource "aws_ssm_association" "patch" {
  name                = "AWS-RunPatchBaseline"
  association_name    = "${local.name}-weekly-patching"
  schedule_expression = "cron(0 3 ? * SUN *)"
  parameters = {
    Operation    = "Install"
    RebootOption = "RebootIfNeeded"
  }
  targets {
    key    = "InstanceIds"
    values = [aws_instance.app.id]
  }
}
