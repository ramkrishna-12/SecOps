# Deploy/rollback run on the instance through SSM Run Command (no SSH, no inbound ports).
# The documents embed deploy/ssm/deploy-core.sh (unit-tested in tests/test_deploy_script.py).
locals {
  core_script = file("${path.module}/../../../deploy/ssm/deploy-core.sh")

  header = [
    "export REPOSITORY='${var.ecr_repository_url}'",
    "export REGION='${var.region}'",
    "export ENV_NAME='${var.environment}'",
    "export CONFIG_PATH='${local.config_path}/'",
    "export DB_SECRET_ARN='${aws_db_instance.this.master_user_secret[0].secret_arn}'",
    "export APP_SECRET_ARN='${aws_secretsmanager_secret.app.arn}'",
    "export LOG_GROUP='${aws_cloudwatch_log_group.app.name}'",
  ]

  # The script is written to a file and run with bash so it never competes for stdin.
  wrapper_open  = ["f=\"$(mktemp)\"", "cat > \"$f\" <<'SSM_DEPLOY_EOF'"]
  wrapper_close = ["SSM_DEPLOY_EOF", "bash \"$f\" && rc=0 || rc=$?", "rm -f \"$f\"", "exit $rc"]
}

resource "aws_ssm_document" "deploy" {
  name            = "${local.name}-deploy"
  document_type   = "Command"
  document_format = "JSON"
  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Deploy an image BY DIGEST to ${var.environment}; health-gated with automatic rollback"
    parameters = {
      ImageDigest = {
        type           = "String"
        description    = "Immutable image digest, e.g. sha256:<64 hex>"
        allowedPattern = "^sha256:[0-9a-f]{64}$"
      }
    }
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "deploy"
      inputs = {
        timeoutSeconds = "900"
        runCommand = concat(
          local.wrapper_open, local.header,
          ["IMAGE_DIGEST='{{ ImageDigest }}'"],
          split("\n", local.core_script),
          local.wrapper_close,
        )
      }
    }]
  })
}

resource "aws_ssm_document" "rollback" {
  name            = "${local.name}-rollback"
  document_type   = "Command"
  document_format = "JSON"
  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Roll ${var.environment} back to the previously deployed image digest"
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "rollback"
      inputs = {
        timeoutSeconds = "900"
        runCommand = concat(
          local.wrapper_open, local.header,
          ["IMAGE_DIGEST=\"$(cat /opt/app/previous_digest)\""],
          split("\n", local.core_script),
          local.wrapper_close,
        )
      }
    }]
  })
}

# Used by scripts/restore-test.sh: proves a RESTORED database copy is readable, from inside the VPC.
# Only a human admin runs it (the CI deploy roles are not allowed to).
locals {
  restore_header = [
    "export REPOSITORY='${var.ecr_repository_url}'",
    "export REGION='${var.region}'",
    "export DB_SECRET_ARN='${aws_db_instance.this.master_user_secret[0].secret_arn}'",
    "export DB_NAME='${aws_db_instance.this.db_name}'",
  ]
  restore_script = file("${path.module}/../../../deploy/ssm/restore-verify.sh")
}

resource "aws_ssm_document" "restore_verify" {
  name            = "${local.name}-restore-verify"
  document_type   = "Command"
  document_format = "JSON"
  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Verify that a restored database copy is readable (disaster-recovery drill)"
    parameters = {
      RestoreHost = {
        type           = "String"
        description    = "RDS endpoint of the temporary restored instance"
        allowedPattern = "^[a-z0-9][a-z0-9.-]{0,200}\\.rds\\.amazonaws\\.com$"
      }
    }
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "verify"
      inputs = {
        timeoutSeconds = "600"
        runCommand = concat(
          local.wrapper_open, local.restore_header,
          ["RESTORE_HOST='{{ RestoreHost }}'"],
          split("\n", local.restore_script),
          local.wrapper_close,
        )
      }
    }]
  })
}

# Redeploys the CURRENT digest through the same health-gated swap so the container picks up rotated secrets
# (the RDS master password rotates on a schedule; the container reads it only at start).
resource "aws_ssm_document" "refresh" {
  name            = "${local.name}-refresh"
  document_type   = "Command"
  document_format = "JSON"
  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Restart ${var.environment} on its current image digest to pick up rotated secrets"
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "refresh"
      inputs = {
        timeoutSeconds = "900"
        runCommand = concat(
          local.wrapper_open, local.header,
          ["IMAGE_DIGEST=\"$(cat /opt/app/current_digest)\""],
          split("\n", local.core_script),
          local.wrapper_close,
        )
      }
    }]
  })
}
