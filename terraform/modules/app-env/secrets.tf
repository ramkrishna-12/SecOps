# Secrets Manager: the CONTAINER is managed here; the VALUE is seeded once by a human with
# scripts/seed-app-secret.sh. Why: a Terraform-managed value must be readable by the read-only
# plan role on every refresh, which would let a pull request exfiltrate it. This way secret
# values never touch Terraform state or CI.
resource "aws_secretsmanager_secret" "app" {
  #checkov:skip=CKV2_AWS_57: JWT/MFA/admin secrets have no native rotation; rotated by re-running scripts/seed-app-secret.sh and redeploying (EX-006)
  name_prefix             = "${var.project}/${var.environment}/app-"
  description             = "JWT signing key, MFA-at-rest key and initial admin password for ${var.environment}"
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = var.secret_recovery_days
}

# Non-secret configuration (host names, flags). Secrets are NEVER put here.
locals {
  config_path = "/${var.project}/${var.environment}/config"
  config = {
    db_host             = aws_db_instance.this.address
    db_port             = tostring(aws_db_instance.this.port)
    db_name             = aws_db_instance.this.db_name
    db_sslmode          = "require"
    require_database    = "true"
    cookie_secure       = "true"
    jwt_ttl_seconds     = "900"
    admin_username      = "admin"
    forwarded_allow_ips = join(",", var.trusted_proxy_cidrs)
  }
}

resource "aws_ssm_parameter" "config" {
  #checkov:skip=CKV2_AWS_34: parameters hold non-secret configuration only (hostnames/flags); secrets live in Secrets Manager (EX-006)
  for_each = local.config
  name     = "${local.config_path}/${each.key}"
  type     = "String"
  value    = each.value
}

# Read by the deploy job for its post-deploy smoke test.
resource "aws_ssm_parameter" "alb_dns" {
  #checkov:skip=CKV2_AWS_34: a public DNS name is not a secret (EX-006)
  name  = "/${var.project}/${var.environment}/deploy/alb_dns"
  type  = "String"
  value = aws_lb.this.dns_name
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/${var.project}/${var.environment}/app"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
}
