resource "aws_db_subnet_group" "this" {
  name       = local.name
  subnet_ids = var.db_subnet_ids
}

resource "aws_db_parameter_group" "this" {
  name   = "${local.name}-pg16"
  family = "postgres16"

  parameter {
    name  = "rds.force_ssl"
    value = "1" # plaintext connections are refused
  }
  parameter {
    name  = "log_connections"
    value = "1"
  }
  parameter {
    name  = "log_disconnections"
    value = "1"
  }
  parameter {
    name  = "log_statement"
    value = "ddl"
  }
  parameter {
    name  = "log_min_duration_statement"
    value = "1000"
  }
}

# Pre-create the export log groups so they are KMS-encrypted and have a retention policy.
resource "aws_cloudwatch_log_group" "rds" {
  for_each          = toset(["postgresql", "upgrade"])
  name              = "/aws/rds/instance/${local.name}-db/${each.key}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.kms_key_arn
}

resource "aws_db_instance" "this" {
  #checkov:skip=CKV_AWS_157: Multi-AZ is a variable; single-AZ at demo scale to save cost (EX-005)
  #checkov:skip=CKV_AWS_293: deletion protection is a variable (off for demo teardown, ON for long-lived environments) (EX-005)
  #checkov:skip=CKV_AWS_353: Performance Insights is not offered on micro instance classes; revisit when sizing up (EX-005)
  #checkov:skip=CKV_AWS_118: enhanced monitoring needs an extra role; CloudWatch metrics + log exports are enabled instead (EX-005)
  identifier     = "${local.name}-db"
  engine         = "postgres"
  engine_version = "16"
  instance_class = var.db_instance_class

  allocated_storage = 20
  storage_type      = "gp3"
  storage_encrypted = true
  kms_key_id        = var.kms_key_arn

  db_name  = "app"
  username = "appadmin"
  # The master password is created, stored and ROTATED by RDS in Secrets Manager.
  # It never appears in Terraform code, state or CI.
  manage_master_user_password   = true
  master_user_secret_kms_key_id = var.kms_key_arn

  db_subnet_group_name   = aws_db_subnet_group.this.name
  vpc_security_group_ids = [aws_security_group.db.id]
  parameter_group_name   = aws_db_parameter_group.this.name
  publicly_accessible    = false
  multi_az               = var.db_multi_az

  iam_database_authentication_enabled = true
  auto_minor_version_upgrade          = true
  copy_tags_to_snapshot               = true
  backup_retention_period             = 7
  backup_window                       = "21:00-22:00"
  maintenance_window                  = "sun:22:30-sun:23:30"
  enabled_cloudwatch_logs_exports     = ["postgresql", "upgrade"]

  deletion_protection       = var.deletion_protection
  skip_final_snapshot       = var.skip_final_snapshot
  final_snapshot_identifier = var.skip_final_snapshot ? null : "${local.name}-final"
  apply_immediately         = true

  # AWS Backup (bootstrap stack) protects everything tagged Backup=daily, in a vault CI/workloads cannot touch.
  tags = { Backup = "daily" }

  lifecycle { ignore_changes = [engine_version] }
  depends_on = [aws_cloudwatch_log_group.rds]
}
