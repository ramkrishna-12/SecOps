package main

import rego.v1

# Input: `terraform show -json tfplan`. Spec 6.4 acceptance criteria, enforced before apply.
# Limitation: attributes unknown at plan time are absent from `after`; Checkov covers static config.

changed contains rc if {
	some rc in input.resource_changes
	some a in rc.change.actions
	a in {"create", "update"}
}

as_list(x) := x if is_array(x)

as_list(x) := [] if not is_array(x)

world_cidrs := {"0.0.0.0/0", "::/0"}

# Management and datastore ports that must never be reachable from the internet.
sensitive_ports := {22, 3389, 2375, 3306, 5432, 1433, 1521, 6379, 9200, 11211, 27017}

port_in_range(from, to) if {
	some p in sensitive_ports
	from <= p
	p <= to
}

# ---- Network exposure -----------------------------------------------------------------
deny contains msg if {
	some rc in changed
	rc.type == "aws_security_group"
	some rule in as_list(rc.change.after.ingress)
	some c in array.concat(as_list(rule.cidr_blocks), as_list(rule.ipv6_cidr_blocks))
	c in world_cidrs
	port_in_range(rule.from_port, rule.to_port)
	msg := sprintf("%s: sensitive port range %d-%d open to the internet", [rc.address, rule.from_port, rule.to_port])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_security_group"
	some rule in as_list(rc.change.after.ingress)
	some c in array.concat(as_list(rule.cidr_blocks), as_list(rule.ipv6_cidr_blocks))
	c in world_cidrs
	rule.protocol == "-1"
	msg := sprintf("%s: all protocols/ports open to the internet", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_vpc_security_group_ingress_rule"
	a := rc.change.after
	some c in {object.get(a, "cidr_ipv4", ""), object.get(a, "cidr_ipv6", "")}
	c in world_cidrs
	port_in_range(object.get(a, "from_port", 0), object.get(a, "to_port", 0))
	msg := sprintf("%s: sensitive port range open to the internet", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_vpc_security_group_ingress_rule"
	a := rc.change.after
	some c in {object.get(a, "cidr_ipv4", ""), object.get(a, "cidr_ipv6", "")}
	c in world_cidrs
	a.ip_protocol == "-1"
	msg := sprintf("%s: all protocols/ports open to the internet", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_security_group_rule"
	rc.change.after.type == "ingress"
	some c in array.concat(as_list(rc.change.after.cidr_blocks), as_list(rc.change.after.ipv6_cidr_blocks))
	c in world_cidrs
	port_in_range(rc.change.after.from_port, rc.change.after.to_port)
	msg := sprintf("%s: sensitive port range open to the internet", [rc.address])
}

# ---- Data stores -------------------------------------------------------------------------
deny contains msg if {
	some rc in changed
	rc.type in {"aws_db_instance", "aws_rds_cluster_instance"}
	rc.change.after.publicly_accessible == true
	msg := sprintf("%s: database must not be publicly accessible", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type in {"aws_db_instance", "aws_rds_cluster"}
	not rc.change.after.storage_encrypted == true
	msg := sprintf("%s: database storage must be encrypted", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_ebs_volume"
	not rc.change.after.encrypted == true
	msg := sprintf("%s: EBS volume must be encrypted", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_s3_bucket_public_access_block"
	some k in {"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"}
	not rc.change.after[k] == true
	msg := sprintf("%s: S3 Block Public Access setting %s must be true", [rc.address, k])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_s3_bucket_acl"
	rc.change.after.acl in {"public-read", "public-read-write", "authenticated-read"}
	msg := sprintf("%s: public S3 ACL", [rc.address])
}

# ---- Compute ---------------------------------------------------------------------------------
deny contains msg if {
	some rc in changed
	rc.type in {"aws_instance", "aws_launch_template"}
	not metadata_v2(rc.change.after)
	msg := sprintf("%s: IMDSv2 must be required (metadata_options.http_tokens = required)", [rc.address])
}

metadata_v2(after) if {
	some m in as_list(after.metadata_options)
	m.http_tokens == "required"
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_instance"
	rc.change.after.associate_public_ip_address == true
	msg := sprintf("%s: instances must not get public IPs", [rc.address])
}

# ---- Identity -----------------------------------------------------------------------------------
deny contains msg if {
	some rc in changed
	rc.type in {"aws_iam_user", "aws_iam_access_key", "aws_iam_user_login_profile"}
	msg := sprintf("%s: static IAM users/keys are forbidden; use roles", [rc.address])
}

policy_docs := {"aws_iam_policy": "policy", "aws_iam_role_policy": "policy"}

deny contains msg if {
	some rc in changed
	field := policy_docs[rc.type]
	doc := json.unmarshal(rc.change.after[field])
	some st in as_list(doc.Statement)
	st.Effect == "Allow"
	"*" in as_list_str(st.Action)
	"*" in as_list_str(st.Resource)
	msg := sprintf("%s: Allow * on * is forbidden", [rc.address])
}

as_list_str(x) := x if is_array(x)

as_list_str(x) := [x] if is_string(x)

# ---- Artifacts / secrets ---------------------------------------------------------------------------
deny contains msg if {
	some rc in changed
	rc.type == "aws_ecr_repository"
	rc.change.after.image_tag_mutability != "IMMUTABLE"
	msg := sprintf("%s: ECR tags must be IMMUTABLE", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_ecr_repository"
	not rc.change.after.image_scanning_configuration[0].scan_on_push == true
	msg := sprintf("%s: ECR scan_on_push must be enabled", [rc.address])
}

secret_name := `(?i)(password|secret|token|private_?key|access_?key)`

deny contains msg if {
	some name, oc in input.output_changes
	regex.match(secret_name, name)
	not oc.sensitive == true
	msg := sprintf("output %q looks secret and is not marked sensitive", [name])
}

# ======================== Phase 3: runtime rules ========================================

# An attribute whose value is only known after apply (e.g. a new KMS key's ARN) is not "missing".
is_set(rc, attr) if {
	object.get(rc.change.after, attr, null) != null
	object.get(rc.change.after, attr, "") != ""
}

is_set(rc, attr) if {
	object.get(object.get(rc.change, "after_unknown", {}), attr, false) == true
}

# ---- TLS everywhere on the edge ----------------------------------------------------------------
approved_tls_policies := {
	"ELBSecurityPolicy-TLS13-1-2-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-Res-2021-06",
	"ELBSecurityPolicy-TLS13-1-3-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06",
	"ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04",
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_lb_listener"
	rc.change.after.protocol == "HTTP"
	some a in as_list(rc.change.after.default_action)
	a.type != "redirect"
	msg := sprintf("%s: plain-HTTP listener must only redirect to HTTPS", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_lb_listener"
	rc.change.after.protocol == "HTTPS"
	not rc.change.after.ssl_policy in approved_tls_policies
	msg := sprintf("%s: HTTPS listener must use a TLS 1.2+ security policy", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_lb"
	not access_logs_enabled(rc.change.after)
	msg := sprintf("%s: ALB access logs must be enabled", [rc.address])
}

access_logs_enabled(after) if {
	some l in as_list(after.access_logs)
	l.enabled == true
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_lb"
	rc.change.after.drop_invalid_header_fields != true
	msg := sprintf("%s: ALB must drop invalid header fields", [rc.address])
}

# ---- Administrative access: no SSH keys, ever ----------------------------------------------------
deny contains msg if {
	some rc in changed
	rc.type in {"aws_instance", "aws_launch_template"}
	object.get(rc.change.after, "key_name", null) != null
	rc.change.after.key_name != ""
	msg := sprintf("%s: no SSH key pairs; administration is via SSM Session Manager only", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_key_pair"
	msg := sprintf("%s: SSH key pairs are forbidden", [rc.address])
}

# ---- Secrets stay out of state and out of plaintext config ---------------------------------------
deny contains msg if {
	some rc in changed
	rc.type == "aws_secretsmanager_secret_version"
	object.get(rc.change.after, "secret_string", null) != null
	msg := sprintf("%s: secret values must not be managed by Terraform (they would be stored in state)", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_secretsmanager_secret_version"
	object.get(object.get(rc.change, "after_unknown", {}), "secret_string", false) == true
	msg := sprintf("%s: secret values must not be managed by Terraform (they would be stored in state)", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_secretsmanager_secret"
	not is_set(rc, "kms_key_id")
	msg := sprintf("%s: secrets must be encrypted with a customer-managed KMS key", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_ssm_parameter"
	rc.change.after.type == "String"
	regex.match(`(?i)(password|secret|token|private_?key|api_?key|credential)`, rc.change.after.name)
	msg := sprintf("%s: secret-looking parameter must be a SecureString (or live in Secrets Manager)", [rc.address])
}

# ---- Logging & data protection ------------------------------------------------------------------------
deny contains msg if {
	some rc in changed
	rc.type == "aws_cloudwatch_log_group"
	not is_set(rc, "kms_key_id")
	msg := sprintf("%s: log groups must be KMS-encrypted", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_cloudwatch_log_group"
	object.get(rc.change.after, "retention_in_days", 0) == 0
	msg := sprintf("%s: log groups must have a retention period", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_db_instance"
	object.get(rc.change.after, "backup_retention_period", 0) < 1
	msg := sprintf("%s: database automated backups must be enabled", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_db_instance"
	not is_set(rc, "kms_key_id")
	msg := sprintf("%s: database must use a customer-managed KMS key", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_db_instance"
	object.get(rc.change.after, "password", null) != null
	msg := sprintf("%s: database password must not be in Terraform (use manage_master_user_password)", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_db_parameter_group"
	not forces_ssl(rc.change.after)
	msg := sprintf("%s: database parameter group must set rds.force_ssl=1", [rc.address])
}

forces_ssl(after) if {
	some p in as_list(after.parameter)
	p.name == "rds.force_ssl"
	p.value == "1"
}

# ---- Edge protection ---------------------------------------------------------------------------------------
deny contains msg if {
	some rc in changed
	rc.type == "aws_wafv2_web_acl"
	not has_rate_rule(rc.change.after)
	msg := sprintf("%s: WAF must include a rate-based rule", [rc.address])
}

has_rate_rule(after) if {
	some r in as_list(after.rule)
	some st in as_list(r.statement)
	count(as_list(st.rate_based_statement)) > 0
}

# ======================== Phase 4: detection & recovery ====================================

# An alarm that notifies nobody is not detection (spec 13.3: alerts must be actionable).
deny contains msg if {
	some rc in changed
	rc.type == "aws_cloudwatch_metric_alarm"
	count(as_list(rc.change.after.alarm_actions)) == 0
	msg := sprintf("%s: alarm has no alarm_actions, so nobody would ever be told", [rc.address])
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_cloudwatch_metric_alarm"
	rc.change.after.actions_enabled == false
	msg := sprintf("%s: alarm actions are disabled", [rc.address])
}

# A database outside the backup plan is a database nobody can restore after a disaster.
deny contains msg if {
	some rc in changed
	rc.type == "aws_db_instance"
	not tag_is(rc, "Backup", "daily")
	msg := sprintf("%s: database must be tagged Backup=daily so AWS Backup protects it", [rc.address])
}

tag_is(rc, key, value) if {
	tags := object.get(rc.change.after, "tags", {})
	is_object(tags)
	tags[key] == value
}

deny contains msg if {
	some rc in changed
	rc.type == "aws_db_instance"
	object.get(rc.change.after, "backup_retention_period", 0) < 7
	msg := sprintf("%s: database backup retention must be at least 7 days", [rc.address])
}
