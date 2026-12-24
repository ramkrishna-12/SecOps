package main

import rego.v1

rc(type, after) := {"address": sprintf("%s.test", [type]), "type": type, "change": {"actions": ["create"], "after": after}}

plan(rcs) := {"resource_changes": rcs}

ssh_world := rc("aws_security_group", {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": []}]})

test_ssh_open_to_world_denied if {
	count(deny) > 0 with input as plan([ssh_world])
}

test_ssh_open_to_ipv6_world_denied if {
	r := rc("aws_security_group", {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": [], "ipv6_cidr_blocks": ["::/0"]}]})
	count(deny) > 0 with input as plan([r])
}

test_https_open_to_world_allowed if {
	r := rc("aws_security_group", {"ingress": [{"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": []}]})
	count(deny) == 0 with input as plan([r])
}

test_ssh_from_private_cidr_allowed if {
	r := rc("aws_security_group", {"ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/16"], "ipv6_cidr_blocks": []}]})
	count(deny) == 0 with input as plan([r])
}

test_wide_port_range_covering_ssh_denied if {
	r := rc("aws_security_group", {"ingress": [{"from_port": 0, "to_port": 1024, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": []}]})
	count(deny) > 0 with input as plan([r])
}

test_all_protocols_open_denied if {
	r := rc("aws_security_group", {"ingress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": []}]})
	count(deny) > 0 with input as plan([r])
}

test_ingress_rule_resource_ssh_denied if {
	r := rc("aws_vpc_security_group_ingress_rule", {"cidr_ipv4": "0.0.0.0/0", "from_port": 22, "to_port": 22, "ip_protocol": "tcp"})
	count(deny) > 0 with input as plan([r])
}

test_ingress_rule_resource_https_allowed if {
	r := rc("aws_vpc_security_group_ingress_rule", {"cidr_ipv4": "0.0.0.0/0", "from_port": 443, "to_port": 443, "ip_protocol": "tcp"})
	count(deny) == 0 with input as plan([r])
}

test_public_database_denied if {
	r := rc("aws_db_instance", {"publicly_accessible": true, "storage_encrypted": true})
	count(deny) > 0 with input as plan([r])
}

test_unencrypted_database_denied if {
	r := rc("aws_db_instance", {"publicly_accessible": false, "storage_encrypted": false})
	count(deny) > 0 with input as plan([r])
}

test_private_encrypted_database_allowed if {
	r := rc("aws_db_instance", {"publicly_accessible": false, "storage_encrypted": true, "kms_key_id": "k", "backup_retention_period": 7, "tags": {"Backup": "daily"}})
	count(deny) == 0 with input as plan([r])
}

test_unencrypted_ebs_denied if {
	count(deny) > 0 with input as plan([rc("aws_ebs_volume", {"encrypted": false})])
}

test_s3_public_access_block_disabled_denied if {
	r := rc("aws_s3_bucket_public_access_block", {"block_public_acls": true, "block_public_policy": false, "ignore_public_acls": true, "restrict_public_buckets": true})
	count(deny) > 0 with input as plan([r])
}

test_public_s3_acl_denied if {
	count(deny) > 0 with input as plan([rc("aws_s3_bucket_acl", {"acl": "public-read"})])
}

test_instance_without_imdsv2_denied if {
	r := rc("aws_instance", {"metadata_options": [{"http_tokens": "optional"}], "associate_public_ip_address": false})
	count(deny) > 0 with input as plan([r])
}

test_instance_with_imdsv2_allowed if {
	r := rc("aws_instance", {"metadata_options": [{"http_tokens": "required"}], "associate_public_ip_address": false})
	count(deny) == 0 with input as plan([r])
}

test_instance_public_ip_denied if {
	r := rc("aws_instance", {"metadata_options": [{"http_tokens": "required"}], "associate_public_ip_address": true})
	count(deny) > 0 with input as plan([r])
}

test_iam_user_denied if {
	count(deny) > 0 with input as plan([rc("aws_iam_access_key", {"user": "ci"})])
}

test_wildcard_admin_policy_denied if {
	doc := json.marshal({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
	count(deny) > 0 with input as plan([rc("aws_iam_policy", {"policy": doc})])
}

test_wildcard_action_in_list_denied if {
	doc := json.marshal({"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": ["*"]}]})
	count(deny) > 0 with input as plan([rc("aws_iam_role_policy", {"policy": doc})])
}

test_scoped_policy_allowed if {
	doc := json.marshal({"Statement": [{"Effect": "Allow", "Action": "ecr:GetAuthorizationToken", "Resource": "*"}]})
	count(deny) == 0 with input as plan([rc("aws_iam_policy", {"policy": doc})])
}

test_deny_statement_with_wildcard_allowed if {
	doc := json.marshal({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]})
	count(deny) == 0 with input as plan([rc("aws_iam_policy", {"policy": doc})])
}

test_mutable_ecr_denied if {
	r := rc("aws_ecr_repository", {"image_tag_mutability": "MUTABLE", "image_scanning_configuration": [{"scan_on_push": true}]})
	count(deny) > 0 with input as plan([r])
}

test_ecr_without_scan_denied if {
	r := rc("aws_ecr_repository", {"image_tag_mutability": "IMMUTABLE", "image_scanning_configuration": [{"scan_on_push": false}]})
	count(deny) > 0 with input as plan([r])
}

test_good_ecr_allowed if {
	r := rc("aws_ecr_repository", {"image_tag_mutability": "IMMUTABLE", "image_scanning_configuration": [{"scan_on_push": true}]})
	count(deny) == 0 with input as plan([r])
}

test_unmarked_secret_output_denied if {
	i := {"resource_changes": [], "output_changes": {"db_password": {"sensitive": false}}}
	count(deny) > 0 with input as i
}

test_sensitive_output_allowed if {
	i := {"resource_changes": [], "output_changes": {"db_password": {"sensitive": true}}}
	count(deny) == 0 with input as i
}

test_destroy_actions_are_ignored if {
	r := {"address": "x", "type": "aws_ebs_volume", "change": {"actions": ["delete"], "after": null}}
	count(deny) == 0 with input as plan([r])
}

# ======================== Phase 3 tests ==================================================

http_redirect := rc("aws_lb_listener", {"protocol": "HTTP", "default_action": [{"type": "redirect"}]})

test_http_listener_that_redirects_allowed if {
	count(deny) == 0 with input as plan([http_redirect])
}

test_http_listener_that_forwards_denied if {
	r := rc("aws_lb_listener", {"protocol": "HTTP", "default_action": [{"type": "forward"}]})
	count(deny) > 0 with input as plan([r])
}

test_old_tls_policy_denied if {
	r := rc("aws_lb_listener", {"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-2016-08", "default_action": [{"type": "forward"}]})
	count(deny) > 0 with input as plan([r])
}

test_modern_tls_policy_allowed if {
	r := rc("aws_lb_listener", {"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06", "default_action": [{"type": "forward"}]})
	count(deny) == 0 with input as plan([r])
}

test_alb_without_access_logs_denied if {
	r := rc("aws_lb", {"drop_invalid_header_fields": true, "access_logs": [{"enabled": false}]})
	count(deny) > 0 with input as plan([r])
}

test_alb_not_dropping_invalid_headers_denied if {
	r := rc("aws_lb", {"drop_invalid_header_fields": false, "access_logs": [{"enabled": true}]})
	count(deny) > 0 with input as plan([r])
}

test_good_alb_allowed if {
	r := rc("aws_lb", {"drop_invalid_header_fields": true, "access_logs": [{"enabled": true}]})
	count(deny) == 0 with input as plan([r])
}

test_instance_with_ssh_key_denied if {
	r := rc("aws_instance", {"key_name": "my-laptop", "metadata_options": [{"http_tokens": "required"}], "associate_public_ip_address": false})
	count(deny) > 0 with input as plan([r])
}

test_instance_without_ssh_key_allowed if {
	r := rc("aws_instance", {"key_name": null, "metadata_options": [{"http_tokens": "required"}], "associate_public_ip_address": false})
	count(deny) == 0 with input as plan([r])
}

test_key_pair_resource_denied if {
	count(deny) > 0 with input as plan([rc("aws_key_pair", {"public_key": "ssh-rsa AAAA"})])
}

test_secret_value_in_terraform_denied if {
	r := rc("aws_secretsmanager_secret_version", {"secret_string": "hunter2"})
	count(deny) > 0 with input as plan([r])
}

test_unknown_secret_value_in_terraform_denied if {
	r := {"address": "x", "type": "aws_secretsmanager_secret_version", "change": {"actions": ["create"], "after": {}, "after_unknown": {"secret_string": true}}}
	count(deny) > 0 with input as plan([r])
}

test_secret_with_cmk_allowed if {
	count(deny) == 0 with input as plan([rc("aws_secretsmanager_secret", {"kms_key_id": "arn:aws:kms:x"})])
}

test_secret_with_key_known_after_apply_allowed if {
	r := {"address": "x", "type": "aws_secretsmanager_secret", "change": {"actions": ["create"], "after": {}, "after_unknown": {"kms_key_id": true}}}
	count(deny) == 0 with input as plan([r])
}

test_secret_without_cmk_denied if {
	count(deny) > 0 with input as plan([rc("aws_secretsmanager_secret", {"name": "x"})])
}

test_plain_string_parameter_with_secret_name_denied if {
	count(deny) > 0 with input as plan([rc("aws_ssm_parameter", {"type": "String", "name": "/p/staging/config/db_password"})])
}

test_plain_string_parameter_for_config_allowed if {
	count(deny) == 0 with input as plan([rc("aws_ssm_parameter", {"type": "String", "name": "/p/staging/config/db_host"})])
}

test_secure_string_parameter_allowed if {
	count(deny) == 0 with input as plan([rc("aws_ssm_parameter", {"type": "SecureString", "name": "/p/staging/config/db_password"})])
}

test_unencrypted_log_group_denied if {
	count(deny) > 0 with input as plan([rc("aws_cloudwatch_log_group", {"retention_in_days": 365})])
}

test_log_group_without_retention_denied if {
	count(deny) > 0 with input as plan([rc("aws_cloudwatch_log_group", {"kms_key_id": "arn:aws:kms:x", "retention_in_days": 0})])
}

test_good_log_group_allowed if {
	count(deny) == 0 with input as plan([rc("aws_cloudwatch_log_group", {"kms_key_id": "arn:aws:kms:x", "retention_in_days": 365})])
}

test_database_without_backups_denied if {
	r := rc("aws_db_instance", {"publicly_accessible": false, "storage_encrypted": true, "kms_key_id": "k", "backup_retention_period": 0})
	count(deny) > 0 with input as plan([r])
}

test_database_without_cmk_denied if {
	r := rc("aws_db_instance", {"publicly_accessible": false, "storage_encrypted": true, "backup_retention_period": 7})
	count(deny) > 0 with input as plan([r])
}

test_database_with_password_in_terraform_denied if {
	r := rc("aws_db_instance", {"publicly_accessible": false, "storage_encrypted": true, "kms_key_id": "k", "backup_retention_period": 7, "password": "x"})
	count(deny) > 0 with input as plan([r])
}

test_good_database_allowed if {
	r := rc("aws_db_instance", {"publicly_accessible": false, "storage_encrypted": true, "kms_key_id": "k", "backup_retention_period": 7, "password": null, "tags": {"Backup": "daily"}})
	count(deny) == 0 with input as plan([r])
}

test_db_parameter_group_without_force_ssl_denied if {
	count(deny) > 0 with input as plan([rc("aws_db_parameter_group", {"parameter": [{"name": "log_connections", "value": "1"}]})])
}

test_db_parameter_group_with_force_ssl_allowed if {
	count(deny) == 0 with input as plan([rc("aws_db_parameter_group", {"parameter": [{"name": "rds.force_ssl", "value": "1"}]})])
}

test_waf_without_rate_rule_denied if {
	r := rc("aws_wafv2_web_acl", {"rule": [{"statement": [{"managed_rule_group_statement": [{"name": "x"}]}]}]})
	count(deny) > 0 with input as plan([r])
}

test_waf_with_rate_rule_allowed if {
	r := rc("aws_wafv2_web_acl", {"rule": [{"statement": [{"rate_based_statement": [{"limit": 20}]}]}]})
	count(deny) == 0 with input as plan([r])
}

# ======================== Phase 4 tests ====================================================

good_db := {"publicly_accessible": false, "storage_encrypted": true, "kms_key_id": "k", "backup_retention_period": 7, "tags": {"Backup": "daily"}}

test_good_database_with_backup_tag_allowed if {
	count(deny) == 0 with input as plan([rc("aws_db_instance", good_db)])
}

test_database_without_backup_tag_denied if {
	# explicit literal: object.union would deep-merge and silently keep Backup=daily
	r := rc("aws_db_instance", {"publicly_accessible": false, "storage_encrypted": true, "kms_key_id": "k", "backup_retention_period": 7, "tags": {"Name": "x"}})
	count(deny) > 0 with input as plan([r])
}

test_database_with_null_tags_denied if {
	r := rc("aws_db_instance", object.union(good_db, {"tags": null}))
	count(deny) > 0 with input as plan([r])
}

test_database_with_wrong_backup_tag_value_denied if {
	r := rc("aws_db_instance", object.union(good_db, {"tags": {"Backup": "never"}}))
	count(deny) > 0 with input as plan([r])
}

test_database_with_short_retention_denied if {
	r := rc("aws_db_instance", object.union(good_db, {"backup_retention_period": 1}))
	count(deny) > 0 with input as plan([r])
}

test_alarm_without_actions_denied if {
	r := rc("aws_cloudwatch_metric_alarm", {"alarm_actions": [], "actions_enabled": true})
	count(deny) > 0 with input as plan([r])
}

test_alarm_with_null_actions_denied if {
	r := rc("aws_cloudwatch_metric_alarm", {"alarm_actions": null, "actions_enabled": true})
	count(deny) > 0 with input as plan([r])
}

test_alarm_with_disabled_actions_denied if {
	r := rc("aws_cloudwatch_metric_alarm", {"alarm_actions": ["arn:aws:sns:ap-south-1:1:t"], "actions_enabled": false})
	count(deny) > 0 with input as plan([r])
}

test_alarm_with_actions_allowed if {
	r := rc("aws_cloudwatch_metric_alarm", {"alarm_actions": ["arn:aws:sns:ap-south-1:1:t"], "actions_enabled": true})
	count(deny) == 0 with input as plan([r])
}
