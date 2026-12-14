output "ecr_repository_url" { value = aws_ecr_repository.app.repository_url }
output "ci_plan_role_arn" { value = module.ci_plan.arn }
output "ci_build_role_arn" { value = module.ci_build.arn }
output "ci_apply_role_arn" { value = module.ci_apply.arn }
output "vpc_id" { value = aws_vpc.main.id }
output "app_subnet_ids" { value = aws_subnet.app[*].id }
output "db_subnet_ids" { value = aws_subnet.db[*].id }
output "public_subnet_ids" { value = aws_subnet.public[*].id }
output "platform_kms_key_arn" { value = aws_kms_key.platform.arn }
output "ci_deploy_role_arns" {
  description = "Per-environment deploy role ARNs (set as GitHub environment variable AWS_DEPLOY_ROLE_ARN)"
  value       = { for k, m in module.ci_deploy : k => m.arn }
}
output "environments" {
  description = "Per-environment runtime details"
  value = { for k, m in module.env : k => {
    alb_dns_name    = m.alb_dns_name
    instance_id     = m.instance_id
    app_secret_name = m.app_secret_name
    deploy_document = m.deploy_document_name
    rollback_doc    = m.rollback_document_name
  } }
}
