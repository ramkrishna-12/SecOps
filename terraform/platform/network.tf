# Three tiers: public (ALB only, Phase 3), app (private), db (private).
# App and DB subnets have NO route to the internet; AWS APIs are reached through VPC endpoints.

locals {
  public_cidrs = [for i in range(2) : cidrsubnet(var.vpc_cidr, 8, i)]
  app_cidrs    = [for i in range(2) : cidrsubnet(var.vpc_cidr, 8, 10 + i)]
  db_cidrs     = [for i in range(2) : cidrsubnet(var.vpc_cidr, 8, 20 + i)]

  interface_endpoints = var.enable_interface_endpoints ? toset([
    "ecr.api", "ecr.dkr", "ssm", "ssmmessages", "ec2messages", "logs", "secretsmanager", "kms", "sts",
  ]) : toset([])
}

resource "aws_vpc" "main" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "${var.project}-vpc" }
}

# Default SG gets zero rules so nothing can accidentally rely on it.
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "${var.project}-default-locked" }
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "${var.project}-igw" }
}

resource "aws_subnet" "public" {
  count                   = 2
  vpc_id                  = aws_vpc.main.id
  cidr_block              = local.public_cidrs[count.index]
  availability_zone       = var.azs[count.index]
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.project}-public-${count.index}", Tier = "public" }
}

resource "aws_subnet" "app" {
  count                   = 2
  vpc_id                  = aws_vpc.main.id
  cidr_block              = local.app_cidrs[count.index]
  availability_zone       = var.azs[count.index]
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.project}-app-${count.index}", Tier = "app" }
}

resource "aws_subnet" "db" {
  count                   = 2
  vpc_id                  = aws_vpc.main.id
  cidr_block              = local.db_cidrs[count.index]
  availability_zone       = var.azs[count.index]
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.project}-db-${count.index}", Tier = "db" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  tags   = { Name = "${var.project}-public" }
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.main.id
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.main.id # intentionally no default route
  tags   = { Name = "${var.project}-private" }
}

resource "aws_route_table_association" "app" {
  count          = 2
  subnet_id      = aws_subnet.app[count.index].id
  route_table_id = aws_route_table.private.id
}

resource "aws_route_table_association" "db" {
  count          = 2
  subnet_id      = aws_subnet.db[count.index].id
  route_table_id = aws_route_table.private.id
}

# S3 gateway endpoint (free): ECR image layers are served from S3.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
  tags              = { Name = "${var.project}-s3" }
}

resource "aws_security_group" "endpoints" {
  name_prefix = "${var.project}-vpce-"
  description = "HTTPS from app subnets to VPC interface endpoints"
  vpc_id      = aws_vpc.main.id
  tags        = { Name = "${var.project}-vpce" }
  lifecycle { create_before_destroy = true }
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_https" {
  count             = 2
  security_group_id = aws_security_group.endpoints.id
  description       = "HTTPS from app subnet ${count.index}"
  cidr_ipv4         = local.app_cidrs[count.index]
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_endpoint" "interface" {
  for_each            = local.interface_endpoints
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.region}.${each.key}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [aws_subnet.app[0].id] # single AZ keeps demo cost down
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  tags                = { Name = "${var.project}-${each.key}" }
}

# ---- VPC Flow Logs -> CloudWatch (KMS-encrypted) ---------------------------------
resource "aws_cloudwatch_log_group" "flow" {
  name              = "/${var.project}/vpc-flow-logs"
  retention_in_days = var.log_retention_days
  kms_key_id        = aws_kms_key.platform.arn
}

data "aws_iam_policy_document" "flow_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

data "aws_iam_policy_document" "flow_policy" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = ["${aws_cloudwatch_log_group.flow.arn}:*"]
  }
}

resource "aws_iam_role" "flow" {
  name                 = "${var.project}-vpc-flow-logs"
  assume_role_policy   = data.aws_iam_policy_document.flow_trust.json
  permissions_boundary = aws_iam_policy.boundary.arn
}

resource "aws_iam_role_policy" "flow" {
  name   = "write-flow-logs"
  role   = aws_iam_role.flow.id
  policy = data.aws_iam_policy_document.flow_policy.json
}

resource "aws_flow_log" "vpc" {
  vpc_id                   = aws_vpc.main.id
  traffic_type             = "ALL"
  log_destination_type     = "cloud-watch-logs"
  log_destination          = aws_cloudwatch_log_group.flow.arn
  iam_role_arn             = aws_iam_role.flow.arn
  max_aggregation_interval = 60
}

# ---- Abnormal outbound traffic (spec 13.2) ---------------------------------------------------------------
# The app subnets have no internet route, so any REJECTed flow from them to an address outside the VPC is an
# attempt to call out: malware, exfiltration, or a misconfigured dependency. Alert on every one.
locals {
  vpc_prefix  = "${join(".", slice(split(".", cidrhost(var.vpc_cidr, 0)), 0, 2))}.*"
  app_sources = join(" || ", [for c in local.app_cidrs : "source = ${join(".", slice(split(".", cidrhost(c, 0)), 0, 3))}.*"])
}

resource "aws_cloudwatch_log_metric_filter" "egress_reject" {
  name           = "${var.project}-app-egress-rejected"
  log_group_name = aws_cloudwatch_log_group.flow.name
  pattern        = "[version, account, eni, ${local.app_sources}, destination != ${local.vpc_prefix}, srcport, destport, protocol, packets, bytes, start, end, action = REJECT, status]"
  metric_transformation {
    name          = "app-egress-rejected"
    namespace     = "${var.project}/Network"
    value         = "1"
    default_value = "0"
  }
}

resource "aws_cloudwatch_metric_alarm" "egress_reject" {
  alarm_name          = "${var.project}-app-egress-rejected"
  alarm_description   = "The application tier tried to reach an address outside the VPC (it has no internet route). Runbook: docs/runbooks/alert-response.md#app-egress-rejected"
  namespace           = "${var.project}/Network"
  metric_name         = "app-egress-rejected"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  actions_enabled     = true
  alarm_actions       = [var.alert_topic_arn]
  depends_on          = [aws_cloudwatch_log_metric_filter.egress_reject]
}
