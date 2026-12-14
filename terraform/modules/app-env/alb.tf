# ---- TLS certificate: real (domain) or throw-away self-signed (demo) --------------------------
locals {
  use_domain      = var.domain_name != ""
  certificate_arn = local.use_domain ? aws_acm_certificate_validation.domain[0].certificate_arn : aws_acm_certificate.demo[0].arn
}

resource "tls_private_key" "demo" {
  count     = local.use_domain ? 0 : 1
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "demo" {
  count                 = local.use_domain ? 0 : 1
  private_key_pem       = tls_private_key.demo[0].private_key_pem
  validity_period_hours = 2160
  early_renewal_hours   = 48
  allowed_uses          = ["key_encipherment", "digital_signature", "server_auth"]
  dns_names             = ["${var.environment}.demo.invalid"]
  subject {
    common_name = "${var.environment}.demo.invalid"
  }
}

resource "aws_acm_certificate" "demo" {
  count            = local.use_domain ? 0 : 1
  private_key      = tls_private_key.demo[0].private_key_pem
  certificate_body = tls_self_signed_cert.demo[0].cert_pem
  lifecycle { create_before_destroy = true }
}

resource "aws_acm_certificate" "domain" {
  count             = local.use_domain ? 1 : 0
  domain_name       = var.domain_name
  validation_method = "DNS"
  lifecycle { create_before_destroy = true }
}

resource "aws_route53_record" "validation" {
  for_each = local.use_domain ? {
    for o in aws_acm_certificate.domain[0].domain_validation_options : o.domain_name => {
      name   = o.resource_record_name
      record = o.resource_record_value
      type   = o.resource_record_type
    }
  } : {}
  zone_id         = var.route53_zone_id
  name            = each.value.name
  type            = each.value.type
  records         = [each.value.record]
  ttl             = 60
  allow_overwrite = true
}

resource "aws_acm_certificate_validation" "domain" {
  count                   = local.use_domain ? 1 : 0
  certificate_arn         = aws_acm_certificate.domain[0].arn
  validation_record_fqdns = [for r in aws_route53_record.validation : r.fqdn]
}

resource "aws_route53_record" "alias" {
  count   = local.use_domain ? 1 : 0
  zone_id = var.route53_zone_id
  name    = var.domain_name
  type    = "A"
  alias {
    name                   = aws_lb.this.dns_name
    zone_id                = aws_lb.this.zone_id
    evaluate_target_health = true
  }
}