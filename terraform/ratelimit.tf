# Per-IP rate limiting for zones with rate_limit set.
# Trusted IPs skip this phase through the skip rule in firewall.tf.
# Free plan: one rule, period 10 s, mitigation timeout 10 s, and the counting
# characteristics must include cf.colo.id.
resource "cloudflare_ruleset" "rate_limit" {
  for_each = { for name, z in var.zones : name => z if z.rate_limit != null }

  zone_id     = each.value.zone_id
  name        = "default"
  description = "Rate limiting, managed by OpenTofu (cloudflare-waf-gitops)"
  kind        = "zone"
  phase       = "http_ratelimit"

  rules = [{
    ref         = "per_ip_rate_limit"
    description = "Block an IP sending more than ${each.value.rate_limit.requests_per_period} requests in ${each.value.rate_limit.period} s"
    expression  = "true"
    action      = "block"
    enabled     = true
    ratelimit = {
      characteristics     = ["cf.colo.id", "ip.src"]
      period              = each.value.rate_limit.period
      requests_per_period = each.value.rate_limit.requests_per_period
      mitigation_timeout  = each.value.rate_limit.mitigation_timeout
    }
  }]

  lifecycle {
    # Changing a ruleset's name forces delete-and-recreate. The name of a zone's
    # entry-point ruleset does nothing, so keep whatever it already has.
    ignore_changes = [name]

    precondition {
      condition     = length(local.allowed_ips) > 0
      error_message = "Fill in allowed-ips.yaml (your servers, office, home) before turning on rate limiting."
    }
  }
}
