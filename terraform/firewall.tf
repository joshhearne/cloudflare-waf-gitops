# One custom-rules ruleset per zone (phase http_request_firewall_custom).
# A zone has exactly one of these, so Terraform owns ALL of its custom rules.
# Rules run top to bottom: trusted skip, block list, probe rule, then extras.
resource "cloudflare_ruleset" "custom_firewall" {
  for_each = var.zones

  zone_id     = each.value.zone_id
  name        = "default"
  description = "Custom firewall rules, managed by OpenTofu (cloudflare-waf-gitops)"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  rules = concat(
    local.trusted_skip_rule,
    local.block_list_rule,
    each.value.probe_rule ? [{
      ref               = "block_backup_file_probes"
      description       = "Block probes for secrets, dumps, archives and WordPress/PHP files before they reach Pages or the origin"
      expression        = local.probe_expr[each.key]
      action            = "block"
      enabled           = true
      action_parameters = null
      logging           = null
    }] : [],
    [for r in each.value.extra_rules : {
      ref               = r.ref
      description       = r.description
      expression        = r.expression
      action            = r.action
      enabled           = r.enabled
      action_parameters = null
      logging           = null
    }],
  )

  lifecycle {
    # Changing a ruleset's name forces delete-and-recreate. The name of a zone's
    # entry-point ruleset does nothing, so keep whatever it already has.
    ignore_changes = [name]

    precondition {
      condition     = length(local.trusted_skip_rule) + 1 + (each.value.probe_rule ? 1 : 0) + length(each.value.extra_rules) <= 5
      error_message = "${each.key}: more than 5 custom rules. The free plan allows 5 per zone."
    }
  }
}
