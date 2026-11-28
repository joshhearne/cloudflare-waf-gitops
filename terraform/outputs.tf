output "blocked_list_id" {
  value = cloudflare_list.blocked.id
}

output "blocked_entry_count" {
  value = length(local.blocked_ips) + length(local.blocked_asns)
}

output "custom_firewall_rules" {
  description = "The rendered rules per zone, for checking against the dashboard."
  value = {
    for name, rs in cloudflare_ruleset.custom_firewall : name => [for r in rs.rules : "${r.action}: ${r.expression}"]
  }
}
