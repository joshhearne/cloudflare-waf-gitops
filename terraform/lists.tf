# The account-level IP list, built from blocked-ips.yaml.
# OpenTofu owns every item: IPs added in the dashboard are removed on the next apply.
resource "cloudflare_list" "blocked" {
  account_id  = var.account_id
  kind        = "ip"
  name        = var.blocked_list_name
  description = "Managed by OpenTofu (cloudflare-waf-gitops/blocked-ips.yaml). Dashboard edits are overwritten."

  items = [
    for e in local.blocked_ips : {
      ip      = tostring(e.ip)
      comment = try(tostring(e.comment), null)
    }
  ]
}
