# www.<zone> -> https://<zone>, 301, path and query string kept.
# Runs at the edge before Workers, so a www request no longer costs a Worker run.
# A zone has one Single Redirects ruleset: for zones with www_redirect = true,
# Terraform owns all of it (copy any existing redirect rules in first).
resource "cloudflare_ruleset" "www_redirect" {
  for_each = { for name, z in var.zones : name => z if z.www_redirect }

  zone_id     = each.value.zone_id
  name        = "default"
  description = "Single Redirects, managed by OpenTofu (cloudflare-waf-gitops)"
  kind        = "zone"
  phase       = "http_request_dynamic_redirect"

  rules = [{
    ref         = "www_to_apex"
    description = "Redirect www.${each.key} to ${each.key}"
    expression  = "(http.host eq \"www.${each.key}\")"
    action      = "redirect"
    enabled     = true
    action_parameters = {
      from_value = {
        status_code           = 301
        preserve_query_string = true
        target_url = {
          expression = "concat(\"https://${each.key}\", http.request.uri.path)"
        }
      }
    }
  }]

  lifecycle {
    # See firewall.tf: a name change would force delete-and-recreate.
    ignore_changes = [name]
  }
}
