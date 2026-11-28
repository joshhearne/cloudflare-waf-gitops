# Account-level Bulk Redirects: send a Pages project's own *.pages.dev address
# to its custom domain.
#
# Why: <project>.pages.dev is not on your zone, so the zone firewall rules (the
# block list, the backup-file rule) never see its traffic, and with root
# middleware every request there is a Functions call against the Workers
# quota. A Bulk Redirect answers before Pages runs (no Functions call) and
# sends the request to the custom domain, where the zone rules apply.
#
# Branch previews (<branch>.<project>.pages.dev) are NOT redirected
# (include_subdomains = false); keep them behind the Pages Access policy.

resource "cloudflare_list" "pages_dev_redirects" {
  count = length(var.pages_dev_redirects) > 0 ? 1 : 0

  account_id  = var.account_id
  kind        = "redirect"
  name        = "pages_dev_redirects"
  description = "Managed by OpenTofu (cloudflare-waf-gitops/terraform.tfvars). Dashboard edits are overwritten."

  items = [
    for source, target in var.pages_dev_redirects : {
      redirect = {
        source_url            = "${source}/"
        target_url            = "${trimsuffix(target, "/")}/"
        status_code           = 301
        subpath_matching      = true
        preserve_path_suffix  = true
        preserve_query_string = true
        include_subdomains    = false
      }
    }
  ]
}

# The account's Bulk Redirects entry point: one rule that applies the list.
resource "cloudflare_ruleset" "bulk_redirects" {
  count = length(var.pages_dev_redirects) > 0 ? 1 : 0

  account_id  = var.account_id
  name        = "default"
  description = "Bulk Redirects, managed by OpenTofu (cloudflare-waf-gitops)"
  kind        = "root"
  phase       = "http_request_redirect"

  rules = [{
    ref         = "pages_dev_to_custom_domain"
    description = "Redirect *.pages.dev production hosts to their custom domains"
    expression  = format("http.request.full_uri in $%s", cloudflare_list.pages_dev_redirects[0].name)
    action      = "redirect"
    enabled     = true
    action_parameters = {
      from_list = {
        name = cloudflare_list.pages_dev_redirects[0].name
        key  = "http.request.full_uri"
      }
    }
  }]

  lifecycle {
    # See firewall.tf: a name change would force delete-and-recreate.
    ignore_changes = [name]
  }
}
