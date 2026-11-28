locals {
  # An empty file must contain `[]`; a file with only comments fails to parse,
  # which is deliberate: a broken file stops the plan instead of emptying the list.
  # blocked-ips-auto.yaml holds what the detector blocked on its own, and
  # blocked-ips-spamhaus.yaml the Spamhaus DROP ranges; all feed the same list.
  blocked_entries = concat(
    coalesce(yamldecode(file("${path.module}/../blocked-ips.yaml")), []),
    coalesce(yamldecode(file("${path.module}/../blocked-ips-auto.yaml")), []),
    coalesce(yamldecode(file("${path.module}/../blocked-ips-spamhaus.yaml")), []),
  )
  allowed_entries = coalesce(yamldecode(file("${path.module}/../allowed-ips.yaml")), [])

  blocked_ips  = [for e in local.blocked_entries : e if try(e.ip, null) != null]
  blocked_asns = [for e in local.blocked_entries : tonumber(e.asn) if try(e.asn, null) != null]
  allowed_ips  = [for e in local.allowed_entries : tostring(e.ip)]

  # Rule expressions -------------------------------------------------------

  # The free plan allows one custom list, so trusted IPs and blocked ASNs are
  # written into the expressions instead of living in lists of their own.
  trusted_expr = "(ip.src in {${join(" ", local.allowed_ips)}})"

  block_list_expr = join(" or ", compact([
    format("(ip.src in $%s)", cloudflare_list.blocked.name),
    length(local.blocked_asns) > 0 ? "(ip.src.asnum in {${join(" ", local.blocked_asns)}})" : "",
  ]))

  # Paths no site here serves: secrets, VCS metadata and WordPress/PHP
  # endpoints. "contains" also catches nested probes like /laravel/.env and
  # /blog/wp-login.php.
  probe_path_fragments = [
    "/.env", "/.git/", "/.aws/", "/.ssh/", "/.svn/", "/.ds_store",
    "wp-login.php", "xmlrpc.php", "wlwmanifest.xml", "/wp-admin/", "/wp-content/",
    "/wp-includes/", "/wp-config", "phpmyadmin", "phpinfo.php", "/vendor/phpunit",
  ]

  # Broad patterns: nothing on these sites serves PHP, CGI or WordPress, so
  # any such path is a probe. Skipped on probe_broad_exempt_hosts.
  probe_broad_terms = join(" or ", [
    "ends_with(lower(http.request.uri.path), \".php\")",
    "(lower(http.request.uri.path) contains \"/cgi-bin/\")",
    "(lower(http.request.uri.path) contains \"/wp-\")",
  ])

  probe_expr = {
    for name, z in var.zones : name => "(${join(" or ", concat(
      [for f in local.probe_path_fragments : "(lower(http.request.uri.path) contains \"${f}\")"],
      [for ext in z.probe_extensions : "ends_with(lower(http.request.uri.path), \"${lower(ext)}\")"],
      [length(z.probe_broad_exempt_hosts) == 0
        ? "(${local.probe_broad_terms})"
      : "(not http.host in {${join(" ", [for h in z.probe_broad_exempt_hosts : "\"${h}\""])}} and (${local.probe_broad_terms}))"],
    ))})"
  }

  # Every rule object has the same attributes (null where unused) so the
  # per-zone lists in firewall.tf can be concatenated.
  trusted_skip_rule = length(local.allowed_ips) == 0 ? [] : [{
    ref         = "skip_trusted_ips"
    description = "Trusted IPs (allowed-ips.yaml) skip the remaining custom rules and rate limiting"
    expression  = local.trusted_expr
    action      = "skip"
    enabled     = true
    action_parameters = {
      ruleset = "current"
      phases  = var.trusted_skip_phases
    }
    logging = { enabled = true }
  }]

  block_list_rule = [{
    ref               = "block_ip_list"
    description       = "Block IPs and networks in blocked-ips.yaml"
    expression        = local.block_list_expr
    action            = "block"
    enabled           = true
    action_parameters = null
    logging           = null
  }]
}
