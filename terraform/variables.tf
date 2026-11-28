variable "state_passphrase" {
  description = "Passphrase for state encryption (versions.tf). Set TF_VAR_state_passphrase; never put it in a file."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.state_passphrase) >= 16
    error_message = "state_passphrase must be at least 16 characters."
  }
}

variable "account_id" {
  description = "Cloudflare account ID (dashboard: any zone > Overview > right sidebar). Not a secret."
  type        = string
}

variable "zones" {
  description = <<-EOT
    Zones whose custom firewall rules Terraform manages, keyed by domain name.
    Terraform owns ALL custom rules on every zone listed here: a rule that is in
    the dashboard but not in this config is deleted on apply. Copy existing rules
    into `extra_rules` before adding a zone (scripts/discover.py prints them).
  EOT
  type = map(object({
    zone_id = string

    # Block probes for secrets (.env, .git/, .aws/, ...), WordPress/PHP files
    # (none of these sites run WordPress or PHP) and the extensions below.
    # On by default for every zone. Applies to every subdomain of the zone.
    probe_rule = optional(bool, true)
    # File extensions the probe rule blocks. The default is database dumps
    # only; add archives (.zip, .tar.gz, ...) only on zones where no
    # subdomain serves real downloads.
    probe_extensions = optional(list(string), [".sql", ".sql.gz", ".bak"])
    # Hostnames in this zone that the broad probe patterns (any .php, /cgi-bin/,
    # any /wp-...) don't apply to: third-party apps behind the proxy whose URL
    # scheme you don't control. The secret/VCS patterns still apply to them.
    probe_broad_exempt_hosts = optional(list(string), [])

    # Redirect www.<zone> to https://<zone>, 301, keeping path and query string.
    # This takes over the zone's whole Single Redirects ruleset.
    www_redirect = optional(bool, false)

    # Rate limiting (zone's whole rate limiting ruleset). Free plan limits:
    # one rule, period 10 s, mitigation timeout 10 s.
    rate_limit = optional(object({
      requests_per_period = number
      period              = optional(number, 10)
      mitigation_timeout  = optional(number, 10)
    }))

    # Other custom rules on this zone, kept as they were in the dashboard.
    # Simple actions only (block, managed_challenge, js_challenge, challenge, log).
    # Free plan: 5 custom rules per zone in total, including the ones above.
    extra_rules = optional(list(object({
      ref         = string
      description = string
      expression  = string
      action      = string
      enabled     = optional(bool, true)
    })), [])
  }))

  validation {
    condition     = alltrue([for z in values(var.zones) : can(regex("^[0-9a-f]{32}$", z.zone_id))])
    error_message = "Every zone_id must be a 32-character hex Cloudflare zone ID."
  }
}

variable "pages_dev_redirects" {
  description = <<-EOT
    Pages production hosts to redirect to their custom domain (bulk_redirects.tf),
    as "<project>.pages.dev" => "https://<custom domain>". 301, path and query kept.
    Branch previews are not redirected.
  EOT
  type        = map(string)
  default     = {}

  validation {
    condition     = alltrue([for s in keys(var.pages_dev_redirects) : can(regex("^[a-z0-9-]+\\.pages\\.dev$", s))])
    error_message = "Keys must be a Pages production host, e.g. \"my-project.pages.dev\" (no scheme, no path)."
  }
  validation {
    condition     = alltrue([for t in values(var.pages_dev_redirects) : can(regex("^https://[a-z0-9.-]+/?$", t))])
    error_message = "Targets must be https://<domain>, with no path."
  }
}

variable "github_repository" {
  description = "owner/repo whose workflows the scheduler Worker starts (scheduler.tf)."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$", var.github_repository))
    error_message = "github_repository must look like owner/repo."
  }
}

variable "blocked_list_name" {
  description = "Name of the account IP list. Rules reference it as $<name>."
  type        = string
  default     = "blocked_ip_addresses"
}

variable "trusted_skip_phases" {
  description = "Phases that trusted IPs (allowed-ips.yaml) skip, in addition to the rest of the custom rules."
  type        = list(string)
  default     = ["http_ratelimit"]
}
