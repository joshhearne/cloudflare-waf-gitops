# A tiny Worker whose Cron Triggers start the GitHub Actions workflows on time
# (worker/scheduler.js). GitHub's own scheduled events are often delayed and
# sometimes dropped entirely; Cloudflare's cron triggers fire reliably.
#
# The GitHub token is NOT managed here. Set it once in the dashboard:
#   Workers & Pages -> cloudflare-waf-gitops-scheduler -> Settings ->
#   Variables and Secrets -> Add -> type Secret, name GITHUB_TOKEN.
# keep_bindings below keeps that secret across every apply, so it never
# appears in Git or in the OpenTofu state.

locals {
  scheduler_name = "cloudflare-waf-gitops-scheduler"

  # UTC. Each entry must have a matching key in JOBS in worker/scheduler.js.
  scheduler_crons = [
    "41 */3 * * *", # detect-scanners, every 3 hours
    "23 0 * * *",   # usage-report, daily just after the 00:00 UTC quota reset
    "17 7 * * *",   # tofu drift check, nightly
    "53 5 * * *",   # sync-spamhaus, daily (only does anything with SPAMHAUS_ENABLED)
  ]
}

resource "cloudflare_workers_script" "scheduler" {
  account_id         = var.account_id
  script_name        = local.scheduler_name
  content_file       = "${path.module}/../worker/scheduler.js"
  content_sha256     = filesha256("${path.module}/../worker/scheduler.js")
  main_module        = "scheduler.js"
  compatibility_date = "2026-11-01"

  bindings = [{
    name = "GITHUB_REPO"
    type = "plain_text"
    text = var.github_repository
  }]

  # Keep the GITHUB_TOKEN secret that is set by hand in the dashboard.
  keep_bindings = ["secret_text"]

  # Logs for each run (dispatch succeeded / failed), in Workers Logs.
  # Spelled out in full: these are the values Cloudflare stores when logging
  # is enabled. Leaving any out makes every plan try to null them, which would
  # redeploy the Worker on each apply and fail the nightly drift check.
  observability = {
    enabled            = true
    head_sampling_rate = 1
    logs = {
      enabled            = true
      head_sampling_rate = 1
      invocation_logs    = true
      persist            = true
    }
    traces = {
      enabled            = false
      head_sampling_rate = 1
      persist            = true
    }
  }
}

# The Worker only has a scheduled handler, so it needs no public URL: turn off
# its workers.dev address and preview URLs.
resource "cloudflare_workers_script_subdomain" "scheduler" {
  account_id       = var.account_id
  script_name      = cloudflare_workers_script.scheduler.script_name
  enabled          = false
  previews_enabled = false
}

resource "cloudflare_workers_cron_trigger" "scheduler" {
  account_id  = var.account_id
  script_name = cloudflare_workers_script.scheduler.script_name
  schedules   = [for c in local.scheduler_crons : { cron = c }]
}
