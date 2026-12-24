# The account IP list (var.blocked_list_name) is not managed by OpenTofu.
# With Spamhaus DROP on it the list holds ~2,000 items, and OpenTofu re-read
# every one on each plan and apply (about five minutes a run), so
# scripts/sync_list.py pushes the block files to it in one API call instead
# (.github/workflows/blocklist.yml, and the detector and DROP sync runs).
# The block rule in firewall.tf still references the list by name.
#
# For copies made before this change: this block drops the list from the
# OpenTofu state WITHOUT deleting it in Cloudflare (the plan shows "1 to
# forget"). On a fresh setup it does nothing. Once your apply has run, you can
# delete this file.
removed {
  from = cloudflare_list.blocked

  lifecycle {
    destroy = false
  }
}
