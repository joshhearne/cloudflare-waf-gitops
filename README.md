# cloudflare-waf-gitops

Cloudflare WAF as code with OpenTofu. Your IP block list and per-zone firewall rules
live in Git, every change is a pull request with a reviewed plan, and an hourly
detector finds scanners probing your sites. It blocks the clear-cut ones by itself and
sends you the rest as a PR you can merge from your phone.

Built for the **Cloudflare free plan**: it fits in one custom list and three of the five
custom rules per zone, and the scheduled jobs use a few dozen of the 100,000 daily
Worker requests.

**Use it:** click **Use this template** (or fork), then follow
**[docs/setup.md](docs/setup.md)**. Setup takes about an hour, most of it creating
tokens.

## What you get

| Feature | What it does | Needs |
|---|---|---|
| **Block list** | `blocked-ips.yaml` → one account-level IP list, blocked on every managed zone. IPs, ranges and whole ASNs. | Core |
| **Probe rule** | Blocks requests for paths no real visitor asks for: `/.env`, `/.git/`, `wp-login.php`, `phpmyadmin`, any `.php`, `*.sql` dumps… Per-zone exemptions for third-party apps. | Core |
| **Trusted IPs** | `allowed-ips.yaml` skips the rules and rate limiting; CI refuses a block that covers one. | Core |
| **PR workflow** | CI validates the IP files, posts the OpenTofu plan on each PR, applies on merge, and only applies commits that came from a merged PR. | Core |
| **Drift check** | A nightly plan fails (and GitHub emails you) if someone changed the rules in the dashboard. | Scheduler |
| **Scanner detector** | Reads 24 h of Cloudflare analytics hourly, flags IPs probing for secrets, backups or admin pages, and sorts them into tiers by volume and reputation. | Scheduler, analytics token |
| **Auto-block** | Confident findings go into `blocked-ips-auto.yaml` through a PR that merges itself after strict checks; doubtful ones wait for your review. At most 25 per 6 h. | AbuseIPDB key |
| **AbuseIPDB** | Reputation lookups for the detector (cached, inside the free quota), and reports of the scanners you block so other networks see them too. | AbuseIPDB key (free) |
| **Spamhaus DROP** | Daily sync of Spamhaus's list of hijacked and criminal netblocks (about 1,800 ranges, free for any use) into the block list, through a PR that merges itself. | Scheduler, `SPAMHAUS_ENABLED` |
| **Usage report** | Daily Workers/Pages request counts against the 100k free quota; opens an issue near the limit. | Scheduler, analytics token |
| **Redirects** | Optional www → apex, and `*.pages.dev` → your custom domain, so traffic can't skip your zone rules. | Optional |
| **Rate limiting** | Optional per-zone rule. | Optional |
| **Scheduler** | A small Worker whose Cron Triggers start the workflows on time (GitHub's own schedules are unreliable). | GitHub token |

State is kept in a Cloudflare R2 bucket, encrypted with your passphrase. Nothing
secret is ever committed.

## To block an IP

1. Edit **`blocked-ips.yaml`** and add an entry:
   ```yaml
   - ip: 198.51.100.7            # or a range: 198.51.100.0/24, or asn: 64500
     comment: 2026-01-15 backup-file scanner
   ```
2. Open a PR. CI checks the file and posts the OpenTofu plan as a comment.
3. Merge. The block takes effect on every managed zone about a minute later.

You can do all of this in the GitHub mobile app. To unblock, delete the entry.

Once the detector is on, it opens these PRs by itself (see
[docs/observability.md](docs/observability.md)):

- **Confident findings** (high volume, or a known attacker seen on two hourly passes)
  are added to **`blocked-ips-auto.yaml`** by a PR that merges and applies itself.
- **Everything else** goes into a PR to `blocked-ips.yaml` with your review requested.

## Never block yourself

Put your own addresses in **`allowed-ips.yaml`**: your servers, office, home, and
uptime monitors. They skip the custom rules and rate limiting, the detector ignores
them, and CI rejects any blocked entry that covers one of them.

## What's managed

| File | What it controls |
|---|---|
| `blocked-ips.yaml` | Items in the account IP list `blocked_ip_addresses` |
| `blocked-ips-auto.yaml` | More items in the same list: what the detector blocked on its own |
| `blocked-ips-spamhaus.yaml` | More items in the same list: Spamhaus DROP ranges, synced daily (don't edit by hand) |
| `allowed-ips.yaml` | Trusted IPs (written into a skip rule) |
| `terraform/terraform.tfvars` | Which zones are managed, and per-zone options (copy from `terraform.tfvars.example`) |
| `terraform/firewall.tf` | Each zone's **entire** custom firewall ruleset: trusted skip, block list, probe rule, `extra_rules` |
| `terraform/redirects.tf` | www → apex Single Redirect (zones with `www_redirect = true`) |
| `terraform/ratelimit.tf` | Per-IP rate limiting (zones with `rate_limit` set) |
| `terraform/bulk_redirects.tf` | Bulk Redirects: Pages `*.pages.dev` production hosts → their custom domain |
| `terraform/scheduler.tf`, `worker/scheduler.js` | The scheduler Worker: Cron Triggers that start the detect, usage and drift-check workflows |

**Important:** for every zone in `terraform.tfvars`, OpenTofu owns *all* custom rules.
A rule that exists only in the dashboard is deleted on apply. Add it to that zone's
`extra_rules` first. `scripts/discover.py` lists what you have today.

The free plan allows 5 custom rules per zone, 1 custom list, and 1 rate limiting rule
(10-second period and timeout). Trusted IPs and blocked ASNs are written into the rule
expressions rather than kept in lists, so the whole setup needs only the one list.

## Local use

```bash
pip install pyyaml && python3 scripts/validate_ips.py
cd terraform
export CLOUDFLARE_API_TOKEN=<deploy token>
export AWS_ACCESS_KEY_ID=<R2 key id> AWS_SECRET_ACCESS_KEY=<R2 secret>
export AWS_ENDPOINT_URL_S3=https://<account id>.r2.cloudflarestorage.com
export TF_VAR_state_passphrase=<state passphrase>
tofu init && tofu plan
```

Install OpenTofu with `brew install opentofu` (macOS) or see opentofu.org. Use plan
locally, and let applies come from merges to `main`.

## Settings reference

Repository variables (Settings → Secrets and variables → Actions → Variables), all optional
except the first:

| Variable | Default | What it does |
|---|---|---|
| `CLOUDFLARE_ACCOUNT_ID` | (required) | Your account ID. Nothing runs until it's set. |
| `DETECT_ENABLED` | off | `true` turns on the hourly detector |
| `DETECT_HOURS` | `24` | Analytics window the detector reads |
| `DETECT_REVIEWERS` | repo owner | Who the review PR is assigned to (comma-separated users) |
| `HOME_COUNTRIES` | empty | Countries your visitors are in, e.g. `US` or `US,CA`. Home/mobile connections there are never auto-blocked. Empty = no home connection is ever auto-blocked. |
| `AUTO_MAX`, `AUTO_WINDOW_HOURS` | `25`, `6` | Auto-block limit per rolling window |
| `ABUSE_FLAG_SCORE` | `90` | AbuseIPDB score that counts as high certainty |
| `SPAMHAUS_ENABLED` | off | `true` turns on the daily Spamhaus DROP sync |
| `USAGE_WARN_PCT` | `70` | Usage report warning threshold |

## License

MIT. No warranty: read every plan before you merge it. A wrong rule can block your
own visitors.
