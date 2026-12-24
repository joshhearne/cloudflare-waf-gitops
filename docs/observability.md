# Spotting scanners and blocking them from your phone

## The idea

Pull traffic data out of Cloudflare, look for repeat offenders, such as lots of
404/301s or probes for secrets and backup files, and either block them automatically
or send you a PR to merge. **It does both, by confidence:**

- **Automatic blocks for the clear cases.** A scanner that hammers dozens of paths, or
  one AbuseIPDB already rates ≥ 90% that comes back on a later pass, is blocked
  without waiting for you. The safety rails: never a home or mobile connection in your
  `HOME_COUNTRIES` (it could be a real visitor), never without a reputation check, never
  IPv6 or a Cloudflare address, and at most 25 in any 6 hours.
- **A PR for everything else.** A false positive (a visitor, an uptime monitor, one of
  your own servers) costs more than a scanner getting a few more 404s, so the doubtful
  cases wait for a person. The PR shows the IP, network, hit counts, reputation and
  sample paths, and merging it from the GitHub app on your phone is one tap.
- **Git stays the only source of truth** either way. The detector edits the block files
  the way you would, the usual checks run (the validator, the trusted-IP overlap check,
  the plan), and the history says why each IP is blocked.

## What's built: `detect-scanners` workflow

`.github/workflows/detect-scanners.yml` runs **every 3 hours at :41** (00:41, 03:41, … UTC), started by the Cloudflare
scheduler Worker (see below). Each run calls `scripts/detect_scanners.py`:

1. It queries Cloudflare's GraphQL Analytics API (`httpRequestsAdaptiveGroups`) for the
   last 24 h on every zone in `terraform.tfvars`. It looks only at 301/302/400/403/404/405
   responses, grouped by IP, host and path.
2. It flags an IP that, in that window, either
   - made **≥ 10 requests for backup/secret/admin paths** (`.zip`, `.sql`, `.env`, `/.git`,
     `wp-login`, `phpmyadmin`, …), or
   - got errors on **≥ 40 different paths** (wordlist scanning).
3. It skips IPs already in `blocked-ips.yaml` or `allowed-ips.yaml`.
4. It sorts each IP into a tier (below):
   - **Auto-blocks:** the confident findings are added to `blocked-ips-auto.yaml`
     (lines added only), committed straight to `main`, pushed to the Cloudflare list by
     `scripts/sync_list.py` and reported to AbuseIPDB, all in the same run. No PR and no
     OpenTofu run, so each one costs well under a minute of Actions time.
   - **Review PR** (branch `auto/block-scanners`, updated in place on later runs): adds
     the rest to `blocked-ips.yaml`, **requests your review**, and the **blocklist**
     workflow comments the list change on it. Nothing in it is blocked until you merge;
     the merge applies it and reports its single IPs to AbuseIPDB.

The review request is the notification: GitHub sends it to your phone as "review
requested". Check the table, delete any entry you don't want, and merge.
Auto-blocks don't notify you; they show up as "Auto-block confirmed scanners" commits on
`main` (the commit message holds the table) and in the detector run's summary.

### Tiers

A **pass** is one run (every 3 hours). **Volume** is high at ≥ 10 backup/secret/admin probes or
≥ 40 distinct error paths in 24 h. **Certainty** is high at an AbuseIPDB score ≥ 90%.
**Home** means AbuseIPDB's connection type is Fixed Line ISP or Mobile ISP.

| Tier | What | Action |
|---|---|---|
| 1 | High volume, high certainty | Auto-block |
| 3 | High volume, lower certainty | Auto-block |
| 2 | Low volume, high certainty, at least 1 probe | Watched; auto-blocked if it probes again on a later pass |
| 4 | Low volume, lower certainty, home connection, ≥ 3 probes | Review PR, marked *watching (pass 1)*, then *confirmed (pass N)* once it comes back |
| – | Low volume, lower certainty, data center | Watched only (it's auto-blocked if it reaches high volume) |

Exceptions, which go to the review PR instead of being auto-blocked:

- **Home connections in your `HOME_COUNTRIES`, or of unknown country**, in any tier:
  they could be real visitors. With `HOME_COUNTRIES` empty (the default), every home
  connection goes to review. Set it (e.g. `US`) if your sites only serve some
  countries: a home connection elsewhere is then treated like any other scanner.
- **No AbuseIPDB data** (no key, a failed lookup, or over the per-run lookup limit):
  the old rule applies, a review PR for high volume only.
- **IPv6** (a block covers the whole /64) and **Cloudflare addresses** (≥ 500 hits only).
- **Over the limit:** at most **25 auto-blocks per rolling 6 hours** (repo variables
  `AUTO_MAX`, `AUTO_WINDOW_HOURS`). The extra ones are marked *over the auto-block limit*.

"Comes back" means its hit count in the 24 h window went up since the previous pass, at
least 50 minutes later. The watchlist is kept between runs in the same Actions cache as
the AbuseIPDB lookups (`watch.json`), and forgets an address after 72 h without activity.
If that cache is lost, watched addresses simply start again at pass 1.

To undo an auto-block: delete its line from `blocked-ips-auto.yaml` in a PR, and add the
address to `allowed-ips.yaml` so it isn't flagged again.

The thresholds are constants at the top of the script. The 301 from the www redirect
is common for real visitors too, which is why a single IP needs many distinct paths
or probe-looking paths to be flagged.

### Turning it on

See [setup.md](setup.md), step 8. If Cloudflare says the time range is too large for
your plan, set a smaller window with the repository variable `DETECT_HOURS`.

### AbuseIPDB reputation in the detector

With the `ABUSEIPDB_API_KEY` secret set, each run looks up the IPs it found on AbuseIPDB:

- **Every flagged IP** gets an **AbuseIPDB** column in the PR table: confidence score ·
  reports in the last 90 days · connection type (data center, ISP, mobile…). A high score
  from a data center is an easy merge; a low score from a residential connection deserves
  a second look.
- **Known attackers are caught early.** An IP that made at least one backup/secret/admin
  probe on your sites but stayed under the usual thresholds is tier 2 if AbuseIPDB
  rates it **≥ 90%** (repo variable `ABUSE_FLAG_SCORE`). An IP that hasn't probed your
  sites is never looked up or flagged on reputation alone.
- **Cloudflare's own addresses are skipped.** WARP / 1.1.1.1 app and proxy egress
  addresses are shared by many unrelated users. They're recognized by Cloudflare's published
  ranges (plus WARP's `104.28.0.0/16`) or by AbuseIPDB's ISP field. They're only flagged if
  one sends **≥ 500 requests** in 24 h (`CLOUDFLARE_MIN_HITS`), and then only in the
  review PR, marked ⚠ Cloudflare with a warning to consider deleting them.
- **Whitelisted IPs are never flagged.** AbuseIPDB whitelists well-known services such
  as search engines.
- **Each IP is looked up about once a day.** Results are cached for 24 hours between runs
  (GitHub Actions cache), and at most 30 *new* lookups are made per run
  (`ABUSEIPDB_CHECK_MAX`), flagged IPs first. Daily lookups stay well under the free 1,000.
  The run log shows `AbuseIPDB: N from cache, M new lookups`.

Without the key, lookups are skipped and detection works as before.

## Reporting scanners to AbuseIPDB

When you merge a review PR, or the detector commits auto-blocks, the run reports each
scanner just added to
[AbuseIPDB](https://www.abuseipdb.com), a shared blocklist that many firewalls and hosting
providers subscribe to. It's how a blocked scanner gets blocked across a large share of
the internet, and how its hosting provider hears about it.

- **Only once blocked:** after a merged review PR, or after the detector's own auto-block commit.
- **Only the detector's findings:** single addresses whose comment says `auto-detected`.
  Ranges, `asn:` entries and IPs you add by hand aren't reported.
- **No identifying details:** reports are public, so they carry the evidence (request
  counts, the kinds of paths probed) but none of your domain or subdomain names.
  Categories: 15 Hacking, 21 Web App Attack.
- **Never blocks anything:** a refused report (for example, the same IP reported within
  15 minutes) is a warning in the log; the apply has already finished.

Setup: create a free account at abuseipdb.com, verify your email, then Account → API →
Create Key, and add it as the GitHub secret **`ABUSEIPDB_API_KEY`**.

**Backfill (one time):** scanners blocked before reporting existed can be reported with
Actions → **report-abuse-backfill** → Run workflow. The default run is a dry run that lists
what would be sent; run it again with `dry_run` = `false` to send. Each report includes the
date the scanner was detected. Without the secret,
the step is skipped. To preview reports locally:
`python3 scripts/report_abuse.py <old blocked-ips.yaml> blocked-ips.yaml --dry-run`.

## Spamhaus DROP: `sync-spamhaus` workflow

[DROP ("Don't Route Or Peer")](https://www.spamhaus.org/drop/) is Spamhaus's list of
netblocks that are hijacked or run by criminal operations (spam, botnet hosting, stolen
address space). No legitimate traffic comes from them, so false positives are close to
zero. Spamhaus publishes it free for any use, with no account or key.

`.github/workflows/sync-spamhaus.yml` runs **daily at 05:53 UTC**, started by the
scheduler Worker, and calls `scripts/sync_spamhaus.py`:

- It downloads the IPv4 and IPv6 lists and rewrites **`blocked-ips-spamhaus.yaml`**:
  new ranges are added, ranges Spamhaus has delisted are removed. A range keeps the date
  it was first added, so a day with no DROP changes makes no commit.
- When something changed, it commits the file straight to `main` and pushes the list with
  `scripts/sync_list.py` in the same run, like the detector's auto-blocks. Unlike those,
  it may remove addresses. `sync_list.py` refuses to shrink the list by more than half
  in one go.
- **Safety checks**, which fail the run instead of writing the file: fewer than 100 ranges
  or a missing metadata line (a broken download), more than 25% of the current ranges
  removed in one run, or a Cloudflare list over 9,500 items (the free plan allows 10,000).
- **Skipped:** any range that covers an address in `allowed-ips.yaml` (listed in the commit message),
  and ranges already blocked by exactly the same entry in the other block files.
- The validator lets this file hold IPv4 ranges as wide as /8, since Spamhaus vouches for
  them; the hand-edited file stays capped at /16.
- DROP ranges are never reported to AbuseIPDB: they're Spamhaus's findings, not yours.

Turn it on with the repository variable **`SPAMHAUS_ENABLED`** = `true`. Run it any time
with Actions → sync-spamhaus → Run workflow. To exempt a range, add the address you need
to `allowed-ips.yaml`; the next sync drops the range covering it.

Spamhaus's per-IP lookups (the ZEN DNS blocklists, such as XBL for infected machines) are
not used: their free use is limited to non-commercial, low-volume queries, and commercial
use needs a Data Query Service key.

## Daily usage report: `usage-report` workflow

The free plan's 100,000 requests a day are shared by **every Worker and every Pages
project with Functions** on the account, and the count resets at 00:00 UTC (6 pm
`.github/workflows/usage-report.yml` runs **daily at
00:23 UTC**, just after the reset, started by the Cloudflare scheduler Worker. It calls
`scripts/usage_report.py`:

- It writes a table of requests per Worker and per Pages project, for the day that
  just ended and for today so far, to the run's **job summary** (Actions → usage-report
  → the run).
- If either day reaches **70%** of the quota (change it with the repo variable
  `USAGE_WARN_PCT`), it opens one GitHub issue, "Workers/Pages usage near the free
  quota", or comments on it if it's already open, so it reaches your phone. It warns
  **once per day** that crosses the threshold, not on every run.
- It finds Cloudflare's analytics datasets at run time, so one the plan doesn't offer
  shows up as a note in the report instead of breaking the run. If no data can be read
  at all, the run fails rather than reporting a fake 0%.

It uses the same `CLOUDFLARE_ANALYTICS_TOKEN`, which needs **Account → Account
Analytics: Read** in addition to Zone → Analytics: Read. Run it any time with
Actions → usage-report → Run workflow.

## Grafana, later

Not needed for blocking, since the PR flow covers it. If you want dashboards (top IPs,
status codes, blocked versus passed requests over time), the low-effort route is
Grafana Cloud's free tier reading the same GraphQL API, through its Cloudflare
integration or the Infinity data source. Logpush, which streams raw logs to storage,
requires a paid or Enterprise plan, so on the free plan the GraphQL API is the way in.

For a quick look without any of this, use the dashboard: Security → Events shows what
the rules blocked, and Analytics → Traffic shows top IPs and paths.

## When a scanner rotates addresses

If the PR lists several IPs from the same network (same `AS…` in the table), replace
them with one entry:

```yaml
- asn: 12345
  comment: 2026-11-24 scanner rotating through AS12345 (hosting provider)
```

Or use a range like `198.51.100.0/24`. Only block a whole ASN for hosting or VPS
networks, never for consumer ISPs.

## What starts the workflows: the Cloudflare scheduler Worker

GitHub's own scheduled events are often late and sometimes dropped, so none of the
workflows has a GitHub `schedule:`. A small Worker, **`cloudflare-waf-gitops-scheduler`**,
uses Cloudflare Cron Triggers instead, and each trigger asks GitHub to run one workflow:

| Cron (UTC) | Starts |
|---|---|
| `41 */3 * * *` | `detect-scanners`, every 3 hours at :41 |
| `23 0 * * *` | `usage-report`, daily just after the quota reset |
| `17 7 * * *` | `tofu` plan with `drift_check=true` (the nightly drift check; also compares the block list) |
| `53 5 * * *` | `sync-spamhaus` (does nothing until `SPAMHAUS_ENABLED` = `true`) |

- Code: `worker/scheduler.js`. Worker, cron triggers and settings: `terraform/scheduler.tf`,
  deployed by the normal plan and apply. Keep the cron list in both files in sync.
- The Worker has no public URL: its workers.dev address and preview URLs are off.
- It costs about 11 Worker runs a day against the 100k free quota. The free plan allows
  5 cron triggers per account; this uses 4.
- Each run is logged in Workers & Pages → cloudflare-waf-gitops-scheduler → **Logs**. A failed
  dispatch (bad token, GitHub down) shows up there as an error.

### The GitHub token (one-time setup)

The Worker needs a GitHub token to start workflows. It's set by hand as a Worker secret,
so it never appears in Git or in the OpenTofu state: see [setup.md](setup.md), step 7.

To run any workflow outside its schedule: Actions → the workflow → **Run workflow**.
