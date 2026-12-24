# Setup and first run

Do these in order. Steps 4 to 6 are the risky part (taking over rules that already
exist in your zones), so read the plan carefully there. Nothing runs in GitHub Actions
until step 3 sets `CLOUDFLARE_ACCOUNT_ID`, except `template-check`, which needs no account.

## 1. Your copy of the repo

Click **Use this template** → **Create a new repository**, or fork. A **private** repo
is the safer default: your zones, block list and trusted IPs aren't secrets, but there's
no reason to publish them.

Then Settings → Actions → General → Workflow permissions: turn on
**"Allow GitHub Actions to create and approve pull requests"**. The detector needs it to
open its PRs.

## 2. State: Cloudflare R2, encrypted

The repo uses **OpenTofu** (an open-source fork of Terraform; same `.tf` files). State
is never committed (`.gitignore` excludes `*.tfstate*` and `.terraform/`). It lives in an
R2 bucket, and OpenTofu encrypts it with your passphrase before upload.

1. Cloudflare dashboard → **R2 Object Storage**. If asked, enable R2; the free tier
   covers this (the state file is a few KB).
2. **Create bucket** named **`cloudflare-waf-gitops-state`**. Location: automatic.
   (Another name works too: change `bucket` in `terraform/versions.tf` to match.)
3. R2 overview → **Manage API tokens** → **Create API token**:
   - Permissions: **Object Read & Write**
   - Specify bucket: that bucket only
   - Create it, then copy the **Access Key ID** and **Secret Access Key**. They're
     shown once.
4. Make a **state passphrase**: at least 16 characters, ideally a long random one from
   your password manager. **Save it in your password manager.** If it's lost, the state
   can't be decrypted, and you'd have to re-import everything.

## 3. Cloudflare tokens and GitHub settings

### Cloudflare API tokens (least privilege)

Create them under My Profile → API Tokens → Create Custom Token. For each one, set
**Zone Resources** to the specific zones you'll manage, not "All zones".

**a) Deploy token** (used by OpenTofu) → GitHub secret `CLOUDFLARE_API_TOKEN`

| Scope | Permission | Why |
|---|---|---|
| Account | Account Rule Lists: Write | the `blocked_ip_addresses` list |
| Zone | Zone WAF: Write | custom rules and rate limiting rulesets |
| Zone | Dynamic URL Redirects: Write | only if any zone has `www_redirect = true` |
| Account | Bulk URL Redirects: Write (may be listed as Mass URL Redirects) | only if `pages_dev_redirects` is set |
| Account | Workers Scripts: Write | the scheduler Worker and its cron triggers |

**b) Analytics token** → GitHub secret `CLOUDFLARE_ANALYTICS_TOKEN` (detector and usage report)

| Scope | Permission | Why |
|---|---|---|
| Zone | Analytics: Read | the detector's traffic queries |
| Account | Account Analytics: Read | the usage report |

**c) Discovery token** (temporary; use it on your computer for step 4, then delete it)

| Scope | Permission |
|---|---|
| Account | Account Rule Lists: Read |
| Zone | Zone: Read, Zone WAF: Read, Dynamic URL Redirects: Read (All zones) |

### GitHub secrets and variables

Repo → Settings → Secrets and variables → Actions:

| Kind | Name | Value |
|---|---|---|
| Secret | `CLOUDFLARE_API_TOKEN` | deploy token (a) |
| Secret | `CLOUDFLARE_ANALYTICS_TOKEN` | analytics token (b), for the detector and usage report |
| Secret | `R2_ACCESS_KEY_ID` | from step 2.3 |
| Secret | `R2_SECRET_ACCESS_KEY` | from step 2.3 |
| Secret | `TOFU_STATE_PASSPHRASE` | from step 2.4 |
| Secret | `ABUSEIPDB_API_KEY` | optional, see step 8 |
| Variable | `CLOUDFLARE_ACCOUNT_ID` | your account ID (dashboard → any zone → Overview, right sidebar). **Set this last**: it turns the workflows on. |

If a required one is missing, the plan fails at "Check repository settings" and names it.

## 4. See what exists today

```bash
export CLOUDFLARE_API_TOKEN=<discovery token> CLOUDFLARE_ACCOUNT_ID=<account id>
python3 scripts/discover.py > discovery.txt    # don't commit it
```

It lists every zone with its ID, every rule in each zone's custom firewall, redirect and
rate limiting rulesets, the items of an existing `blocked_ip_addresses` list, and
ready-made `import { }` blocks.

## 5. Fill in the config

- Copy `terraform/terraform.tfvars.example` to **`terraform/terraform.tfvars`**. Set
  `account_id`, `github_repository` (your copy, `owner/repo`), and one entry per zone you
  want managed, with its `zone_id`. Starting with one zone is fine; add more later.
- For each managed zone, copy every existing custom rule from `discovery.txt` into that
  zone's `extra_rules`, except a rule that only blocks `$blocked_ip_addresses`: the
  block-list rule is built in. Free plan: 5 custom rules per zone in total, and this repo
  uses up to 3 (trusted skip, block list, probe rule).
- Put your own addresses in `allowed-ips.yaml` (servers, office, home, monitors).
- If you already have a `blocked_ip_addresses` list, copy its IPs into `blocked-ips.yaml`.
- If anything already exists (the list, a zone's custom rules, redirects or rate
  limiting), create `terraform/imports.tf` with the matching `import { }` blocks from
  `discovery.txt`. Only import the redirect and rate limiting rulesets for zones where
  you turn those features on.
- Check the probe rule against your sites. It blocks any `.php`, `/cgi-bin/` and `/wp-`
  path, plus secrets and database dumps. A zone that really serves PHP (or proxies an
  app that does) needs `probe_broad_exempt_hosts`, or `probe_rule = false`. Add archive
  extensions to `probe_extensions` only where nothing serves real downloads.

## 6. First PR

Open a PR with these changes. In the plan comment, expect:

- `cloudflare_ruleset.custom_firewall["…"]`: **created**, or **imported** then **updated in
  place** (your old block rule replaced by `block_ip_list`, the probe rule added).
- The scheduler Worker and its cron trigger: **will be created**.
- **Nothing you want is being deleted.** If a rule you care about is listed as removed,
  add it to `extra_rules` and push again.

Merge. After the apply succeeds, delete `imports.tf` in a follow-up PR.

The IP list (`blocked_ip_addresses` by default) isn't managed by OpenTofu:
`scripts/sync_list.py` pushes the block files to it in one API call, and creates it if it
doesn't exist. The apply job runs it before `tofu apply`, so the list is there before the
rule that uses it. A PR that changes a block file also gets a "Block list change" comment.

## 7. The scheduler's GitHub token

The first apply created the Worker **`cloudflare-waf-gitops-scheduler`**. It starts the
detector (every 3 hours), the daily usage report and the nightly drift check. It needs a GitHub
token, set by hand so it never appears in Git or in the state:

1. GitHub → Settings → Developer settings → **Fine-grained tokens** → Generate new token.
   - Repository access: **Only select repositories** → your copy of this repo.
   - Permissions → Repository → **Actions: Read and write**. Nothing else.
   - Expiration: up to a year. Put a renewal reminder in your calendar; when it expires
     the schedules stop.
2. Cloudflare → Workers & Pages → **cloudflare-waf-gitops-scheduler** → Settings →
   Variables and Secrets → Add → type **Secret**, name **`GITHUB_TOKEN`**, value: the token.

Check Workers & Pages → the Worker → **Logs** after the next run (every 3 hours, at :41): each run logs
"Dispatched detect-scanners.yml".

## 8. Detector and AbuseIPDB (optional, recommended)

1. Try the detector locally first:
   `CLOUDFLARE_ANALYTICS_TOKEN=… python3 scripts/detect_scanners.py --dry-run`
2. Create a free account at abuseipdb.com, verify your email, then Account → API →
   Create Key, and add it as the secret **`ABUSEIPDB_API_KEY`**. Without it the detector
   still works, but never auto-blocks: everything goes to your review PR.
3. Decide on **`HOME_COUNTRIES`** (repository variable). Home and mobile connections in
   these countries are never auto-blocked, because they could be real visitors. Leave it
   empty and no home connection is ever auto-blocked. If your sites serve only, say, the
   US, set `US`: a home connection elsewhere that scans you is then blocked like any other.
4. Set the repository variable **`DETECT_ENABLED`** = `true`.

How it decides what to block: [docs/observability.md](observability.md).

**Spamhaus DROP** (optional, recommended): set the repository variable
**`SPAMHAUS_ENABLED`** = `true`, then run Actions → sync-spamhaus once. It adds Spamhaus's
list of hijacked and criminal netblocks (about 1,800 ranges) to the block list, committed
and pushed in the same run, and keeps it in sync daily. No account or key needed.

## 9. Protect `main`

Settings → Rules → Rulesets → New branch ruleset; target: default branch:

- **Block force pushes** and **Restrict deletions**.

Don't add **Require a pull request** or **Require status checks** here. The detector and
the Spamhaus sync commit their own files straight to `main` with the built-in token (that
is what keeps them cheap), and where rulesets are enforced (public repos, or a paid plan)
those two rules would refuse their pushes. Their runs would then fail with "Couldn't push
... to main".

What keeps changes reviewed instead is the apply jobs in `tofu.yml` and `blocklist.yml`:
they only apply commits that came from a merged PR. A direct push fails the run with
"Direct push to main: not applied" and changes nothing in Cloudflare. To apply a direct
push deliberately (an emergency), put `[direct-apply]` in its commit message.

The bots never go through those jobs, and each one only edits its own file:
`blocked-ips-auto.yaml` (the detector, adding lines only) and `blocked-ips-spamhaus.yaml`
(the DROP sync). They push the list themselves in the same run. Everything else, including
the detector's review PR, waits for you. The nightly drift check fails, and GitHub emails
you, if anyone changes these rules or the block list in the dashboard.

## 10. Worth checking outside this repo

- **Workers on `*.workers.dev` skip your zone rules.** If a Worker serves one of your
  sites, set `workers_dev = false` and `preview_urls = false` in its wrangler config so
  scanners can't go around the block. Pages projects: use `pages_dev_redirects`.
- **Bot Fight Mode** (Security → Bots) can't be bypassed by skip rules on the free plan,
  so it may challenge your own server-to-server calls and uptime monitors even when
  they're in `allowed-ips.yaml`. Test them after turning it on.
- **Rate limiting:** set `rate_limit = { requests_per_period = 50 }` on a zone only after
  `allowed-ips.yaml` has your addresses; OpenTofu refuses it while the file is empty. On
  the free plan the block lasts 10 seconds, but renews while the flood continues.
