#!/usr/bin/env python3
"""Find IPs probing your zones and propose blocking them.

Reads the last N hours of edge traffic from Cloudflare's GraphQL Analytics API
(dataset httpRequestsAdaptiveGroups), looks at error and redirect responses
(301/302/400/403/404/405), and flags an IP when, within the window, it:
  - requested at least SUSPICIOUS_MIN backup/secret/admin-looking paths, or
  - got errors on at least DISTINCT_MIN different paths (wordlist scanning), or
  - made at least one backup/secret/admin probe AND AbuseIPDB already rates it
    at least ABUSE_FLAG_SCORE (a known attacker, caught early).

With ABUSEIPDB_API_KEY set, flagged IPs and probing candidates are looked up
on AbuseIPDB. Results are cached for ABUSEIPDB_CACHE_HOURS (24) in the file
ABUSEIPDB_CACHE (kept between runs by the workflow), so each IP is looked up
about once a day; at most ABUSEIPDB_CHECK_MAX *new* lookups per run (free
1,000 lookups a day) and the PR table shows each one's reputation. Without the
key, lookups are skipped and only the first two rules apply.

IPs already covered by blocked-ips.yaml, blocked-ips-auto.yaml,
blocked-ips-spamhaus.yaml or allowed-ips.yaml are skipped. Each finding is sorted into a tier (see "Tiers"
below): confident ones are appended to blocked-ips-auto.yaml, with a PR body in
--auto-summary (the workflow merges that PR itself once its plan passes); the
rest are appended to blocked-ips.yaml, with a PR body in --summary, for you to
review. The watchlist (which addresses were seen on earlier hourly passes, and
when auto-blocks happened) is kept in watch.json next to the lookup cache.

Token: Zone > Analytics: Read (all zones you list). Nothing else.

Usage:
  CLOUDFLARE_ANALYTICS_TOKEN=... python3 scripts/detect_scanners.py --dry-run
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
GRAPHQL = "https://api.cloudflare.com/client/v4/graphql"
STATUSES = [301, 302, 400, 403, 404, 405]
SUSPICIOUS_MIN = 10
DISTINCT_MIN = 40
ABUSE_FLAG_SCORE = int(os.environ.get("ABUSE_FLAG_SCORE", "90"))
ABUSEIPDB_CHECK_MAX = int(os.environ.get("ABUSEIPDB_CHECK_MAX", "30"))  # new lookups per run
ABUSEIPDB_CACHE = os.environ.get("ABUSEIPDB_CACHE", "")  # path; empty = no cache
ABUSEIPDB_CACHE_HOURS = float(os.environ.get("ABUSEIPDB_CACHE_HOURS", "24"))


def load_cache(path: str, now: float) -> dict[str, dict]:
    """ip -> {"t": epoch seconds, "data": lookup result}, fresh entries only."""
    if not path:
        return {}
    try:
        raw = json.load(open(path))
    except (OSError, ValueError):
        return {}
    ttl = ABUSEIPDB_CACHE_HOURS * 3600
    return {ip: e for ip, e in raw.items()
            if isinstance(e, dict) and now - float(e.get("t", 0)) < ttl and e.get("data")}


def save_cache(path: str, cache: dict[str, dict]) -> None:
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w") as f:
            json.dump(cache, f)
    except OSError as e:
        print(f"note: could not save AbuseIPDB cache ({e})", file=sys.stderr)
ABUSEIPDB_CHECK = "https://api.abuseipdb.com/api/v2/check"

# Cloudflare's own addresses: its proxy ranges (cloudflare.com/ips) and WARP /
# 1.1.1.1 app egress. Each one is shared by many unrelated users, so a block
# would hit innocent visitors. They are only flagged on sheer volume
# (CLOUDFLARE_MIN_HITS), with a warning in the PR.
CLOUDFLARE_NETS = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "104.28.0.0/16", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)]
CLOUDFLARE_MIN_HITS = int(os.environ.get("CLOUDFLARE_MIN_HITS", "500"))


def is_cloudflare(ip: str, a: dict | None) -> bool:
    """By published range, or by AbuseIPDB's ISP/domain for ranges not listed."""
    addr = ipaddress.ip_address(ip)
    if any(addr.version == n.version and addr in n for n in CLOUDFLARE_NETS):
        return True
    a = a or {}
    return "cloudflare" in (a.get("isp") or "").lower() or (a.get("domain") or "").lower() == "cloudflare.com"
SUSPICIOUS = re.compile(
    r"(\.(zip|rar|7z|tar|tgz|gz|sql|bak|old|backup|swp|env|ini|log|pem|key)$)"
    r"|(^/\.(env|git|svn|hg|ds_store|aws|ssh|htpasswd))"
    r"|(wp-(login|admin|config|content|includes)|xmlrpc\.php|phpmyadmin|/cgi-bin/"
    r"|/vendor/phpunit|/actuator|/server-status|/\.well-known/security\.txt\.bak)",
    re.IGNORECASE,
)

# The free plan doesn't expose every dimension (for example clientAsn). Optional
# ones that Cloudflare refuses are dropped and the query is retried; the three
# required ones are all the detection logic needs.
REQUIRED_DIMS = ["clientIP", "clientRequestPath", "edgeResponseStatus"]
OPTIONAL_DIMS = ["clientCountryName", "clientRequestHTTPHost", "clientAsn"]
NO_ACCESS = re.compile(r"does not have access to the field '([^']+)'", re.IGNORECASE)
_dropped: set[str] = set()  # remembered across zones, so each refusal costs one retry


def build_query(dims: list[str]) -> str:
    fields = "\n          ".join(dims)
    return f"""
query ($zone: string!, $since: Time!, $until: Time!, $statuses: [uint16!]) {{
  viewer {{
    zones(filter: {{ zoneTag: $zone }}) {{
      httpRequestsAdaptiveGroups(
        limit: 10000
        orderBy: [count_DESC]
        filter: {{ datetime_geq: $since, datetime_lt: $until, edgeResponseStatus_in: $statuses }}
      ) {{
        count
        dimensions {{
          {fields}
        }}
      }}
    }}
  }}
}}
"""


def zones_from_tfvars() -> dict[str, str]:
    """Zone name -> ID from terraform/terraform.tfvars (uncommented entries only)."""
    text = (ROOT / "terraform" / "terraform.tfvars").read_text()
    text = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    found = re.findall(r'"([a-z0-9.-]+\.[a-z]{2,})"\s*=\s*\{[^}]*?zone_id\s*=\s*"([0-9a-f]{32})"', text, re.S)
    return dict(found)


def nets(path: Path) -> list:
    data = yaml.safe_load(path.read_text()) or []
    return [ipaddress.ip_network(str(e["ip"]), strict=False) for e in data if isinstance(e, dict) and "ip" in e]


def covered(ip: str, networks: list) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr.version == n.version and addr in n for n in networks)


def post(token: str, body: dict) -> dict:
    req = urllib.request.Request(GRAPHQL, data=json.dumps(body).encode(), headers={
        "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"GraphQL HTTP {e.code}: {e.read().decode(errors='replace')[:500]}")


def query(token: str, zone_id: str, since: str, until: str) -> list[dict]:
    variables = {"zone": zone_id, "since": since, "until": until, "statuses": STATUSES}
    while True:
        dims = REQUIRED_DIMS + [d for d in OPTIONAL_DIMS if d not in _dropped]
        data = post(token, {"query": build_query(dims), "variables": variables})
        errors = data.get("errors") or []
        if not errors:
            zones = data["data"]["viewer"]["zones"]
            return zones[0]["httpRequestsAdaptiveGroups"] if zones else []
        denied = {m.group(1).lower() for e in errors if (m := NO_ACCESS.search(e.get("message", "")))}
        newly = [d for d in dims if d.lower() in denied and d in OPTIONAL_DIMS]
        if not newly:
            # A refused required field, or another error. On the free plan the
            # usual one is a window longer than the dataset allows: lower --hours.
            sys.exit("GraphQL errors: " + "; ".join(e.get("message", "?") for e in errors))
        print(f"note: plan doesn't allow {', '.join(newly)}; continuing without it", file=sys.stderr)
        _dropped.update(newly)


def abuse_lookup(key: str, ip: str) -> dict | None:
    """AbuseIPDB reputation for one IP, or None if the lookup fails."""
    url = f"{ABUSEIPDB_CHECK}?{urllib.parse.urlencode({'ipAddress': ip, 'maxAgeInDays': 90})}"
    req = urllib.request.Request(url, headers={"Key": key, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r).get("data")
    except (urllib.error.URLError, ValueError) as e:
        print(f"note: AbuseIPDB lookup for {ip} failed ({e}); continuing without it", file=sys.stderr)
        return None


def reputation(a: dict | None) -> str:
    if not a:
        return "–"
    usage = (a.get("usageType") or "").split("/")[0].strip()
    parts = [f"{a.get('abuseConfidenceScore', 0)}%", f"{a.get('totalReports', 0)} reports"]
    if usage:
        parts.append(usage)
    if a.get("isTor"):
        parts.append("Tor")
    return " · ".join(parts)


def network(s: dict) -> str:
    parts = [f"AS{s['asn']}" if s.get("asn") else "", s.get("country") or ""]
    return " ".join(p for p in parts if p) or "unknown network"




# Tiers -----------------------------------------------------------------------
# Volume:    high = SUSPICIOUS_MIN probes or DISTINCT_MIN paths in the window.
# Certainty: high = AbuseIPDB score >= ABUSE_FLAG_SCORE.
# Residential = AbuseIPDB usage type Fixed Line ISP or Mobile ISP. A residential
# address could be a real visitor, so it is never auto-blocked if it is in one of
# HOME_COUNTRIES (or its country is unknown). With HOME_COUNTRIES empty (the
# default), no residential address is ever auto-blocked. If your sites serve only
# some countries, list them (e.g. "US" or "US,CA"): residential addresses
# elsewhere are then treated like any other scanner.
#
#   tier 1  high volume, high certainty          -> auto-block
#   tier 3  high volume, low certainty           -> auto-block
#   tier 2  low volume, high certainty (probed)  -> watch; auto-block on a later
#                                                   pass with new activity
#   tier 4  low volume, low certainty, residential with TIER4_MIN_PROBES probes
#                                                -> review PR, "watching (pass 1)",
#                                                   then "confirmed (pass 2+)"
#   other   low volume, low certainty, data center -> watched only
#
# Never auto-blocked (review PR at most): no reputation data, IPv6 (a block is a
# whole /64), Cloudflare addresses, and anything over AUTO_MAX in AUTO_WINDOW_HOURS.
AUTO_MAX = int(os.environ.get("AUTO_MAX", "25"))
AUTO_WINDOW_HOURS = float(os.environ.get("AUTO_WINDOW_HOURS", "6"))
TIER4_MIN_PROBES = int(os.environ.get("TIER4_MIN_PROBES", "3"))
PASS_GAP_MINUTES = 50          # a new pass counts once per hourly run, at most
WATCH_KEEP_HOURS = 72          # forget an address not seen for this long
HOME_COUNTRIES = {c.strip().upper() for c in os.environ.get("HOME_COUNTRIES", "").split(",") if c.strip()}
RESIDENTIAL = ("fixed line isp", "mobile isp")
AUTO_FILE = ROOT / "blocked-ips-auto.yaml"


def load_watch(path: str) -> dict:
    if not path:
        return {"ips": {}, "auto_log": []}
    try:
        w = json.load(open(path))
    except (OSError, ValueError):
        w = {}
    return {"ips": w.get("ips") or {}, "auto_log": w.get("auto_log") or []}


def save_watch(path: str, w: dict) -> None:
    if not path:
        return
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w") as f:
            json.dump(w, f)
    except OSError as e:
        print(f"note: could not save the watchlist ({e})", file=sys.stderr)


def update_pass(w: dict, ip: str, hits: int, now: float) -> int:
    """Record this run's sighting; return the pass count.

    A later pass counts only when the address has new activity (its hit count in
    the rolling window went up) at least PASS_GAP_MINUTES after the last pass."""
    e = w["ips"].get(ip)
    if e is None:
        e = w["ips"][ip] = {"first_seen": now, "last_pass": now, "passes": 1, "last_hits": hits}
    elif hits > e.get("last_hits", 0) and now - e.get("last_pass", 0) >= PASS_GAP_MINUTES * 60:
        e["passes"] = e.get("passes", 1) + 1
        e["last_pass"] = now
    e["last_hits"], e["last_seen"] = hits, now
    return e["passes"]


def country_of(s: dict, a: dict | None) -> str:
    code = ((a or {}).get("countryCode") or "").upper()
    if not code and re.fullmatch(r"[A-Za-z]{2}", s.get("country") or ""):
        code = s["country"].upper()
    return code


def is_residential(a: dict | None) -> bool:
    usage = ((a or {}).get("usageType") or "").lower()
    return any(r in usage for r in RESIDENTIAL)


def append_entries(path: Path, entries: list[dict], header: str = "") -> None:
    """Append as text so the file's comments and layout survive. An empty list
    is written as `[]`, which can't be followed by entries."""
    text = path.read_text() if path.exists() else header
    text = re.sub(r"^\[\]\s*$", "", text, flags=re.M).rstrip("\n")
    path.write_text(text + "\n\n" + yaml.safe_dump(entries, sort_keys=False, width=1000))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hours", type=int, default=int(os.environ.get("DETECT_HOURS", "24")))
    ap.add_argument("--dry-run", action="store_true", help="print findings, don't edit the block files")
    ap.add_argument("--summary", default="detect-summary.md", help="where to write the review PR body")
    ap.add_argument("--auto-summary", default="detect-auto-summary.md",
                    help="where to write the auto-block PR body")
    args = ap.parse_args()
    for f in (args.summary, args.auto_summary):  # a file left from an earlier run would open a stale PR
        Path(f).unlink(missing_ok=True)

    token = os.environ.get("CLOUDFLARE_ANALYTICS_TOKEN")
    if not token:
        sys.exit("Set CLOUDFLARE_ANALYTICS_TOKEN (Zone > Analytics: Read).")
    zones = zones_from_tfvars()
    if not zones:
        sys.exit("No zones with real zone IDs in terraform/terraform.tfvars.")

    blocked = nets(ROOT / "blocked-ips.yaml") + [
        n for f in (AUTO_FILE, ROOT / "blocked-ips-spamhaus.yaml") if f.exists() for n in nets(f)]
    allowed = nets(ROOT / "allowed-ips.yaml")
    until = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    since = until - dt.timedelta(hours=args.hours)
    iso = lambda t: t.isoformat().replace("+00:00", "Z")
    now_ts = until.timestamp()

    stats: dict[str, dict] = defaultdict(lambda: {
        "hits": 0, "suspicious": 0, "paths": set(), "samples": [], "zones": set(), "asn": None, "country": None})
    for name, zone_id in zones.items():
        for row in query(token, zone_id, iso(since), iso(until)):
            d, n = row["dimensions"], row["count"]
            ip, path = d["clientIP"], d["clientRequestPath"] or "/"
            if covered(ip, blocked) or covered(ip, allowed):
                continue
            s = stats[ip]
            s["hits"] += n
            s["paths"].add(path)
            s["zones"].add(name)
            s["asn"], s["country"] = d.get("clientAsn"), d.get("clientCountryName")
            if SUSPICIOUS.search(path):
                s["suspicious"] += n
                if len(s["samples"]) < 8:
                    host = d.get("clientRequestHTTPHost") or name
                    s["samples"].append(f"{d['edgeResponseStatus']} {host}{path}")

    high = {ip for ip, s in stats.items()
            if s["suspicious"] >= SUSPICIOUS_MIN or len(s["paths"]) >= DISTINCT_MIN}
    # Everything worth a decision: high volume, or at least one probe.
    seen = {ip for ip, s in stats.items() if ip in high or s["suspicious"] >= 1}

    # AbuseIPDB: high-volume IPs first, then the rest by probe count. Cached
    # 24 h and capped per run to stay inside the free daily quota.
    abuse: dict[str, dict | None] = {}
    key = os.environ.get("ABUSEIPDB_API_KEY", "")
    if key:
        order = sorted(seen, key=lambda ip: (ip not in high, -stats[ip]["suspicious"], -stats[ip]["hits"]))
        cache = load_cache(ABUSEIPDB_CACHE, now_ts)
        hits = new = 0
        for ip in order:
            if ip in cache:
                abuse[ip] = cache[ip]["data"]
                hits += 1
            elif new < ABUSEIPDB_CHECK_MAX:
                abuse[ip] = abuse_lookup(key, ip)
                new += 1
                if abuse[ip]:  # failed lookups aren't cached, so they're retried next run
                    cache[ip] = {"t": now_ts, "data": abuse[ip]}
        skipped = len(order) - hits - new
        print(f"note: AbuseIPDB: {hits} from cache, {new} new lookups"
              + (f", {skipped} left for later runs (limit {ABUSEIPDB_CHECK_MAX})" if skipped else ""),
              file=sys.stderr)
        save_cache(ABUSEIPDB_CACHE, cache)

    # The watchlist lives next to the lookup cache (same Actions cache entry).
    watch_path = os.environ.get("DETECT_WATCHLIST") or (
        os.path.join(os.path.dirname(ABUSEIPDB_CACHE), "watch.json") if ABUSEIPDB_CACHE else "")
    watch = load_watch(watch_path)
    watch["ips"] = {ip: e for ip, e in watch["ips"].items()
                    if now_ts - e.get("last_seen", e.get("first_seen", 0)) < WATCH_KEEP_HOURS * 3600}
    window = AUTO_WINDOW_HOURS * 3600
    watch["auto_log"] = [t for t in watch["auto_log"] if now_ts - t < window]
    budget = max(0, AUTO_MAX - len(watch["auto_log"]))

    auto: dict[str, dict] = {}     # ip -> decision
    review: dict[str, dict] = {}
    watching: dict[str, dict] = {}
    for ip in seen:
        s, a = stats[ip], abuse.get(ip)
        passes = update_pass(watch, ip, s["hits"], now_ts)
        if (a or {}).get("isWhitelisted"):
            print(f"note: {ip} is whitelisted on AbuseIPDB; not flagging it", file=sys.stderr)
            continue
        if is_cloudflare(ip, a):
            if s["hits"] >= CLOUDFLARE_MIN_HITS:
                review[ip] = {"tier": "–", "note": "⚠ Cloudflare", "cloudflare": True}
            else:
                print(f"note: {ip} is a Cloudflare address ({s['hits']} hits < "
                      f"{CLOUDFLARE_MIN_HITS}); not flagging it", file=sys.stderr)
            continue

        is_high = ip in high
        sure = bool(a) and a.get("abuseConfidenceScore", 0) >= ABUSE_FLAG_SCORE
        res = is_residential(a)
        country = country_of(s, a)
        domestic_home = res and (not HOME_COUNTRIES or country in HOME_COUNTRIES or not country)
        v6 = ipaddress.ip_address(ip).version == 6
        d = {"passes": passes, "country": country, "residential": res}

        if is_high:
            d["tier"] = "1" if sure else "3"
        elif sure:
            d["tier"] = "2"
        elif res and s["suspicious"] >= TIER4_MIN_PROBES:
            d["tier"] = "4"
        else:
            watching[ip] = {**d, "tier": "–"}
            continue

        if d["tier"] == "4":
            d["note"] = f"watching (pass 1)" if passes < 2 else f"confirmed (pass {passes})"
            review[ip] = d
        elif not a:
            # No reputation data (no key, failed lookup, or over the lookup
            # limit): the old rule, a PR for high volume only.
            if is_high:
                review[ip] = {**d, "note": "no AbuseIPDB data"}
        elif domestic_home:
            review[ip] = {**d, "note": "home/mobile connection" + (f" in {country}" if country else ", country unknown")}
        elif v6:
            review[ip] = {**d, "note": "IPv6 (blocks the /64)"}
        elif d["tier"] == "2" and passes < 2:
            watching[ip] = d
        else:
            auto[ip] = d

    # The safety limit: at most AUTO_MAX auto-blocks per rolling window, the
    # most certain and busiest first. The rest wait for review.
    ranked = sorted(auto, key=lambda ip: (auto[ip]["tier"], -stats[ip]["hits"]))
    for ip in ranked[budget:]:
        review[ip] = {**auto.pop(ip), "note": f"over the auto-block limit ({AUTO_MAX} per {AUTO_WINDOW_HOURS:g} h)"}
    if not args.dry_run:
        watch["auto_log"] += [now_ts] * len(auto)
        for ip in auto:
            watch["ips"].pop(ip, None)
    save_watch(watch_path, watch)

    if watching:
        print(f"note: watching {len(watching)} address(es): " + ", ".join(
            f"{ip} (tier {d['tier']}, pass {d['passes']})" for ip, d in sorted(watching.items())), file=sys.stderr)

    today = until.date().isoformat()

    def build(group: dict[str, dict], label: str) -> tuple[list[dict], list[str]]:
        entries, rows = [], []
        for ip in sorted(group, key=lambda ip: -stats[ip]["hits"]):
            s, a, d = stats[ip], abuse.get(ip), group[ip]
            addr = ipaddress.ip_address(ip)
            target = str(ipaddress.ip_network(f"{ip}/64", strict=False)) if addr.version == 6 else ip
            rep = f", AbuseIPDB {a.get('abuseConfidenceScore', 0)}%" if a else ""
            tier = f", tier {d['tier']}" if d.get("tier", "–") != "–" else ""
            note = f" [{d['note']}]" if d.get("note") else ""
            reason = (f"{today} auto-detected{label}{tier}: {s['hits']} error/redirect hits, {len(s['paths'])} paths, "
                      f"{s['suspicious']} backup/secret probes on {', '.join(sorted(s['zones']))} "
                      f"({network(s)}{rep}){note}")
            entries.append({"ip": target, "comment": reason})
            rows.append(f"| `{target}` | {d.get('tier', '–')} | {d.get('note', '')} | {s['hits']} | {len(s['paths'])} |"
                        f" {s['suspicious']} | {network(s)} | {reputation(a)} |"
                        f" {'<br>'.join(f'`{x}`' for x in s['samples'][:4]) or '(wordlist on many paths)'} |")
        return entries, rows

    header = ["| IP | Tier | Note | Hits | Paths | Probes | Network | AbuseIPDB | Sample requests |",
              "|---|---|---|---|---|---|---|---|---|"]
    tiers_help = ("Tiers: 1 = high volume, AbuseIPDB ≥ {s}% · 2 = low volume, AbuseIPDB ≥ {s}%, seen on two passes · "
                  "3 = high volume, lower score · 4 = low volume, lower score, home/mobile connection."
                  ).format(s=ABUSE_FLAG_SCORE)

    auto_entries, auto_rows = build(auto, " (auto-blocked)")
    review_entries, review_rows = build(review, "")

    if auto_entries:
        Path(args.auto_summary).write_text("\n".join([
            f"Automated scan of the last {args.hours} h found {len(auto_entries)} scanner(s) confident enough "
            "to block without review. **This PR merges and applies itself** once its plan shows only "
            "the block list changing. It only adds lines to `blocked-ips-auto.yaml`.",
            "",
            *header, *auto_rows, "",
            tiers_help, "",
            ("Home and mobile connections in " + ", ".join(sorted(HOME_COUNTRIES)) if HOME_COUNTRIES
             else "Home and mobile connections") + " are never auto-blocked; they go to the review PR. "
            f"At most {AUTO_MAX} addresses are auto-blocked per {AUTO_WINDOW_HOURS:g} h.",
            "To undo one, delete its line from `blocked-ips-auto.yaml` in a PR and add it to "
            "`allowed-ips.yaml` so it isn't flagged again.",
        ]) + "\n")

    if review_entries:
        Path(args.summary).write_text("\n".join([
            f"Automated scan of the last {args.hours} h of Cloudflare traffic found {len(review_entries)} IP(s) "
            "that need your review. Merging this PR adds them to `blocked-ips.yaml` and blocks them at the edge.",
            "",
            *header, *review_rows, "",
            tiers_help,
            "Notes: *home/mobile connection* could be a real visitor · *watching (pass 1)* = seen once; "
            "*confirmed (pass N)* = came back with new probes on a later hourly pass · "
            "*no AbuseIPDB data* = the old volume rule, without a reputation check.",
            *([f"⚠ Cloudflare = a Cloudflare WARP/proxy address, shared by many unrelated users. Flagged only "
               f"because it sent ≥ {CLOUDFLARE_MIN_HITS} requests; blocking it can block real visitors."]
              if any(d.get("cloudflare") for d in review.values()) else []),
            "",
            "Before merging: make sure none of these is you, a visitor, an uptime monitor, or one of your servers.",
            "To skip one, delete its entry in this PR; to never flag it, add it to `allowed-ips.yaml`.",
        ]) + "\n")

    if not auto_entries and not review_entries:
        print(f"No new scanners to block in the last {args.hours} h across {len(zones)} zone(s)"
              + (f"; watching {len(watching)}." if watching else "."))
        return 0
    for f in (args.auto_summary, args.summary):
        if Path(f).exists():
            print(Path(f).read_text())

    if not args.dry_run:
        if auto_entries:
            append_entries(AUTO_FILE, auto_entries)
        if review_entries:
            append_entries(ROOT / "blocked-ips.yaml", review_entries)
    return 0


if __name__ == "__main__":
    sys.exit(main())
