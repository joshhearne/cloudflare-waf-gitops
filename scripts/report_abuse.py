#!/usr/bin/env python3
"""Report newly blocked scanners to AbuseIPDB.

Compares the block files (blocked-ips.yaml and blocked-ips-auto.yaml) before
and after a merge and reports each IP that the merge added, if it is a single address the detector flagged (its comment
says "auto-detected"). Ranges, ASN entries and hand-added IPs are not
reported. It runs after a merged PR you reviewed (blocklist.yml) or after the
detector's own auto-block commit (detect-scanners.yml).

Reports carry the evidence (request counts and the kind of paths probed) but
none of your domain or subdomain names: AbuseIPDB reports are public.

Usage:
  ABUSEIPDB_API_KEY=... python3 scripts/report_abuse.py BEFORE.yaml AFTER.yaml [--dry-run]
  ABUSEIPDB_API_KEY=... python3 scripts/report_abuse.py --before A.yaml B.yaml --after C.yaml D.yaml
  ABUSEIPDB_API_KEY=... python3 scripts/report_abuse.py --backfill blocked-ips.yaml blocked-ips-auto.yaml
    (one-time: report every auto-detected single address already in the files)
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

import yaml

API = "https://api.abuseipdb.com/api/v2/report"
CATEGORIES = "15,21"  # 15 Hacking, 21 Web App Attack
STATS = re.compile(r"(\d+) error/redirect hits, (\d+) paths, (\d+) backup/secret probes")
DATE = re.compile(r"^(\d{4}-\d{2}-\d{2})\b")


def entries(path: str) -> dict[str, str]:
    """ip -> comment, single addresses only."""
    try:
        data = yaml.safe_load(open(path)) or []
    except FileNotFoundError:
        return {}
    out = {}
    for e in data:
        if not isinstance(e, dict) or "ip" not in e:
            continue
        ip = str(e["ip"]).strip()
        try:
            ipaddress.ip_address(ip)  # single address, not a range
        except ValueError:
            continue
        out[ip] = str(e.get("comment") or "")
    return out


def report_comment(detector_comment: str) -> str:
    m = STATS.search(detector_comment)
    if m:
        hits, paths, probes = m.groups()
        evidence = (f"{hits} requests for {paths} distinct non-existent paths within 24 h, "
                    f"{probes} of them targeting secret, backup or admin files")
    else:
        evidence = "requests for secret, backup or admin files"
    d = DATE.match(detector_comment)
    observed = f" Observed {d.group(1)}." if d else ""
    return (f"Automated web vulnerability scanning: {evidence} "
            "(e.g. /.env, /.git/config, wp-login.php, xmlrpc.php, *.sql dumps). "
            f"Blocked at the edge.{observed}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="*", help="BEFORE.yaml AFTER.yaml, or with --backfill the files to report")
    ap.add_argument("--before", nargs="+", default=[], help="block files before the merge (several allowed)")
    ap.add_argument("--after", nargs="+", default=[], help="block files after the merge (several allowed)")
    ap.add_argument("--backfill", action="store_true",
                    help="report every auto-detected single address in the files given")
    ap.add_argument("--dry-run", action="store_true", help="print what would be reported")
    args = ap.parse_args()
    def merged(paths: list[str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for p in paths:
            out.update(entries(p))
        return out

    if args.backfill:
        if not args.files:
            ap.error("--backfill needs at least one file")
        before, after = {}, merged(args.files)
    elif args.before or args.after:
        if args.files or not (args.before and args.after):
            ap.error("give both --before and --after, and no other files")
        before, after = merged(args.before), merged(args.after)
    elif len(args.files) == 2:
        before, after = entries(args.files[0]), entries(args.files[1])
    else:
        ap.error("give BEFORE AFTER, --before ... --after ..., or --backfill FILE...")
    new = {ip: c for ip, c in after.items() if ip not in before and "auto-detected" in c}
    if not new:
        print("No newly blocked auto-detected addresses to report.")
        return 0

    key = os.environ.get("ABUSEIPDB_API_KEY", "")
    if not key and not args.dry_run:
        print("ABUSEIPDB_API_KEY is not set; not reporting.")
        return 0

    reported = failed = 0
    for ip, comment in new.items():
        text = report_comment(comment)
        if args.dry_run:
            print(f"would report {ip}: {text}")
            continue
        body = urllib.parse.urlencode({"ip": ip, "categories": CATEGORIES, "comment": text}).encode()
        req = urllib.request.Request(API, data=body, method="POST",
                                     headers={"Key": key, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                score = json.load(r).get("data", {}).get("abuseConfidenceScore")
            print(f"reported {ip} (AbuseIPDB confidence now {score}%)")
            reported += 1
        except urllib.error.HTTPError as e:
            # 429: already reported within 15 minutes, or the daily limit. Not fatal.
            detail = e.read().decode(errors="replace")[:200]
            print(f"::warning::AbuseIPDB refused {ip}: HTTP {e.code} {detail}")
            failed += 1
        except urllib.error.URLError as e:
            print(f"::warning::Could not reach AbuseIPDB for {ip}: {e.reason}")
            failed += 1

    if not args.dry_run:
        print(f"Reported {reported}, failed {failed}, of {len(new)} new address(es).")
    return 0  # reporting never fails the apply job


if __name__ == "__main__":
    sys.exit(main())
