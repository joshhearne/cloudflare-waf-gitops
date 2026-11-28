#!/usr/bin/env python3
"""Show what exists in Cloudflare today, before Terraform takes it over.

Prints, for the account:
  - every custom list (name, ID, item count), and the items of blocked_ip_addresses
  - every zone, with its ID and the rules in its custom firewall, Single
    Redirect and rate limiting rulesets (the three rulesets Terraform can own)
  - the `import { }` blocks to paste into terraform/imports.tf
  - a terraform.tfvars `zones` skeleton with the real zone IDs

It only reads. Run it with a temporary, read-only token:
  Account > Account Rule Lists: Read
  Zone > Zone: Read, Zone WAF: Read, Dynamic URL Redirects: Read   (All zones)

Usage:
  export CLOUDFLARE_API_TOKEN=...      # read-only, delete it afterwards
  export CLOUDFLARE_ACCOUNT_ID=...
  python3 scripts/discover.py > discovery.txt   # don't commit this file
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

API = "https://api.cloudflare.com/client/v4"
LIST_NAME = "blocked_ip_addresses"
PHASES = {
    "http_request_firewall_custom": ("custom_firewall", "Custom firewall rules"),
    "http_request_dynamic_redirect": ("www_redirect", "Single Redirects"),
    "http_ratelimit": ("rate_limit", "Rate limiting"),
}


def call(path: str, token: str, params: str = "") -> dict | None:
    req = urllib.request.Request(f"{API}{path}{params}", headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        if e.code == 404:  # e.g. a phase entrypoint that was never created
            return None
        body = e.read().decode(errors="replace")[:300]
        sys.exit(f"GET {path} failed: HTTP {e.code}: {body}")


def paged(path: str, token: str) -> list:
    out, page = [], 1
    while True:
        data = call(path, token, f"?per_page=50&page={page}")
        out += data["result"]
        info = data.get("result_info") or {}
        if page >= info.get("total_pages", 1):
            return out
        page += 1


def main() -> int:
    token = os.environ.get("CLOUDFLARE_API_TOKEN")
    account = os.environ.get("CLOUDFLARE_ACCOUNT_ID")
    if not token or not account:
        sys.exit("Set CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID.")

    imports: list[str] = []

    print("== Account lists")
    lists = call(f"/accounts/{account}/rules/lists", token)["result"]
    for lst in lists:
        print(f"  {lst['name']}  kind={lst['kind']}  items={lst.get('num_items')}  id={lst['id']}")
        if lst["name"] == LIST_NAME:
            imports.append(f'import {{\n  to = cloudflare_list.blocked\n  id = "{account}/{lst["id"]}"\n}}')
            items, cursor = [], ""
            while True:  # list items use cursor paging, not page numbers
                data = call(f"/accounts/{account}/rules/lists/{lst['id']}/items", token,
                            f"?cursor={cursor}" if cursor else "")
                items += data["result"]
                cursor = ((data.get("result_info") or {}).get("cursors") or {}).get("after")
                if not cursor:
                    break
            print("    items (copy any missing ones into blocked-ips.yaml):")
            for it in items:
                print(f"      - ip: {it.get('ip') or it.get('asn')}\n        comment: {it.get('comment') or ''}")
    if not any(lst["name"] == LIST_NAME for lst in lists):
        print(f"  (no list named {LIST_NAME}; Terraform will create it)")

    zones = [z for z in paged("/zones", token) if z["account"]["id"] == account]
    tfvars = []
    for z in zones:
        print(f"\n== Zone {z['name']}  id={z['id']}  plan={z.get('plan', {}).get('name')}")
        tfvars.append(f'  "{z["name"]}" = {{\n    zone_id = "{z["id"]}"\n  }}')
        for phase, (resource, label) in PHASES.items():
            data = call(f"/zones/{z['id']}/rulesets/phases/{phase}/entrypoint", token)
            rules = (data or {}).get("result", {}).get("rules") or []
            if not data:
                print(f"  {label}: none")
                continue
            rs_id = data["result"]["id"]
            print(f"  {label}: ruleset {rs_id} (name {data['result'].get('name')!r}), {len(rules)} rule(s)")
            for r in rules:
                state = "" if r.get("enabled", True) else " (DISABLED)"
                print(f"    - [{r['action']}]{state} {r.get('description') or r.get('ref')}")
                print(f"      expression: {r['expression']}")
            imports.append(
                f"# {z['name']} {label}: only if this zone is in var.zones"
                + (" with that feature on" if resource != "custom_firewall" else "")
                + f"\nimport {{\n  to = cloudflare_ruleset.{resource}[\"{z['name']}\"]\n"
                f"  id = \"zones/{z['id']}/{rs_id}\"\n}}"
            )

    print("\n== Paste into terraform/imports.tf (keep only the zones you manage)\n")
    print("\n\n".join(imports))
    print("\n== zones skeleton for terraform/terraform.tfvars\n")
    print(f'account_id = "{account}"\n\nzones = {{\n' + "\n".join(tfvars) + "\n}")
    print("\nReminder: every rule listed above for a managed zone must be in the code "
          "(built in, or in extra_rules) or the apply deletes it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
