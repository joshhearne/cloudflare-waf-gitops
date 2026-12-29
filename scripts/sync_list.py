#!/usr/bin/env python3
"""Push the block files to the Cloudflare IP list, outside OpenTofu.

The list (blocked_ip_addresses) holds ~2,000 items once Spamhaus DROP is in it.
OpenTofu re-read every item, page by page, on each plan and apply (about five
minutes a run), so the list's items are managed here instead: one bulk
"replace all items" call, a few seconds. OpenTofu still manages the rules that
reference the list by name.

Source of truth: every `ip` entry in blocked-ips.yaml, blocked-ips-auto.yaml
and blocked-ips-spamhaus.yaml (ASN entries live in the rule expression, not the
list). Run scripts/validate_ips.py first; this script assumes valid files.

  --diff         compare the files with the live list; print a summary (and
                 write it as markdown with --summary). Exit 0 either way, or 3
                 with --fail-on-diff when they differ (the nightly drift check).
  --apply        replace the list's items with the files' entries, if they differ.

Safety: --apply refuses when the files hold fewer than half the live items
(a broken or truncated file would otherwise empty the list), unless
ALLOW_LARGE_REMOVAL=true. It also refuses when a block file has uncommitted
changes, such as the detector's review entries waiting on their PR, so only
what is committed reaches Cloudflare (ALLOW_UNCOMMITTED=true to override).
If the list doesn't exist yet, --apply creates it.

Env: CLOUDFLARE_API_TOKEN (Account > Account Rule Lists: Edit),
     CLOUDFLARE_ACCOUNT_ID, optional BLOCKED_LIST_NAME (default blocked_ip_addresses).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
FILES = ["blocked-ips.yaml", "blocked-ips-auto.yaml", "blocked-ips-spamhaus.yaml"]
API = "https://api.cloudflare.com/client/v4"
LIST_NAME = os.environ.get("BLOCKED_LIST_NAME", "blocked_ip_addresses")
DESCRIPTION = "Managed by cloudflare-waf-gitops (scripts/sync_list.py). Dashboard edits are overwritten."


def call(method: str, path: str, body=None, params: dict | None = None) -> dict:
    url = f"{API}{path}" + (f"?{urllib.parse.urlencode(params)}" if params else "")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {os.environ['CLOUDFLARE_API_TOKEN']}",
        "Content-Type": "application/json"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                out = json.load(r)
            break
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:500]
            if e.code in (429, 500, 502, 503, 504) and attempt < 3:
                time.sleep(2 ** attempt * 3)
                continue
            sys.exit(f"Cloudflare API {method} {path}: HTTP {e.code} {detail}")
        except urllib.error.URLError as e:
            if attempt < 3:
                time.sleep(2 ** attempt * 3)
                continue
            sys.exit(f"Cloudflare API {method} {path}: {e.reason}")
    if not out.get("success", False):
        sys.exit(f"Cloudflare API {method} {path} failed: {out.get('errors')}")
    return out


def key(ip: str) -> str:
    """Cloudflare stores single IPv4 addresses without /32."""
    net = ipaddress.ip_network(str(ip).strip(), strict=False)
    if net.version == 4 and net.prefixlen == 32:
        return str(net.network_address)
    return str(net)


def uncommitted() -> list[str]:
    """Block files that differ from the last commit (empty outside a git checkout)."""
    try:
        out = subprocess.run(["git", "status", "--porcelain", "--", *FILES], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return []
    return [line[3:] for line in out.splitlines() if line.strip()]


def wanted() -> dict[str, str]:
    out: dict[str, str] = {}
    for name in FILES:
        path = ROOT / name
        if not path.exists():
            continue
        for e in yaml.safe_load(path.read_text()) or []:
            if isinstance(e, dict) and "ip" in e:
                out[key(e["ip"])] = str(e.get("comment") or "")[:500]
    return out


def find_list(account: str) -> dict | None:
    for lst in call("GET", f"/accounts/{account}/rules/lists")["result"]:
        if lst["name"] == LIST_NAME:
            return lst
    return None


def live(account: str, list_id: str) -> dict[str, str]:
    out, cursor = {}, None
    while True:
        params = {"per_page": 500, **({"cursor": cursor} if cursor else {})}
        r = call("GET", f"/accounts/{account}/rules/lists/{list_id}/items", params=params)
        for item in r["result"]:
            if item.get("ip"):
                out[key(item["ip"])] = item.get("comment") or ""
        cursor = ((r.get("result_info") or {}).get("cursors") or {}).get("after")
        if not cursor:
            return out


def wait(account: str, op_id: str) -> None:
    for _ in range(60):
        r = call("GET", f"/accounts/{account}/rules/lists/bulk_operations/{op_id}")["result"]
        status = r.get("status")
        if status == "completed":
            return
        if status == "failed":
            sys.exit(f"Cloudflare rejected the list update: {r.get('error')}")
        time.sleep(2)
    sys.exit(f"List update {op_id} still running after 2 minutes; check the dashboard.")


def summarize(want: dict[str, str], have: dict[str, str]) -> tuple[list, list, list, str]:
    added = sorted(set(want) - set(have))
    removed = sorted(set(have) - set(want))
    changed = sorted(k for k in set(want) & set(have) if want[k] != have[k])
    show = lambda ks: ", ".join(f"`{k}`" for k in ks[:40]) + (f" … (+{len(ks) - 40})" if len(ks) > 40 else "")
    lines = [f"**Block list: +{len(added)} / -{len(removed)}** addresses"
             + (f", {len(changed)} comment(s) updated" if changed else "")
             + f" (list will hold {len(want)} of 10,000)."]
    if added:
        lines.append(f"\nAdded: {show(added)}")
    if removed:
        lines.append(f"\nRemoved: {show(removed)}")
    if not (added or removed or changed):
        lines = [f"**Block list: no changes** ({len(want)} addresses, matches Cloudflare)."]
    return added, removed, changed, "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--diff", action="store_true")
    mode.add_argument("--apply", action="store_true")
    ap.add_argument("--summary", default="", help="append the markdown summary to this file")
    ap.add_argument("--fail-on-diff", action="store_true", help="with --diff: exit 3 if they differ")
    args = ap.parse_args()

    for var in ("CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ACCOUNT_ID"):
        if not os.environ.get(var):
            sys.exit(f"Set {var}.")
    account = os.environ["CLOUDFLARE_ACCOUNT_ID"]

    if args.apply and os.environ.get("ALLOW_UNCOMMITTED") != "true":
        dirty = uncommitted()
        if dirty:
            sys.exit(f"Refusing to apply: uncommitted changes in {', '.join(dirty)}. Only committed "
                     "entries may reach Cloudflare. Commit them, or set ALLOW_UNCOMMITTED=true.")
    want = wanted()
    lst = find_list(account)
    have = live(account, lst["id"]) if lst else {}
    added, removed, changed, text = summarize(want, have)
    print(text)
    if args.summary:
        with open(args.summary, "a") as f:   # appends, so $GITHUB_STEP_SUMMARY works too
            f.write(text + "\n")
    differs = bool(added or removed or changed)

    if args.diff:
        if not lst:
            print(f"note: list {LIST_NAME} doesn't exist yet; --apply creates it.")
        return 3 if (differs and args.fail_on_diff) else 0

    if not differs and lst:
        print("Nothing to apply.")
        return 0
    if have and len(want) < len(have) / 2 and os.environ.get("ALLOW_LARGE_REMOVAL") != "true":
        sys.exit(f"Refusing to apply: the files hold {len(want)} addresses but the live list has "
                 f"{len(have)}. If that's intended, run again with ALLOW_LARGE_REMOVAL=true.")
    if not lst:
        lst = call("POST", f"/accounts/{account}/rules/lists",
                   {"name": LIST_NAME, "kind": "ip", "description": DESCRIPTION})["result"]
        print(f"Created list {LIST_NAME}.")
    items = [{"ip": ip, **({"comment": c} if c else {})} for ip, c in want.items()]
    op = call("PUT", f"/accounts/{account}/rules/lists/{lst['id']}/items", items)["result"]["operation_id"]
    wait(account, op)
    print(f"Applied: the list now holds {len(items)} addresses.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
