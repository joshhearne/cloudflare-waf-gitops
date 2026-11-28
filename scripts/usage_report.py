#!/usr/bin/env python3
"""Report Workers and Pages Functions requests per script against the free quota.

The free plan allows 100,000 requests a day across ALL Workers and Pages
Functions on the account, reset at 00:00 UTC. This prints requests per Worker
and per Pages project for the previous UTC day and for today so far, and the
total as a share of the quota.

The analytics schema is discovered at run time (GraphQL introspection), so a
dataset or field the plan doesn't offer is reported as unavailable instead of
breaking the run.

Token: Account > Account Analytics: Read.

Usage:
  CLOUDFLARE_ANALYTICS_TOKEN=... CLOUDFLARE_ACCOUNT_ID=... python3 scripts/usage_report.py
Options:
  --markdown FILE   also write the report as Markdown (the workflow uses this)
  --warn-pct N      exit 3 if a day's total reaches N% of the quota (default 70)
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

GRAPHQL = "https://api.cloudflare.com/client/v4/graphql"
DAILY_QUOTA = 100_000
WORKERS_DATASET = re.compile(r"^workersInvocationsAdaptive$")
PAGES_DATASET = re.compile(r"^pagesFunctionsInvocationsAdaptive", re.IGNORECASE)
NAME_DIMENSIONS = ["scriptName", "projectName"]
NAMES_FILE = Path(__file__).resolve().parent.parent / "usage-names.yaml"
PAGES_SCRIPT = re.compile(r"^pages-worker--(\d+)-(\w+)$")


def load_names() -> dict[str, str]:
    """Number -> project name from usage-names.yaml (missing file = no names)."""
    if not NAMES_FILE.exists():
        return {}
    import yaml  # only needed when the file exists
    data = yaml.safe_load(NAMES_FILE.read_text()) or {}
    return {str(k): str(v) for k, v in data.items() if v and str(v) != "?"}


def friendly(name: str, names: dict[str, str]) -> str:
    m = PAGES_SCRIPT.match(name)
    if m and m.group(1) in names:
        return f"{names[m.group(1)]} ({m.group(2)})"
    return name


class GraphQLError(Exception):
    pass


def post(token: str, body: dict) -> dict:
    req = urllib.request.Request(GRAPHQL, data=json.dumps(body).encode(), headers={
        "Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"GraphQL HTTP {e.code}: {e.read().decode(errors='replace')[:500]}")


def gql(token: str, query: str, variables: dict | None = None) -> dict:
    data = post(token, {"query": query, "variables": variables or {}})
    if data.get("errors"):
        raise GraphQLError("; ".join(e.get("message", "?") for e in data["errors"]))
    return data["data"]


# Introspection ---------------------------------------------------------------

TYPE_QUERY = """
query ($name: String!) {
  __type(name: $name) {
    fields { name type { name kind ofType { name kind ofType { name kind ofType { name kind } } } } }
  }
}
"""


def base_type(t: dict) -> str | None:
    while t and t.get("ofType"):
        t = t["ofType"]
    return t.get("name") if t else None


def fields_of(token: str, type_name: str, cache: dict) -> dict[str, str]:
    """Field name -> base type name, for an object type."""
    if type_name not in cache:
        t = gql(token, TYPE_QUERY, {"name": type_name})["__type"]
        cache[type_name] = {f["name"]: base_type(f["type"]) for f in (t or {}).get("fields") or []}
    return cache[type_name]


def discover(token: str) -> tuple[list[dict], list[str]]:
    """Find the Workers and Pages Functions datasets on the account type."""
    cache: dict = {}
    notes: list[str] = []
    root = gql(token, "{ __schema { queryType { name } } }")["__schema"]["queryType"]["name"]
    viewer_t = fields_of(token, root, cache).get("viewer")
    account_t = fields_of(token, viewer_t, cache).get("accounts") if viewer_t else None
    if not account_t:
        raise GraphQLError("could not find viewer.accounts in the analytics schema")
    datasets = []
    for field, group_t in sorted(fields_of(token, account_t, cache).items()):
        kind = "Worker" if WORKERS_DATASET.match(field) else "Pages" if PAGES_DATASET.match(field) else None
        if not kind:
            continue
        group = fields_of(token, group_t, cache)
        sum_fields = fields_of(token, group["sum"], cache) if "sum" in group else {}
        dims = fields_of(token, group["dimensions"], cache) if "dimensions" in group else {}
        name_dim = next((d for d in NAME_DIMENSIONS if d in dims), None)
        if "requests" not in sum_fields or not name_dim:
            notes.append(f"{field}: no requests/name fields, skipped")
            continue
        datasets.append({"kind": kind, "field": field, "name_dim": name_dim})
    for kind in ("Worker", "Pages"):
        if not any(d["kind"] == kind for d in datasets):
            notes.append(f"No {kind} dataset available to this token/plan.")
    return datasets, notes


# Usage -----------------------------------------------------------------------

def usage(token: str, account: str, ds: dict, since: str, until: str) -> dict[str, int]:
    query = f"""
query ($account: string!, $since: Time!, $until: Time!) {{
  viewer {{
    accounts(filter: {{ accountTag: $account }}) {{
      {ds['field']}(limit: 10000, filter: {{ datetime_geq: $since, datetime_lt: $until }}) {{
        sum {{ requests }}
        dimensions {{ {ds['name_dim']} }}
      }}
    }}
  }}
}}
"""
    accounts = gql(token, query, {"account": account, "since": since, "until": until})["viewer"]["accounts"]
    out: dict[str, int] = {}
    for row in (accounts[0][ds["field"]] if accounts else []):
        name = row["dimensions"][ds["name_dim"]] or "(unnamed)"
        out[name] = out.get(name, 0) + int(row["sum"]["requests"] or 0)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--markdown", help="also write the report as Markdown to this file")
    ap.add_argument("--warn-pct", type=float, default=float(os.environ.get("USAGE_WARN_PCT", "70")))
    args = ap.parse_args()

    token = os.environ.get("CLOUDFLARE_ANALYTICS_TOKEN")
    account = os.environ.get("CLOUDFLARE_ACCOUNT_ID")
    if not token or not account:
        sys.exit("Set CLOUDFLARE_ANALYTICS_TOKEN (Account Analytics: Read) and CLOUDFLARE_ACCOUNT_ID.")

    try:
        datasets, notes = discover(token)
    except GraphQLError as e:
        sys.exit(f"Could not read the analytics schema: {e}")

    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    today = now.replace(hour=0, minute=0, second=0)
    windows = [("Yesterday (UTC)", today - dt.timedelta(days=1), today), ("Today so far (UTC)", today, now)]
    iso = lambda t: t.isoformat().replace("+00:00", "Z")

    # rows[(kind, name)] = [yesterday, today]
    rows: dict[tuple[str, str], list[int]] = {}
    succeeded = 0
    for ds in datasets:
        for i, (_, start, end) in enumerate(windows):
            try:
                for name, n in usage(token, account, ds, iso(start), iso(end)).items():
                    rows.setdefault((ds["kind"], name), [0, 0])[i] += n
                succeeded += 1
            except GraphQLError as e:
                notes.append(f"{ds['field']} ({windows[i][0]}): {e}")

    # If Pages Functions also show up in the Workers dataset (as pages-worker--…
    # scripts), count them once.
    if any(k == "Pages" for k, _ in rows):
        rows = {key: v for key, v in rows.items() if not (key[0] == "Worker" and key[1].startswith("pages-worker"))}

    names = load_names()
    named: dict[tuple[str, str], list[int]] = {}
    for (kind, name), v in rows.items():
        cur = named.setdefault((kind, friendly(name, names)), [0, 0])
        cur[0] += v[0]
        cur[1] += v[1]
    rows = named

    totals = [sum(v[i] for v in rows.values()) for i in range(2)]
    pct = [100 * t / DAILY_QUOTA for t in totals]

    lines = [
        f"### Workers + Pages Functions usage ({now:%Y-%m-%d %H:%M} UTC)",
        "",
        f"Free quota: {DAILY_QUOTA:,} requests per UTC day, shared by every Worker and Pages project.",
        "",
        "| Type | Name | Yesterday | Today so far |",
        "|---|---|---:|---:|",
        *[f"| {k} | `{n}` | {v[0]:,} | {v[1]:,} |"
          for (k, n), v in sorted(rows.items(), key=lambda kv: -kv[1][0] - kv[1][1])],
        f"| | **Total** | **{totals[0]:,}** ({pct[0]:.0f}%) | **{totals[1]:,}** ({pct[1]:.0f}%) |",
    ]
    if not rows:
        lines.insert(6, "| | (no requests recorded) | 0 | 0 |" if succeeded
                     else "| | (no data: every query failed, see notes) | – | – |")
    if notes:
        lines += ["", "Notes:", *[f"- {n}" for n in notes]]
    # One hidden marker per UTC day over the threshold, so the workflow can
    # warn about each day once instead of on every run.
    over_days = [windows[i][1].date().isoformat() for i in range(2)
                 if succeeded and pct[i] >= args.warn_pct]
    lines += [f"<!-- usage-warn: {d} -->" for d in over_days]
    report = "\n".join(lines)
    print(report)
    if args.markdown:
        with open(args.markdown, "w") as f:
            f.write(report + "\n")

    if not succeeded:
        print("\nERROR: no usage data could be read; the totals above are not real.", file=sys.stderr)
        return 1
    if max(pct) >= args.warn_pct:
        print(f"\nWARNING: usage reached {max(pct):.0f}% of the daily quota (threshold {args.warn_pct:.0f}%).",
              file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
