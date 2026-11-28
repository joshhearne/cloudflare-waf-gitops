#!/usr/bin/env python3
"""Check blocked-ips.yaml, blocked-ips-auto.yaml and allowed-ips.yaml before Terraform sees them.

Fails (exit 1) on anything that would make the apply fail or block the wrong
thing: bad syntax, bad addresses, ranges Cloudflare lists won't take, duplicates,
missing comments, overly broad ranges, and any blocked entry that covers a
trusted IP. Duplicates count across all block files, since they feed one list.
The auto and Spamhaus files (written by scripts) may only hold `ip` entries.

Usage: python3 scripts/validate_ips.py   (from the repo root; needs PyYAML)
"""
from __future__ import annotations

import ipaddress
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
BLOCKED = ROOT / "blocked-ips.yaml"
BLOCKED_AUTO = ROOT / "blocked-ips-auto.yaml"
BLOCKED_SPAMHAUS = ROOT / "blocked-ips-spamhaus.yaml"
# Spamhaus vouches for DROP ranges, so its file may hold wider IPv4 ranges.
SPAMHAUS_V4_MIN_PREFIX = 8
ALLOWED = ROOT / "allowed-ips.yaml"

# Narrowest prefix Cloudflare IP lists accept is /32 (v4) and /64 (v6).
# Broadest we allow without a code change is /16 (v4) and /16 (v6 is huge, but
# Cloudflare's own floor is /12; /16 is a sane cap for a hand-edited file).
V4_MIN_PREFIX, V6_MIN_PREFIX, V6_MAX_PREFIX = 16, 16, 64
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\b")


def load(path: Path, errors: list[str]) -> list[dict]:
    try:
        data = yaml.safe_load(path.read_text())
    except yaml.YAMLError as e:
        errors.append(f"{path.name}: not valid YAML: {e}")
        return []
    if data is None:
        errors.append(f"{path.name}: empty. Write `[]` for an empty list.")
        return []
    if not isinstance(data, list):
        errors.append(f"{path.name}: must be a YAML list of entries.")
        return []
    return data


def parse_ip(value, where: str, errors: list[str], v4_min: int = V4_MIN_PREFIX):
    text = str(value).strip()
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError as e:
        errors.append(f"{where}: {text!r} is not a valid IP or CIDR ({e}).")
        return None
    if net.version == 6 and "/" not in text:
        errors.append(f"{where}: Cloudflare lists don't accept single IPv6 addresses; "
                      f"use the /64, e.g. {ipaddress.ip_network(text + '/64', strict=False)}.")
        return None
    if net.version == 4 and text.endswith("/32"):
        errors.append(f"{where}: write {text} as {net.network_address} (Cloudflare stores single "
                      "IPs without /32, and Terraform would show a change on every plan).")
    if net.version == 4 and net.prefixlen < v4_min:
        errors.append(f"{where}: {text} is broader than /{v4_min}. Block the ASN instead.")
    if net.version == 6 and not (V6_MIN_PREFIX <= net.prefixlen <= V6_MAX_PREFIX):
        errors.append(f"{where}: IPv6 ranges must be /{V6_MIN_PREFIX} to /{V6_MAX_PREFIX}.")
    if net.is_private or net.is_loopback or net.is_link_local or net.is_multicast or net.is_reserved:
        errors.append(f"{where}: {text} is a private or reserved range; it never reaches Cloudflare.")
    return net


def main() -> int:
    errors: list[str] = []
    allowed_nets = []

    for i, e in enumerate(load(ALLOWED, errors), 1):
        where = f"allowed-ips.yaml entry {i}"
        if not isinstance(e, dict) or "ip" not in e or set(e) - {"ip", "comment"}:
            errors.append(f"{where}: must have `ip` and `comment` only.")
            continue
        if not str(e.get("comment") or "").strip():
            errors.append(f"{where}: add a `comment` saying whose address this is.")
        if (net := parse_ip(e["ip"], where, errors)) is not None:
            allowed_nets.append(net)

    seen: dict[str, str] = {}
    blocked_nets = []
    for path in (BLOCKED, BLOCKED_AUTO, BLOCKED_SPAMHAUS):
        if path != BLOCKED and not path.exists():
            continue
        for i, e in enumerate(load(path, errors), 1):
            where = f"{path.name} entry {i}"
            if not isinstance(e, dict):
                errors.append(f"{where}: must be a mapping with `ip` or `asn`, and `comment`.")
                continue
            keys = set(e)
            if keys - {"ip", "asn", "comment"} or len(keys & {"ip", "asn"}) != 1:
                errors.append(f"{where}: use exactly one of `ip` or `asn`, plus `comment`.")
                continue
            if path != BLOCKED and "asn" in e:
                errors.append(f"{where}: ASN entries belong in blocked-ips.yaml.")
                continue
            comment = str(e.get("comment") or "").strip()
            if not comment:
                errors.append(f"{where}: `comment` is required (date and reason).")
            elif not DATE_RE.match(comment):
                errors.append(f"{where}: start the comment with the date, e.g. '2026-11-24 backup-file scanner'.")
            if len(comment) > 500:
                errors.append(f"{where}: comment is over 500 characters.")

            if "asn" in e:
                if not isinstance(e["asn"], int) or not (0 < e["asn"] < 2**32):
                    errors.append(f"{where}: asn must be a plain number, e.g. `asn: 12345` (no 'AS').")
                    continue
                key = f"AS{e['asn']}"
            else:
                net = parse_ip(e["ip"], where, errors,
                               SPAMHAUS_V4_MIN_PREFIX if path == BLOCKED_SPAMHAUS else V4_MIN_PREFIX)
                if net is None:
                    continue
                key = str(net)
                blocked_nets.append((where, net))
            if key in seen:
                errors.append(f"{where}: {key} duplicates {seen[key]}.")
            seen.setdefault(key, where)

    for where, net in blocked_nets:
        for trusted in allowed_nets:
            if net.version == trusted.version and net.overlaps(trusted):
                errors.append(f"{where}: {net} covers trusted address {trusted} from allowed-ips.yaml.")

    if errors:
        print("IP file check failed:\n  " + "\n  ".join(errors), file=sys.stderr)
        return 1
    print(f"OK: {len(seen)} blocked entries, {len(allowed_nets)} trusted.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
