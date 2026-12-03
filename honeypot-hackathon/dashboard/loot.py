"""Parse received.txt (the bait payload's reports) into per-victim records.

Understands both formats recv.py has written over time:
  * old one-liners:   2026-12-03T00:50:18  from 1.2.3.4:5555  '<repr of raw data>'
  * report blocks:    ==== / REPORT RECEIVED / Time / Source / Size / ---- / sections / ====
Everything in here is attacker-controlled text: the frontend renders it with
textContent only.
"""
import ast
import os
import re
import threading

import config
from recv import looks_like_ipconfig, parse_ipconfig

RULE_EQ = "=" * 72
RULE_DASH = "-" * 72
OLD_LINE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\s+from\s+(\S+):(\d+)\s+(.*)$")
SECTION = re.compile(r"^  \[ (.*) \](\s+\(disconnected\))?\s*$")
ITEM = re.compile(r"^    (\S.*?)\s+:\s?(.*)$")

_cache = {"key": None, "data": None}
_lock = threading.Lock()


# ---------------------------------------------------------------- parsing
def _sections_from_raw(raw):
    out = []
    for title, items in parse_ipconfig(raw):
        if not items:          # e.g. a header cut off by an old 4096-byte limit
            continue
        d = {k: v for k, v in items if k}
        out.append({
            "title": title,
            "disconnected": "disconnected" in d.get("Media State", "").lower(),
            "items": [[k, v] for k, v in items],
        })
    return out


def _parse_old_line(m):
    ts, ip, port, payload = m.groups()
    try:
        raw = ast.literal_eval(payload)
        if isinstance(raw, bytes):
            raw = raw.decode(errors="replace")
        raw = str(raw)
    except Exception:
        raw = payload
    rec = {"ts": ts, "ip": ip, "port": int(port), "size": len(raw), "truncated": len(raw) >= 4000}
    if looks_like_ipconfig(raw):
        rec["sections"], rec["raw"] = _sections_from_raw(raw), None
    else:
        rec["sections"], rec["raw"] = [], raw
    return rec


def _parse_block(lines):
    """lines = everything between the 'REPORT RECEIVED' header and the closing rule."""
    rec = {"ts": None, "ip": "?", "port": None, "size": None, "truncated": False}
    sections, raw_lines = [], []
    dashes = 0
    in_summary = False
    current = None
    for line in lines:
        if line == RULE_DASH:
            dashes += 1
            in_summary = False
            continue
        if dashes == 0:                                   # header fields
            k, _, v = line.strip().partition(":")
            k, v = k.strip(), v.strip()
            if k == "Time":
                rec["ts"] = v.replace(" ", "T", 1)
            elif k == "Source":
                host, _, port = v.rpartition(":")
                rec["ip"] = host or v
                rec["port"] = int(port) if port.isdigit() else None
            elif k == "Size":
                n = v.split()[0] if v else ""
                rec["size"] = int(n) if n.isdigit() else None
            continue
        if line.strip() == "SUMMARY":
            in_summary = True                             # recomputed below, skip
            continue
        if in_summary:
            continue
        m = SECTION.match(line)
        if m:
            current = {"title": m.group(1), "disconnected": bool(m.group(2)), "items": []}
            sections.append(current)
            continue
        if current is not None:
            if not line.strip():
                continue
            m = ITEM.match(line)
            if m:
                v = m.group(2).strip()
                current["items"].append([m.group(1).strip(), "" if v == "-" else v])
            else:
                current["items"].append(["", line.strip()])
        else:
            raw_lines.append(line[2:] if line.startswith("  ") else line)
    rec["sections"] = sections
    rec["raw"] = None if sections else "\n".join(raw_lines).strip("\n")
    return rec


def parse_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().replace("\r\n", "\n").split("\n")
    except FileNotFoundError:
        return []
    reports = []
    i, n = 0, len(lines)
    while i < n:
        line = lines[i]
        m = OLD_LINE.match(line)
        if m:
            reports.append(_parse_old_line(m))
            i += 1
            continue
        if line.strip() == "REPORT RECEIVED":
            i += 1
            if i < n and lines[i] == RULE_EQ:
                i += 1
            body = []
            while i < n and lines[i] != RULE_EQ:
                body.append(lines[i])
                i += 1
            i += 1                                        # closing rule
            reports.append(_parse_block(body))
            continue
        i += 1
    return reports


# ---------------------------------------------------------------- facts
def _facts(rec):
    """Headline facts pulled out of one report's sections."""
    f = {"host": None, "ipv4": [], "ipv6": [], "gateways": [], "dns": [], "dhcp": [], "macs": [],
         "adapters": 0, "active_adapters": 0, "os_info": {}}
    for s in rec["sections"]:
        d = {k: v for k, v in s["items"] if k}
        if d.get("Host Name"):
            f["host"] = d["Host Name"]
            for k in ("Primary Dns Suffix", "Node Type", "IP Routing Enabled", "DNS Suffix Search List"):
                if d.get(k):
                    f["os_info"][k] = d[k]
            continue
        if "adapter" not in s["title"].lower():
            continue
        f["adapters"] += 1
        name = s["title"].split("adapter", 1)[-1].strip()
        if not s["disconnected"]:
            f["active_adapters"] += 1
        ip = re.sub(r"\(.*?\)", "", d.get("IPv4 Address", "")).strip()
        if ip:
            f["ipv4"].append({"adapter": name, "ip": ip, "mask": d.get("Subnet Mask", "")})
        ip6 = re.sub(r"\(.*?\)", "", d.get("Link-local IPv6 Address", "") or d.get("IPv6 Address", "")).strip()
        if ip6:
            f["ipv6"].append({"adapter": name, "ip": ip6})
        if d.get("Physical Address"):
            f["macs"].append({"adapter": name, "mac": d["Physical Address"],
                              "description": d.get("Description", ""), "active": not s["disconnected"]})
        for key, bucket in (("Default Gateway", "gateways"), ("DHCP Server", "dhcp")):
            v = d.get(key)
            if v and v not in f[bucket]:
                f[bucket].append(v)
        for v in (d.get("DNS Servers") or "").split(","):
            v = v.strip()
            if v and v not in f["dns"]:
                f["dns"].append(v)
    return f


def victims():
    """[{key, host, source_ips, first_seen, last_seen, count, latest_facts, reports:[...]}], newest first."""
    path = config.RECEIVED_LOG
    try:
        st = os.stat(path)
        key = (st.st_mtime_ns, st.st_size)
    except FileNotFoundError:
        return []
    with _lock:
        if _cache["key"] == key:
            return _cache["data"]

    groups = {}
    for idx, rec in enumerate(parse_file(path)):
        rec["id"] = idx
        rec["facts"] = _facts(rec)
        gkey = rec["facts"]["host"] or f"ip:{rec['ip']}"
        groups.setdefault(gkey, []).append(rec)

    out = []
    for gkey, reps in groups.items():
        reps.sort(key=lambda r: r["ts"] or "")
        latest = reps[-1]
        out.append({
            "key": gkey,
            "host": latest["facts"]["host"],
            "source_ips": sorted({r["ip"] for r in reps}),
            "first_seen": reps[0]["ts"],
            "last_seen": latest["ts"],
            "count": len(reps),
            "latest_facts": latest["facts"],
            "reports": list(reversed(reps)),           # newest first
        })
    out.sort(key=lambda v: v["last_seen"] or "", reverse=True)
    with _lock:
        _cache["key"], _cache["data"] = key, out
    return out
