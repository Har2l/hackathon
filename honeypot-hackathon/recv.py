import os
import re
import socket
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config  # noqa: E402
from shared import events  # noqa: E402  (same events.db the dashboard reads)

LOG_FILE = config.RECEIVED_LOG  # the dashboard's "Victim intel" page reads this file
WIDTH = 72


def recv_all(conn, timeout=5.0):
    """Read until the sender closes the connection (no 4096-byte cutoff)."""
    conn.settimeout(timeout)
    chunks = []
    try:
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
    except socket.timeout:
        pass
    return b"".join(chunks).decode(errors="replace")


def parse_ipconfig(text):
    """Turn `ipconfig /all` output into [(section_title, [(key, value), ...]), ...]."""
    sections = []
    current = None
    last_key = None
    for raw in text.replace("\r\n", "\n").split("\n"):
        line = raw.rstrip()
        if not line.strip():
            continue
        # Section header: unindented line ending in ':'
        if not raw.startswith(" ") and line.endswith(":"):
            current = (line[:-1].strip(), [])
            sections.append(current)
            last_key = None
            continue
        if not raw.startswith(" "):
            current = (line.strip(), [])
            sections.append(current)
            continue
        if current is None:
            current = ("General", [])
            sections.append(current)
        # "   Key Name . . . . . : value"  (dot leaders before the colon)
        m = re.match(r"^\s+(\S.*?)\s*(?:\.\s*)+:\s?(.*)$", line)
        if m:
            key = m.group(1).strip()
            value = m.group(2).strip()
            current[1].append([key, value])
            last_key = key
        elif last_key is not None and current[1]:
            # Continuation line (e.g. extra DNS servers)
            extra = line.strip()
            prev = current[1][-1]
            prev[1] = f"{prev[1]}, {extra}" if prev[1] else extra
        else:
            current[1].append(["", line.strip()])
    return sections


def looks_like_ipconfig(text):
    return "IP Configuration" in text or re.search(r"\. \. \. :", text) is not None


def extract_facts(data):
    """Small summary for the dashboard (kept short: evidence is clipped at MAX_FIELD_LEN)."""
    facts = {"bytes": len(data), "ipv4": []}
    if not looks_like_ipconfig(data):
        facts["preview"] = data.strip()[:300]
        return facts
    for title, items in parse_ipconfig(data):
        d = {k: v for k, v in items if k}
        if "Host Name" in d:
            facts["host"] = d["Host Name"]
        ip = d.get("IPv4 Address", "").replace("(Preferred)", "").strip()
        if ip:
            facts["ipv4"].append(ip)
        if d.get("Default Gateway") and "gateway" not in facts:
            facts["gateway"] = d["Default Gateway"]
            if d.get("DNS Servers"):
                facts["dns"] = d["DNS Servers"]
    return facts


def log_to_dashboard(data, addr):
    try:
        events.log_event(
            "beacon",
            ip=addr[0],
            method="TCP",
            path=f"recv:{addr[1]}",
            user_agent="bait payload",
            username=None,
            evidence=extract_facts(data),
        )
    except Exception as exc:  # never let a DB problem kill the listener
        print(f"[!] could not write beacon to events.db: {exc}")


def format_report(data, addr, when):
    out = []
    out.append("=" * WIDTH)
    out.append(f"  REPORT RECEIVED".ljust(WIDTH))
    out.append("=" * WIDTH)
    out.append(f"  Time   : {when.strftime('%Y-%m-%d %H:%M:%S')}")
    out.append(f"  Source : {addr[0]}:{addr[1]}")
    out.append(f"  Size   : {len(data)} bytes")
    out.append("-" * WIDTH)

    if looks_like_ipconfig(data):
        sections = parse_ipconfig(data)
        # Quick summary of the most useful facts
        summary = []
        for title, items in sections:
            d = {k: v for k, v in items if k}
            if "Host Name" in d:
                summary.append(("Host Name", d["Host Name"]))
            ip = d.get("IPv4 Address", "").replace("(Preferred)", "").strip()
            if ip:
                summary.append((f"IPv4 [{title.split('adapter')[-1].strip()}]", ip))
            if d.get("Default Gateway"):
                summary.append(("Default Gateway", d["Default Gateway"]))
            if d.get("DNS Servers"):
                summary.append(("DNS Servers", d["DNS Servers"]))
        if summary:
            out.append("  SUMMARY")
            kw = max(len(k) for k, _ in summary)
            for k, v in summary:
                out.append(f"    {k.ljust(kw)}  {v}")
            out.append("-" * WIDTH)

        for title, items in sections:
            d = {k: v for k, v in items if k}
            status = "  (disconnected)" if "disconnected" in d.get("Media State", "").lower() else ""
            out.append("")
            out.append(f"  [ {title} ]{status}")
            keyed = [(k, v) for k, v in items if k]
            kw = max((len(k) for k, _ in keyed), default=0)
            for k, v in items:
                if k:
                    out.append(f"    {k.ljust(kw)} : {v if v else '-'}")
                else:
                    out.append(f"    {v}")
    else:
        out.append("")
        for line in data.replace("\r\n", "\n").split("\n"):
            out.append(f"  {line.rstrip()}")

    out.append("")
    out.append("=" * WIDTH)
    out.append("")
    out.append("")
    return "\n".join(out)


def main():
    events.init_db()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", 5055))
    srv.listen()
    print("listening on port 5055...")

    while True:
        conn, addr = srv.accept()
        try:
            data = recv_all(conn)
        finally:
            conn.close()

        report = format_report(data, addr, datetime.now())
        print(report, end="")
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(report)
        log_to_dashboard(data, addr)


if __name__ == "__main__":
    main()
