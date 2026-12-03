"""Checks that the honeypot does what we want. No server needed.

    python check_site.py

Runs against a temporary database, so your real events.db is untouched.
Every check prints PASS or FAIL. Exit code is 1 if anything fails.
"""
import json
import os
import sqlite3
import sys
import tempfile

import config  # noqa: E402

# Use a throwaway database (set on config directly, so import order doesn't matter)
config.DB_PATH = os.path.join(tempfile.mkdtemp(), "check.db")
config.TRUST_X_FORWARDED_FOR = False

from honeysite import create_app  # noqa: E402

app = create_app()
DB = config.DB_PATH
_ip_counter = [0]
results = []


def client():
    """A fresh browser (own cookies/session) with its own IP address."""
    _ip_counter[0] += 1
    c = app.test_client()
    c.environ_base["REMOTE_ADDR"] = f"10.0.0.{_ip_counter[0]}"
    c.environ_base["HTTP_USER_AGENT"] = "CheckBrowser/1.0"
    return c


def ip_of(c):
    return c.environ_base["REMOTE_ADDR"]


def events(c, event_type=None):
    with sqlite3.connect(DB) as conn:
        conn.row_factory = sqlite3.Row
        sql, params = "SELECT * FROM events WHERE ip = ?", [ip_of(c)]
        if event_type:
            sql += " AND event_type = ?"
            params.append(event_type)
        rows = [dict(r) for r in conn.execute(sql, params)]
    for r in rows:
        r["evidence"] = json.loads(r["evidence"] or "{}")
    return rows


ATTACKS = ("brute_force", "sqli", "path_traversal", "idor", "cookie_tampering")


def attack_events(c):
    return [e for e in events(c) if e["event_type"] in ATTACKS]


def login(c, username, password):
    return c.post("/login", data={"username": username, "password": password})


def check(section, name):
    def wrap(fn):
        try:
            ok, detail = fn()
        except Exception as exc:  # a crash is a failure, not a stop
            ok, detail = False, f"crashed: {exc!r}"
        results.append((section, name, ok, detail))
        return fn
    return wrap


# =================================================================== logging (MVP)
@check("Logging", "Failed login is logged with time, IP, username, password, browser")
def _():
    c = client()
    login(c, "alice", "hunter2")
    e = events(c, "login_failed")
    if not e:
        return False, "no login_failed event"
    e = e[0]
    missing = [k for k in ("ts", "ip", "username", "password", "user_agent") if not e.get(k)]
    ok = not missing and e["username"] == "alice" and e["password"] == "hunter2"
    return ok, f"missing: {missing}" if missing else ""


# =================================================================== helpers for the decoy
def in_decoy(r):
    return b"Admin Console" in r.data


def sends_to_decoy(attack):
    return attack in config.DECOY_ATTACKS


# =================================================================== brute force
@check("Brute force", "6 wrong passwords from one IP -> brute_force")
def _():
    c = client()
    for i in range(6):
        r = c.post("/login", data={"username": "admin", "password": f"guess{i}"}, follow_redirects=True)
    if sends_to_decoy("brute_force"):
        return bool(events(c, "brute_force")) and in_decoy(r), "expected the decoy after the 6th try"
    return bool(events(c, "brute_force")) and r.status_code == 401, ""


@check("Brute force", "Same password on 5 usernames -> password spraying")
def _():
    c = client()
    for u in ["root", "info", "sales", "office", "support"]:
        login(c, u, "Winter2026!")
    sprays = [e for e in events(c, "brute_force") if e["evidence"].get("technique") == "password_spraying"]
    return bool(sprays), ""


@check("Brute force", "2 typos by a normal user -> NO alert, normal account page")
def _():
    c = client()
    login(c, "dana", "dana2026")
    login(c, "dana", "Dana2026")
    r = c.post("/login", data={"username": "dana", "password": "Dana2026!"}, follow_redirects=True)
    return not events(c, "brute_force") and b"Dana Cohen" in r.data and not in_decoy(r), ""


# =================================================================== SQL injection
@check("SQL injection", "' OR 1=1-- in login -> sqli + lands in decoy")
def _():
    c = client()
    r = c.post("/login", data={"username": "' OR 1=1--", "password": "x"}, follow_redirects=True)
    landed = in_decoy(r) if sends_to_decoy("sqli") else b"SQL syntax" in r.data
    return bool(events(c, "sqli")) and landed, f"status {r.status_code}"


@check("SQL injection", "UNION SELECT in search -> sqli + lands in decoy")
def _():
    c = client()
    r = c.get("/search?q=x' UNION SELECT username,password FROM users--")
    landed = in_decoy(r) if sends_to_decoy("sqli") else b"SQL syntax" in r.data
    return bool(events(c, "sqli")) and landed, ""


@check("SQL injection", "URL-encoded payload is still caught")
def _():
    c = client()
    c.get("/search?q=x%2527%2520OR%25201%253D1--")
    return bool(events(c, "sqli")), ""


@check("SQL injection", "Search for O'Brien -> NO alert, normal page")
def _():
    c = client()
    r = c.get("/search?q=O'Brien")
    return not events(c, "sqli") and r.status_code == 200 and not in_decoy(r), f"status {r.status_code}"


# =================================================================== path traversal
@check("Path traversal", "../../etc/passwd -> path_traversal + lands in decoy")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    r = c.get("/invoice?file=../../etc/passwd")
    landed = in_decoy(r) if sends_to_decoy("path_traversal") else b"root:x:0:0" in r.data
    return bool(events(c, "path_traversal")) and landed, ""


@check("Path traversal", "Double-encoded ..%252f -> detected")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    c.get("/invoice?file=..%252f..%252fetc%252fpasswd")
    return bool(events(c, "path_traversal")), ""


@check("Path traversal", "Own invoice -> real PDF, NO alert")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    r = c.get("/invoice?file=inv_1042_01.pdf")
    return r.mimetype == "application/pdf" and not attack_events(c), r.mimetype


# =================================================================== IDOR
@check("IDOR", "/account/1050 (someone else) -> idor + lands in decoy")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    r = c.get("/account/1050")
    landed = in_decoy(r) if sends_to_decoy("idor") else b"Customer #1050" in r.data
    return bool(events(c, "idor")) and landed, ""


@check("IDOR", "/account/1 -> idor + decoy admin console (always)")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    r = c.get("/account/1")
    return bool(events(c, "idor")) and in_decoy(r), ""


@check("IDOR", "Someone else's invoice -> idor + lands in decoy")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    r = c.get("/invoice?file=inv_1041_01.pdf")
    landed = in_decoy(r) if sends_to_decoy("idor") else r.mimetype == "application/pdf"
    return any(e["evidence"].get("target") == "invoice" for e in events(c, "idor")) and landed, ""


@check("IDOR", "Own account -> NO alert")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    r = c.get("/account/1042")
    return not attack_events(c) and b"Dana Cohen" in r.data, ""


# =================================================================== cookie tampering
@check("Cookie tampering", "role=admin -> cookie_tampering + lands in decoy")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    c.set_cookie("role", "admin")
    r = c.get("/account/1042")
    landed = in_decoy(r) if sends_to_decoy("cookie_tampering") else True
    return bool(events(c, "cookie_tampering")) and landed, ""


@check("Cookie tampering", "Untouched role=customer -> NO alert")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    c.get("/account/1042")
    c.get("/search?q=claim")
    return not events(c, "cookie_tampering"), ""


# =================================================================== decoy
@check("Decoy", "/admin is hidden (404) for normal visitors")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    return c.get("/admin/").status_code == 404, ""


@check("Decoy", "Once trapped, every customer page is the decoy")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    c.get("/account/1")
    pages = ["/account/1042", "/search?q=claim", "/"]
    stuck = all(in_decoy(c.get(p, follow_redirects=True)) for p in pages)
    return stuck, ""


@check("Decoy", "Decoy pages keep working after an attack (navigation not broken)")
def _():
    c = client()
    if sends_to_decoy("sqli"):
        c.get("/search?q=x' UNION SELECT 1--")
    else:
        login(c, "dana", "Dana2026!")
        c.get("/account/1")
    ok = all(c.get(p).status_code == 200 for p in ["/admin/customers", "/admin/settings", "/admin/users"])
    return ok, ""


@check("Decoy", "Every decoy action is logged (export, secrets, new admin)")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    c.get("/account/1")
    c.get("/admin/customers/export")
    c.get("/admin/settings")
    c.post("/admin/users", data={"new_username": "backdoor", "new_password": "x", "role": "Super admin"})
    actions = {e["evidence"].get("action") for e in events(c, "decoy_action")}
    need = {"export_customers", "view_secrets", "create_admin_user"}
    return need <= actions, f"missing: {need - actions}" if not need <= actions else ""


@check("Decoy", "Sign out leaves the decoy (even after cookie tampering)")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    c.set_cookie("role", "admin")
    trapped = in_decoy(c.get("/account/1042"))
    out = c.get("/logout", follow_redirects=True)
    login(c, "dana", "Dana2026!")
    back = c.get("/account/1042")
    ok = trapped and b"Customer login" in out.data and b"Dana Cohen" in back.data and not in_decoy(back)
    return ok, f"trapped={trapped}"


@check("Decoy", "Bait zip is served and the download is logged")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    c.get("/account/1")                 # trap into decoy
    c.get("/admin/backups")
    r = c.get("/admin/backups/download")
    served = r.status_code == 200 and r.data[:2] == b"PK"   # PK = zip file signature
    actions = {e["evidence"].get("action") for e in events(c, "decoy_action")}
    return served and {"list_backups", "download_bait"} <= actions, f"status {r.status_code}"


@check("Decoy", "Bait download is hidden (404) for normal visitors")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    return c.get("/admin/backups/download").status_code == 404, ""


@check("Decoy", "SQLi typed inside the decoy is logged, page still works")
def _():
    c = client()
    login(c, "dana", "Dana2026!")
    c.get("/account/1")
    r = c.post("/admin/users", data={"new_username": "x' OR 1=1--", "new_password": "x", "role": "Billing"})
    return bool(events(c, "sqli")) and r.status_code == 200 and b"created successfully" in r.data, ""


# =================================================================== safety
@check("Safety", "Dashboard API is NOT reachable on the public site")
def _():
    return client().get("/api/summary").status_code == 404, ""


@check("Safety", "Server pretends to be Apache/PHP, not Flask")
def _():
    r = client().get("/login")
    return "Apache" in r.headers.get("Server", "") and "PHP" in r.headers.get("X-Powered-By", ""), r.headers.get("Server")


@check("Safety", "Full normal customer visit -> ZERO attack alerts")
def _():
    c = client()
    c.get("/login")
    login(c, "dana", "Dana2026!")
    c.get("/account/1042")
    for f in ("inv_1042_01.pdf", "inv_1042_02.pdf"):
        c.get(f"/invoice?file={f}")
    for q in ("claim", "car insurance", "100% coverage", "rock and roll", "O'Brien"):
        c.get(f"/search?q={q}")
    c.get("/logout")
    found = [e["event_type"] for e in attack_events(c)]
    return not found, f"false positives: {found}" if found else ""


# =================================================================== report
def main():
    section = None
    for sec, name, ok, detail in results:
        if sec != section:
            print(f"\n{sec}")
            section = sec
        line = f"  {'PASS' if ok else 'FAIL'}  {name}"
        if not ok and detail:
            line += f"   <-- {detail}"
        print(line)
    failed = sum(1 for r in results if not r[2])
    print(f"\n{len(results) - failed}/{len(results)} checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
