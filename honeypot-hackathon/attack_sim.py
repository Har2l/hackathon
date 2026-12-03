"""Red-team simulator: runs every attack the honeypot detects, plus a legit user.

Only ever point this at YOUR OWN honeypot.

    python attack_sim.py                        # against http://127.0.0.1:5000
    python attack_sim.py --delay 1              # slower, nice to watch live on the dashboard
    TRUST_X_FORWARDED_FOR=1 python run.py       # (server side) then:
    python attack_sim.py --spoof                # each attacker gets its own fake IP

--spoof uses documentation IP ranges (TEST-NET), never real addresses.
"""
import argparse
import time

import requests

ATTACKERS = {
    "legit_user": "198.51.100.10",
    "bruteforce_bot": "203.0.113.45",
    "spray_bot": "203.0.113.46",
    "sqli_tester": "192.0.2.77",
    "traversal_hunter": "198.51.100.23",
    "idor_hunter": "198.51.100.61",
    "invoice_snoop": "192.0.2.140",
    "cookie_editor": "203.0.113.200",
}
_BROWSER = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
UA = {
    "legit_user": _BROWSER,
    "bruteforce_bot": "python-requests/2.31.0",
    "spray_bot": "Go-http-client/1.1",
    "sqli_tester": "sqlmap/1.8.2#stable (https://sqlmap.org)",
    "traversal_hunter": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "idor_hunter": _BROWSER,
    "invoice_snoop": "curl/8.5.0",
    "cookie_editor": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Safari/605.1.15",
}


class Actor:
    def __init__(self, name, base, spoof, delay):
        self.name, self.base, self.delay = name, base.rstrip("/"), delay
        self.s = requests.Session()
        self.s.headers["User-Agent"] = UA[name]
        if spoof:
            self.s.headers["X-Forwarded-For"] = ATTACKERS[name]

    def _say(self, method, path, r):
        print(f"  [{self.name:<14}] {method:4} {path[:70]:<70} -> {r.status_code}")
        time.sleep(self.delay)

    def get(self, path, **kw):
        r = self.s.get(self.base + path, allow_redirects=True, **kw)
        self._say("GET", path, r)
        return r

    def post(self, path, data):
        r = self.s.post(self.base + path, data=data, allow_redirects=True)
        self._say("POST", path, r)
        return r

    def login(self, username, password):
        return self.post("/login", {"username": username, "password": password})


def browse_decoy(a, steal=True):
    """What attackers do once they think they're in the admin console."""
    a.get("/admin/customers")
    if steal:
        a.get("/admin/customers/export")
        a.get("/admin/settings")


def legit_user(a):
    print("\n== Legit customer (should raise NO alerts)")
    a.login("dana", "Dana2026!")
    a.get("/account/1042")
    a.get("/invoice?file=inv_1042_01.pdf")
    a.get("/search?q=claim")
    a.get("/search?q=O'Brien")       # apostrophe alone is not SQLi
    a.get("/logout")


def bruteforce_bot(a):
    print("\n== Brute force -> decoy")
    for pw in ["123456", "password", "admin", "qwerty", "12345678", "letmein"]:
        a.login("admin", pw)          # 6th failure = detected, bot "gets in"
    browse_decoy(a)


def spray_bot(a):
    print("\n== Password spraying -> decoy")
    for user in ["root", "support", "info", "sales", "office"]:
        a.login(user, "Winter2026!")
    browse_decoy(a, steal=False)


def sqli_tester(a):
    print("\n== SQL injection (auth bypass) -> decoy")
    a.login("' OR 1=1--", "x")
    a.get("/search?q=x' UNION SELECT username,password FROM users--")
    browse_decoy(a)
    a.post("/admin/users", {"new_username": "sqlmap_admin", "new_password": "Pwn3d!", "role": "Super admin"})


def traversal_hunter(a):
    print("\n== Path traversal -> decoy (stolen credentials)")
    a.login("dana", "Dana2026!")
    a.get("/invoice?file=inv_1042_01.pdf")
    a.get("/invoice?file=..%252f..%252fetc%252fpasswd")
    browse_decoy(a)


def idor_hunter(a):
    print("\n== IDOR on account page -> decoy")
    a.login("test", "123456")
    a.get("/account/1043")
    a.get("/account/1042")            # Dana's account
    browse_decoy(a)
    a.post("/admin/users", {"new_username": "backdoor", "new_password": "H4ck3d!", "role": "Super admin"})


def invoice_snoop(a):
    print("\n== IDOR on invoices -> decoy")
    a.login("dana", "Dana2026!")
    a.get("/invoice?file=inv_1041_02.pdf")
    browse_decoy(a, steal=False)


def cookie_editor(a):
    print("\n== Cookie tampering -> decoy")
    a.login("test", "123456")
    for cookie in a.s.cookies:          # same as editing it in DevTools (F12)
        if cookie.name == "role":
            cookie.value = "admin"
    a.get("/account/1043")
    browse_decoy(a)


SCENARIOS = [legit_user, bruteforce_bot, spray_bot, sqli_tester, traversal_hunter,
             idor_hunter, invoice_snoop, cookie_editor]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="http://127.0.0.1:5000")
    ap.add_argument("--delay", type=float, default=0.3, help="seconds between requests")
    ap.add_argument("--spoof", action="store_true", help="send X-Forwarded-For per attacker (demo only)")
    args = ap.parse_args()

    print(f"Target: {args.target}")
    for scenario in SCENARIOS:
        scenario(Actor(scenario.__name__, args.target, args.spoof, args.delay))
    print("\nDone. Check the dashboard.")


if __name__ == "__main__":
    main()
