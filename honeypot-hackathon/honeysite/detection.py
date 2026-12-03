"""Detection engine (cyber team owns this file).

Pure logic: no Flask imports, so every rule can be unit-tested on its own.
Each detector returns Finding objects; routes/middleware decide how to respond.
"""
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

import config


@dataclass
class Finding:
    attack_type: str                       # one of shared.events.ATTACK_TYPES
    evidence: dict = field(default_factory=dict)


# ---------------------------------------------------------------- SQL injection
# A single quote alone is NOT an attack (think "O'Brien"). We only flag
# structures that make sense as SQL, which keeps false positives low.
SQLI_RULES = {
    "tautology": re.compile(r"['\"`]\s*(or|and|\|\||&&)\s+['\"`]?\w*['\"`]?\s*(=|like|<|>)", re.I),
    "numeric_tautology": re.compile(r"\b(or|and)\s+\d+\s*=\s*\d+", re.I),
    "comment_after_quote": re.compile(r"['\"`]\s*\)?\s*(--|#|/\*)", re.I),
    "union_select": re.compile(r"\bunion\b(\s+|/\*.*?\*/)+(all\s+)?select\b", re.I),
    "stacked_query": re.compile(r";\s*(select|insert|update|delete|drop|alter|create|exec|shutdown)\b", re.I),
    "time_based": re.compile(r"\b(sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b", re.I),
    "db_fingerprint": re.compile(r"@@version|information_schema|sqlite_master|\bload_file\s*\(|\binto\s+(out|dump)file\b", re.I),
}


def detect_sqli(value):
    """Return the names of SQLi rules that match `value` (empty list = clean)."""
    if not value:
        return []
    return [name for name, rx in SQLI_RULES.items() if rx.search(value)]


# -------------------------------------------------------------- path traversal
TRAVERSAL_RULES = {
    "dot_dot_slash": re.compile(r"\.\.[/\\]"),
    "encoded_dot_dot": re.compile(r"%2e%2e|%252e|\.%2e|%2e\.", re.I),
    "sensitive_file": re.compile(r"/etc/(passwd|shadow|hosts|group)|boot\.ini|win\.ini|\.ssh/|(^|/)\.env\b|web\.config", re.I),
    "null_byte": re.compile(r"%00|\x00"),
}
# Absolute paths are only suspicious in parameters that name a file
FILE_PARAMS = {"file", "path", "doc", "page", "template", "filename"}
ABSOLUTE_PATH = re.compile(r"^(/|[a-z]:\\)", re.I)


def detect_path_traversal(value, param_name=""):
    if not value:
        return []
    hits = [name for name, rx in TRAVERSAL_RULES.items() if rx.search(value)]
    if param_name.lower() in FILE_PARAMS and ABSOLUTE_PATH.search(value):
        hits.append("absolute_path")
    return hits


# --------------------------------------------------------------------- IDOR
INVOICE_NAME = re.compile(r"^inv_(\d+)_(\d{2})\.pdf$")


def detect_account_idor(requested_id, own_id):
    """Logged-in customer asks for /account/<id> that isn't theirs."""
    if own_id is None or requested_id == own_id:
        return None
    return Finding("idor", {"target": "account", "requested_id": requested_id, "own_id": own_id})


def detect_invoice_idor(filename, own_id):
    """Logged-in customer downloads an invoice that belongs to someone else."""
    m = INVOICE_NAME.match(filename or "")
    if not m or own_id is None:
        return None
    owner = int(m.group(1))
    if owner == own_id:
        return None
    return Finding("idor", {"target": "invoice", "file": filename, "owner_id": owner, "own_id": own_id})


# ---------------------------------------------------------- cookie tampering
# We hand every customer an unsigned `role=customer` cookie as bait.
# Real permissions live only in the signed server-side session.
LEGIT_ROLE_VALUES = {None, "customer"}


def detect_cookie_tampering(cookie_role):
    if cookie_role in LEGIT_ROLE_VALUES:
        return None
    return Finding("cookie_tampering", {"cookie": "role", "value": cookie_role})


# -------------------------------------------------------- request scanning
def decoded_variants(value, max_rounds=3):
    """Attackers URL-encode payloads two or three times to slip past filters
    (e.g. ..%252f -> ..%2f -> ../). Return the value plus each decoded layer."""
    variants = [value]
    for _ in range(max_rounds):
        decoded = unquote_plus(variants[-1])
        if decoded == variants[-1]:
            break
        variants.append(decoded)
    return variants


def _run(detector, value, *args):
    variants = decoded_variants(value)
    hits = []
    for v in variants:
        hits += [h for h in detector(v, *args) if h not in hits]
    if hits and not detector(value, *args):
        hits.append("multi_encoded")   # only visible after decoding = evasion attempt
    return hits


def scan_params(params):
    """params: iterable of (name, value). Returns findings for SQLi / traversal."""
    findings = []
    for name, value in params:
        if not value:
            continue
        sqli = _run(detect_sqli, value)
        if sqli:
            findings.append(Finding("sqli", {"param": name, "value": value, "rules": sqli}))
        trav = _run(detect_path_traversal, value, name)
        if trav:
            findings.append(Finding("path_traversal", {"param": name, "value": value, "rules": trav}))
    return findings


# --------------------------------------------------------------- brute force
class BruteForceTracker:
    """Sliding window of failed logins per IP. Thread-safe."""

    def __init__(self, max_failures=config.BRUTE_FORCE_MAX_FAILURES,
                 window=config.BRUTE_FORCE_WINDOW_SEC,
                 spray_min_usernames=config.SPRAY_MIN_USERNAMES,
                 cooldown=config.ALERT_COOLDOWN_SEC):
        self.max_failures = max_failures
        self.window = window
        self.spray_min_usernames = spray_min_usernames
        self.cooldown = cooldown
        self._fails = defaultdict(deque)      # ip -> deque[(ts, username, password)]
        self._last_alert = {}                 # (ip, kind) -> ts
        self._lock = threading.Lock()

    def _can_alert(self, ip, kind, now):
        last = self._last_alert.get((ip, kind))
        if last is not None and now - last < self.cooldown:
            return False
        self._last_alert[(ip, kind)] = now
        return True

    def record_failure(self, ip, username, password, now=None):
        now = now if now is not None else time.time()
        findings = []
        with self._lock:
            q = self._fails[ip]
            q.append((now, username, password))
            while q and now - q[0][0] > self.window:
                q.popleft()

            if len(q) > self.max_failures and self._can_alert(ip, "brute_force", now):
                findings.append(Finding("brute_force", {
                    "technique": "brute_force",
                    "failures_in_window": len(q),
                    "window_sec": self.window,
                    "usernames": sorted({u for _, u, _ in q})[:10],
                }))

            users_by_password = defaultdict(set)
            for _, u, p in q:
                users_by_password[p].add(u)
            for pw, users in users_by_password.items():
                if len(users) >= self.spray_min_usernames and self._can_alert(ip, "spray", now):
                    findings.append(Finding("brute_force", {
                        "technique": "password_spraying",
                        "password": pw,
                        "usernames": sorted(users)[:10],
                    }))
        return findings

    def record_success(self, ip):
        """A success after many failures is the most interesting brute-force outcome."""
        with self._lock:
            q = self._fails.pop(ip, None)
        return len(q) if q else 0
