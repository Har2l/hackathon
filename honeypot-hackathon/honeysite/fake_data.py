"""All the fake data the honeypot shows. Nothing here is real.

Generated deterministically (fixed seed) so the site looks the same on every run,
except the honeytoken secrets, which are generated at startup so no
secret-looking strings are committed to the repo.
"""
import random
import secrets
import string

_rng = random.Random(1337)

FIRST = ["Dana", "Yossi", "Noa", "Avi", "Maya", "Eitan", "Tamar", "Omer", "Shira", "Lior",
         "Michal", "Ron", "Yael", "Gil", "Neta", "Amit", "Roni", "Itai", "Hila", "Uri"]
LAST = ["Cohen", "Levi", "Mizrahi", "Peretz", "Biton", "Friedman", "Azoulay", "Katz",
        "Shapiro", "Ben-David", "Goldberg", "Avraham", "Hadad", "Malka", "Weiss"]
CITIES = ["Tel Aviv", "Haifa", "Jerusalem", "Beer Sheva", "Netanya", "Rishon LeZion",
          "Petah Tikva", "Ashdod", "Holon", "Herzliya"]
POLICIES = ["Car", "Home", "Health", "Life", "Travel"]


def _customer(cid, first=None, last=None, _rng=_rng):
    first = first or _rng.choice(FIRST)
    last = last or _rng.choice(LAST)
    policies = _rng.sample(POLICIES, k=_rng.randint(1, 3))
    return {
        "id": cid,
        "name": f"{first} {last}",
        "email": f"{first.lower()}.{last.lower().replace('-', '')}{_rng.randint(1, 99)}@mail.example",
        "phone": f"05{_rng.randint(0, 9)}-{_rng.randint(1000000, 9999999)}",
        "city": _rng.choice(CITIES),
        "policies": [
            {"type": p, "number": f"{p[:2].upper()}-{_rng.randint(100000, 999999)}",
             "premium": _rng.randint(90, 900)}
            for p in policies
        ],
        "balance": _rng.randint(0, 4000),
    }


# Fake customers shown in the decoy admin panel and on IDOR "leaks"
CUSTOMERS = {cid: _customer(cid) for cid in range(1000, 1100)}

# Accounts that can actually log in (bait).
# dana  -> give this one to the judges for the demo
# test  -> deliberately weak, so brute-force bots "succeed" and go deeper
ACCOUNTS = {
    "dana": {"password": "Dana2026!", "customer_id": 1042},
    "test": {"password": "123456", "customer_id": 1043},
}
CUSTOMERS[1042] = _customer(1042, "Dana", "Cohen")
CUSTOMERS[1043] = _customer(1043, "Test", "User")

# Customer #1 is the "admin" profile that the IDOR trap leads to
ADMIN_CUSTOMER_ID = 1


def customer_for(cid):
    """Return a fake customer for ANY id so an IDOR never hits a dead end.

    Known ids (the seeded CUSTOMERS, the login accounts) return their stable
    record. Any other id gets a fake person generated deterministically from the
    id itself -- so each id the attacker tries looks like a different real
    person, and the same id always shows the same one on refresh.
    """
    existing = CUSTOMERS.get(cid)
    if existing:
        return existing
    return _customer(cid, _rng=random.Random(cid))

FAQ = [
    "How do I file a car insurance claim?",
    "How do I update my payment method?",
    "What does my home policy cover?",
    "How do I download my invoices?",
    "How do I add a driver to my car policy?",
    "Travel insurance: what to do if my flight is cancelled",
    "How do I change my password?",
    "Contact customer service",
]


def invoices_for(customer_id):
    return [f"inv_{customer_id}_{m:02d}.pdf" for m in range(1, 4)]


def _rand(chars, n):
    return "".join(secrets.choice(chars) for _ in range(n))


# Honeytokens: fake secrets shown in the decoy settings page.
# Generated at runtime. If you ever see one of these used anywhere, you know who leaked it.
HONEYTOKENS = {
    "AWS_ACCESS_KEY_ID": "AKIA" + _rand(string.ascii_uppercase + string.digits, 16),
    "AWS_SECRET_ACCESS_KEY": _rand(string.ascii_letters + string.digits + "/+", 40),
    "STRIPE_SECRET_KEY": "sk_live_" + _rand(string.ascii_letters + string.digits, 24),
    "DB_PASSWORD": _rand(string.ascii_letters + string.digits, 14) + "!",
    "SMTP_PASSWORD": _rand(string.ascii_letters + string.digits, 12),
}

ADMIN_USERS = [
    {"username": "admin", "role": "Super admin", "last_login": "2026-12-01 08:14"},
    {"username": "ops.shira", "role": "Operations", "last_login": "2026-11-30 17:42"},
    {"username": "billing", "role": "Billing", "last_login": "2026-11-29 11:05"},
]

FAKE_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
mysql:x:112:117:MySQL Server,,,:/nonexistent:/bin/false
sshd:x:113:65534::/run/sshd:/usr/sbin/nologin
acme-deploy:x:1001:1001:Acme Deploy,,,:/home/acme-deploy:/bin/bash
backup-svc:x:1002:1002::/home/backup-svc:/bin/sh
"""

# Fake admin passwords for the "leaked" passwords file below. Honeytokens: if any
# of these is ever used to log in anywhere, you know it was pulled from here.
_ADMIN_PW = {u["username"]: _rand(string.ascii_letters + string.digits + "!@#$", 12)
             for u in ADMIN_USERS}

# Served when a path-traversal attempt climbs into a passwords/credentials folder.
# Looks like a leaked production secrets file; every value is fake.
FAKE_CREDENTIALS = f"""# acme-portal production credentials  --  CONFIDENTIAL, DO NOT COMMIT
# /var/www/acme/passwords/passwords.txt     (last edited by ops.shira)

[admin-portal]
{chr(10).join(f"{u} : {p}" for u, p in _ADMIN_PW.items())}

[database]
host     = db-prod-01.acme.internal
user     = acme_app
password = {HONEYTOKENS['DB_PASSWORD']}

[smtp]
host     = smtp.acme.internal
user     = no-reply@acme-insurance.example
password = {HONEYTOKENS['SMTP_PASSWORD']}

[aws]
aws_access_key_id     = {HONEYTOKENS['AWS_ACCESS_KEY_ID']}
aws_secret_access_key = {HONEYTOKENS['AWS_SECRET_ACCESS_KEY']}

[stripe]
secret_key = {HONEYTOKENS['STRIPE_SECRET_KEY']}
"""


def fake_dir_listing(path):
    """An Apache-style directory index served when a traversal lands on a folder.
    It dangles a 'passwords/' folder so the attacker climbs one more step into it."""
    shown = (path or "..").replace("\\", "/")
    return (
        f"Index of /var/www/acme/{shown}\n"
        "----------------------------------------------\n"
        "drwxr-xr-x   ops      4096  Dec  1 08:14  portal/\n"
        "drwx------   root     4096  Nov 28 02:10  passwords/\n"
        "drwxr-xr-x   ops      4096  Nov 30 17:42  backups/\n"
        "drwxr-xr-x   ops      4096  Nov 25 09:03  config/\n"
        "-rw-r--r--   www-data  412  Dec  1 08:14  .env\n"
        "-rw-r--r--   www-data 1840  Nov 20 14:51  db.php\n"
    )
