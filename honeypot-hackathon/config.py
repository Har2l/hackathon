"""Central configuration. Every value can be overridden with an environment variable."""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Branding of the fake company (keep it fictional).
COMPANY_NAME = os.environ.get("COMPANY_NAME", "Acme Insurance")

# Public honeypot site (this is what attackers see).
SITE_HOST = os.environ.get("SITE_HOST", "0.0.0.0")
SITE_PORT = int(os.environ.get("SITE_PORT", "5000"))

# Dashboard. Bound to localhost only so attackers can never reach it.
# Reach it from your laptop with:  ssh -L 5001:127.0.0.1:5001 user@server
DASH_HOST = os.environ.get("DASH_HOST", "127.0.0.1")
DASH_PORT = int(os.environ.get("DASH_PORT", "5001"))

DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "events.db"))

# Reports sent back by the bait payload (written by recv.py, shown on the
# dashboard's "Victim intel" page).
RECEIVED_LOG = os.environ.get("RECEIVED_LOG", os.path.join(BASE_DIR, "received.txt"))

# Set a fixed SECRET_KEY in production so sessions survive restarts.
SECRET_KEY = os.environ.get("SECRET_KEY") or os.urandom(32).hex()

# Only enable when the site runs behind a reverse proxy (nginx) that sets
# X-Forwarded-For. If enabled without a proxy, attackers can spoof their IP.
# attack_sim.py --spoof also relies on this flag (for local demos only).
TRUST_X_FORWARDED_FOR = os.environ.get("TRUST_X_FORWARDED_FOR", "0") == "1"

# Attacks that move the attacker into the decoy admin console.
# Remove one from the list to give it its own fake response instead:
#   sqli             -> fake MySQL error page
#   path_traversal   -> fake /etc/passwd
#   idor             -> the other customer's (fake) page / invoice
#   brute_force      -> keeps answering "invalid password"
#   cookie_tampering -> only logged
# Example:  DECOY_ATTACKS=sqli,idor python run.py
DECOY_ATTACKS = {a.strip() for a in os.environ.get(
    "DECOY_ATTACKS", "brute_force,sqli,path_traversal,idor,cookie_tampering").split(",") if a.strip()}

# Brute force detection
BRUTE_FORCE_MAX_FAILURES = 5     # more than this many failures...
BRUTE_FORCE_WINDOW_SEC = 60      # ...inside this window = brute force
SPRAY_MIN_USERNAMES = 5          # same password against this many usernames = spraying
ALERT_COOLDOWN_SEC = 60          # don't raise the same alert for the same IP more often

# Max length stored for any attacker-controlled field (payloads can be huge)
MAX_FIELD_LEN = 2000

# Optional: path to a MaxMind GeoLite2-City.mmdb for real IP geolocation on the
# attack map (also needs `pip install geoip2`). Without it, the dashboard falls
# back to deterministic placement so the map still populates during demos.
GEOIP_DB_PATH = os.environ.get("GEOIP_DB_PATH", os.path.join(BASE_DIR, "geoip", "GeoLite2-City.mmdb"))
