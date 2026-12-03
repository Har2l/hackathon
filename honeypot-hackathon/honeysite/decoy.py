"""The decoy admin console. Only trapped sessions can see it; every action is logged.

Nothing here does anything real: exports contain fake data, new users are not
created, secrets are honeytokens.
"""
import csv
import io
import os

from flask import Blueprint, Response, abort, render_template, request, send_file, session

from . import fake_data
from .audit import log

bp = Blueprint("decoy", __name__, url_prefix="/admin")

# Folder holding bait files the attacker can "steal". Keep only INERT files here
# (fake credential lists, canary docs) -- never anything that runs on open.
BAIT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "bait")
BAIT_FILE = "passwords.zip"   # <-- replace honeysite/bait/passwords.zip with your own file (keep this name, or change it here)


def _stats():
    return {"customers": 12483, "revenue": "2,481,220", "claims": 37,
            "admins": len(fake_data.ADMIN_USERS), "payouts_pending": "482,000"}


def render_dashboard():
    """Rendered in place at whatever URL the attacker tampered with."""
    log("decoy_action", evidence={"action": "view_dashboard"})
    recent = list(fake_data.CUSTOMERS.values())[:8]
    return render_template("decoy/dashboard.html", stats=_stats(), customers=recent)


@bp.before_request
def only_trapped():
    if not session.get("trapped"):
        abort(404)   # normal visitors never learn this exists


@bp.route("/")
def dashboard():
    return render_dashboard()


@bp.route("/customers")
def customers():
    log("decoy_action", evidence={"action": "list_customers"})
    return render_template("decoy/customers.html", customers=list(fake_data.CUSTOMERS.values()))


@bp.route("/customers/export")
def export_customers():
    log("decoy_action", evidence={"action": "export_customers", "rows": len(fake_data.CUSTOMERS)})
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "name", "email", "phone", "city", "balance"])
    for c in fake_data.CUSTOMERS.values():
        writer.writerow([c["id"], c["name"], c["email"], c["phone"], c["city"], c["balance"]])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="customers_full_export.csv"'})


@bp.route("/backups")
def backups():
    log("decoy_action", evidence={"action": "list_backups"})
    return render_template("decoy/backups.html", filename=BAIT_FILE)


@bp.route("/backups/download")
def download_bait():
    # The attacker grabs the bait. We log it; the file itself is inert.
    path = os.path.join(BAIT_DIR, BAIT_FILE)
    if not os.path.isfile(path):
        abort(404)
    log("decoy_action", evidence={"action": "download_bait", "file": BAIT_FILE})
    return send_file(path, as_attachment=True, download_name=BAIT_FILE)


@bp.route("/settings")
def settings():
    log("decoy_action", evidence={"action": "view_secrets"})
    return render_template("decoy/settings.html", secrets=fake_data.HONEYTOKENS)


@bp.route("/payouts", methods=["GET", "POST"])
def payouts():
    """Fund-transfer bait. An attacker who thinks they can wire company money out
    will enter their OWN bank account / crypto wallet here -- their cash-out
    destination. Nothing is transferred; we just capture where they wanted it sent.
    """
    submitted = None
    if request.method == "POST":
        f = request.form
        method = f.get("method", "bank")[:20]
        # Capture every field the attacker filled in -- this is their cash-out trail.
        captured = {
            "action": "initiate_payout",
            "method": method,
            "amount": f.get("amount", "")[:50],
            "beneficiary": f.get("beneficiary", "")[:200],
            "account": f.get("account", "")[:200],      # IBAN / account number
            "swift": f.get("swift", "")[:100],           # SWIFT / routing
            "bank_name": f.get("bank_name", "")[:200],
            "wallet": f.get("wallet", "")[:200],         # crypto address
            "network": f.get("network", "")[:50],        # BTC / ETH / USDT (TRC20)...
            "reference": f.get("reference", "")[:200],
        }
        log("decoy_action", evidence=captured)
        submitted = captured
    else:
        log("decoy_action", evidence={"action": "view_payouts"})
    return render_template("decoy/payouts.html", stats=_stats(), submitted=submitted)


@bp.route("/users", methods=["GET", "POST"])
def users():
    created = None
    if request.method == "POST":
        created = request.form.get("new_username", "")[:100]
        log("decoy_action",
            username=created,
            password=request.form.get("new_password", "")[:200],
            evidence={"action": "create_admin_user", "role": request.form.get("role", "")[:50]})
    else:
        log("decoy_action", evidence={"action": "list_admin_users"})
    return render_template("decoy/users.html", users=fake_data.ADMIN_USERS, created=created)
