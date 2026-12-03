"""The normal customer portal (dev team owns this file)."""
import hmac
import time

from flask import Blueprint, redirect, render_template, request, session, url_for

import config

from . import decoy, detection, fake_data, responders
from .audit import log
from .middleware import trap_response

bp = Blueprint("site", __name__)
brute_force = detection.BruteForceTracker()


def own_customer_id():
    return session.get("customer_id")


def login_required():
    return redirect(url_for(".login"))


@bp.route("/")
def index():
    cid = own_customer_id()
    if cid:
        return redirect(url_for(".account", customer_id=cid))
    return redirect(url_for(".login"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "")[:200]
    password = request.form.get("password", "")[:200]
    ip = request.remote_addr
    account = fake_data.ACCOUNTS.get(username)

    if account and hmac.compare_digest(account["password"], password):
        failures_before = brute_force.record_success(ip)
        log("login_success", username=username, password=password,
            evidence={"failures_before": failures_before})
        session["customer_id"] = account["customer_id"]
        session["role"] = "customer"
        resp = redirect(url_for(".account", customer_id=account["customer_id"]))
        # Bait: an unsigned role cookie that "looks" like it controls permissions
        resp.set_cookie("role", "customer", samesite="Lax")
        return resp

    log("login_failed", username=username, password=password)
    findings = brute_force.record_failure(ip, username, password)
    for finding in findings:
        log(finding.attack_type, username=username, password=password, evidence=finding.evidence)
    time.sleep(0.2)  # real login pages are not instant
    if findings and "brute_force" in config.DECOY_ATTACKS:
        return trap_response()   # the brute-forcer "finally guessed it" -> admin console
    return render_template("login.html", error="Invalid username or password", username=username), 401


@bp.route("/logout")
def logout():
    if session.get("trapped"):
        log("decoy_action", evidence={"action": "sign_out"})   # attacker left the decoy
    session.clear()
    resp = redirect(url_for(".login"))
    resp.delete_cookie("role")
    return resp


@bp.route("/account/<int:customer_id>")
def account(customer_id):
    if session.get("trapped"):
        return decoy.render_dashboard()          # sticky: once trapped, always in the decoy
    own = own_customer_id()
    if own is None:
        return login_required()

    finding = detection.detect_account_idor(customer_id, own)
    if finding:
        # The hack is logged the moment they step onto someone else's account.
        log("idor", evidence=finding.evidence)
        # Only id 1 (the "admin" profile) leads to the admin console.
        if customer_id == fake_data.ADMIN_CUSTOMER_ID:
            return trap_response()
        # Any other id -> a fake person's account page (the attacker keeps digging).
        leaked = fake_data.customer_for(customer_id)
        return render_template("account.html", customer=leaked,
                               invoices=fake_data.invoices_for(leaked["id"]))

    me = fake_data.CUSTOMERS[own]
    return render_template("account.html", customer=me, invoices=fake_data.invoices_for(own))


@bp.route("/search")
def search():
    # SQLi in `q` is caught by the middleware before we get here.
    q = request.args.get("q", "").strip()
    results = [a for a in fake_data.FAQ if q.lower() in a.lower()] if q else []
    return render_template("search.html", q=q, results=results)


@bp.route("/invoice")
def invoice():
    # Path traversal in `file` is caught by the middleware before we get here.
    own = own_customer_id()
    if own is None:
        return login_required()
    filename = request.args.get("file", "")
    m = detection.INVOICE_NAME.match(filename)
    if not m:
        return responders.fake_file(filename)

    finding = detection.detect_invoice_idor(filename, own)
    if finding:
        log("idor", evidence=finding.evidence)
        if "idor" in config.DECOY_ATTACKS:
            return trap_response()

    owner = fake_data.CUSTOMERS.get(int(m.group(1)))
    if not owner:
        return responders.fake_file(filename)
    return responders.invoice_pdf(config.COMPANY_NAME, owner, filename, m.group(2))
