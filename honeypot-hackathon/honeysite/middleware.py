"""Detection middleware: runs before every request on the honeypot site.

Handles the request-wide attacks (SQLi, path traversal, cookie tampering) and
keeps trapped sessions inside the decoy. IDOR and brute force need route
context, so routes.py calls detection.py for those.
"""
import secrets

from flask import current_app, redirect, request, session, url_for

import config

from . import decoy, detection, responders
from .audit import log


def _params():
    yield from request.args.items(multi=True)
    yield from request.form.items(multi=True)


def trap_response():
    """Move the attacker into the decoy.

    A POST to the login page (SQLi auth bypass) gets a redirect to the admin
    console, exactly like a real successful login. Everything else is served
    the decoy in place, at the URL the attacker tampered with.
    """
    session["trapped"] = True
    if request.method == "POST" and request.endpoint == "site.login":
        return redirect(url_for("decoy.dashboard"))
    return decoy.render_dashboard()


def inspect_request():
    if request.endpoint == "static":
        return None
    if "sid" not in session:
        session["sid"] = secrets.token_hex(8)   # groups one attacker's steps together

    try:
        findings = detection.scan_params(_params())
        tamper = detection.detect_cookie_tampering(request.cookies.get("role"))
    except Exception:  # a detection bug must never take the honeypot down
        current_app.logger.exception("detection failed")
        return None

    # ---- log everything we found
    username = request.form.get("username")
    password = request.form.get("password")
    for f in findings:
        log(f.attack_type, username=username, password=password, evidence=f.evidence)
    if tamper and session.get("tampered_value") != tamper.evidence["value"]:
        session["tampered_value"] = tamper.evidence["value"]   # log once per tampered value
        log("cookie_tampering", evidence=tamper.evidence)

    endpoint = request.endpoint or ""
    if endpoint.startswith("decoy."):
        return None          # already inside the decoy: let its pages work normally
    if endpoint == "site.logout":
        return None          # always allow leaving (logout also deletes the tampered cookie)

    all_findings = findings + ([tamper] if tamper else [])
    if any(f.attack_type in config.DECOY_ATTACKS for f in all_findings):
        return trap_response()

    # Sticky: once trapped, every page of the customer site is the decoy
    if session.get("trapped") and endpoint.startswith("site.") and endpoint != "site.logout":
        return decoy.render_dashboard()

    # ---- attacks NOT configured for the decoy keep their own fake responses
    sqli = next((f for f in findings if f.attack_type == "sqli"), None)
    if sqli:
        return responders.fake_db_error(sqli.evidence["value"])
    trav = next((f for f in findings if f.attack_type == "path_traversal"), None)
    if trav:
        return responders.fake_file(trav.evidence["value"])
    return None


def disguise_headers(response):
    """Hide that this is Flask; match the fake PHP/Apache errors we show."""
    response.headers["Server"] = "Apache/2.4.52 (Ubuntu)"
    response.headers["X-Powered-By"] = "PHP/8.1.2"
    return response
