"""Live dashboard. Separate app, bound to localhost: attackers can't reach it."""
from flask import Flask, abort, jsonify, render_template

import config
from shared import events

from . import loot, queries


def create_app():
    app = Flask(__name__)
    events.init_db()

    @app.route("/")
    def index():
        return render_template("dashboard.html", company=config.COMPANY_NAME, page="overview")

    @app.route("/intel")
    def intel():
        return render_template("intel.html", company=config.COMPANY_NAME, page="intel")

    @app.route("/api/intel")
    def api_intel():
        return jsonify({"log": config.RECEIVED_LOG, "victims": loot.victims()})

    @app.route("/api/summary")
    def api_summary():
        return jsonify(queries.summary())

    @app.route("/api/attacker/<ip>")
    def api_attacker(ip):
        profile = queries.attacker_profile(ip)
        if profile is None:
            abort(404)
        return jsonify(profile)

    @app.route("/favicon.ico")
    def favicon():
        return "", 204

    @app.after_request
    def no_cache(resp):
        resp.headers["Cache-Control"] = "no-store"
        return resp

    return app
