from flask import Flask, render_template, session
from werkzeug.middleware.proxy_fix import ProxyFix

import config
from shared import events


def create_app():
    from . import decoy, middleware, routes

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=config.SECRET_KEY,
        SESSION_COOKIE_NAME="ACMESESSID",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )
    if config.TRUST_X_FORWARDED_FOR:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

    events.init_db()
    app.register_blueprint(routes.bp)
    app.register_blueprint(decoy.bp)
    app.before_request(middleware.inspect_request)
    app.after_request(middleware.disguise_headers)

    @app.context_processor
    def inject_globals():
        return {"company": config.COMPANY_NAME,
                "logged_in": bool(session.get("customer_id")),
                "own_id": session.get("customer_id"),
                "trapped": bool(session.get("trapped"))}

    @app.errorhandler(404)
    def not_found(_):
        return render_template("not_found.html"), 404

    return app
