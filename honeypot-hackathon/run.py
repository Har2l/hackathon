"""Start the honeypot site and the dashboard together:  python run.py"""
import threading

from werkzeug.serving import make_server

import config
from dashboard import create_app as create_dashboard
from honeysite import create_app as create_site
from shared import events


def serve(app, host, port):
    make_server(host, port, app, threaded=True).serve_forever()


if __name__ == "__main__":
    events.init_db()
    threading.Thread(
        target=serve, args=(create_dashboard(), config.DASH_HOST, config.DASH_PORT), daemon=True
    ).start()
    print(f"[+] Honeypot site : http://{config.SITE_HOST}:{config.SITE_PORT}")
    print(f"[+] Dashboard     : http://{config.DASH_HOST}:{config.DASH_PORT}  (localhost only)")
    print(f"[+] Event log     : {config.DB_PATH}")
    serve(create_site(), config.SITE_HOST, config.SITE_PORT)
