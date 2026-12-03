"""Read-only queries over the event log, used by the dashboard API."""
import json

from shared import events

from . import geo

# How much each event type adds to an attacker's threat score
SCORE_SQL = """
SUM(CASE event_type
    WHEN 'login_failed'     THEN 1
    WHEN 'brute_force'      THEN 10
    WHEN 'sqli'             THEN 20
    WHEN 'path_traversal'   THEN 20
    WHEN 'idor'             THEN 25
    WHEN 'cookie_tampering' THEN 25
    WHEN 'decoy_action'     THEN 15
    ELSE 0 END)
"""
ATTACKS = events.ATTACK_TYPES
ATTACK_IN = "(" + ",".join("?" * len(ATTACKS)) + ")"


def _rows(conn, sql, params=()):
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


def _event(row):
    row = dict(row)
    try:
        row["evidence"] = json.loads(row.get("evidence") or "{}")
    except ValueError:
        row["evidence"] = {}
    return row


def summary():
    with events.connect(readonly=True) as conn:
        latest = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
        totals = conn.execute(f"""
            SELECT
              SUM(event_type IN ('login_failed','login_success')) AS login_attempts,
              COUNT(DISTINCT ip)                                  AS unique_ips,
              SUM(event_type IN {ATTACK_IN})                      AS attacks,
              COUNT(DISTINCT CASE WHEN event_type = 'decoy_action' THEN session_id END) AS in_decoy
            FROM events""", ATTACKS).fetchone()
        by_type = {t: 0 for t in ATTACKS}
        for r in conn.execute(f"SELECT event_type, COUNT(*) n FROM events WHERE event_type IN {ATTACK_IN} GROUP BY 1", ATTACKS):
            by_type[r["event_type"]] = r["n"]

        top_passwords = _rows(conn, """
            SELECT password AS value, COUNT(*) AS n FROM events
            WHERE event_type IN ('login_failed','login_success') AND password != ''
            GROUP BY password ORDER BY n DESC, value LIMIT 10""")
        # Most-used brute-force passwords: failed guesses only, excluding any
        # password that ever logged in successfully (those are real credentials).
        top_brute_passwords = _rows(conn, """
            SELECT password AS value, COUNT(*) AS n FROM events
            WHERE event_type = 'login_failed' AND password != ''
              AND password NOT IN (
                  SELECT password FROM events
                  WHERE event_type = 'login_success' AND password != '')
            GROUP BY password ORDER BY n DESC, value LIMIT 10""")
        top_usernames = _rows(conn, """
            SELECT username AS value, COUNT(*) AS n FROM events
            WHERE event_type IN ('login_failed','login_success') AND username != ''
            GROUP BY username ORDER BY n DESC, value LIMIT 10""")
        top_attackers = _rows(conn, f"""
            SELECT ip,
                   {SCORE_SQL} AS score,
                   COUNT(*) AS events,
                   SUM(event_type IN {ATTACK_IN}) AS attacks,
                   GROUP_CONCAT(DISTINCT CASE WHEN event_type IN {ATTACK_IN} THEN event_type END) AS types,
                   SUM(event_type = 'decoy_action') > 0 AS in_decoy,
                   MIN(ts) AS first_seen, MAX(ts) AS last_seen
            FROM events GROUP BY ip
            HAVING score > 0
            ORDER BY score DESC LIMIT 10""", ATTACKS + ATTACKS)
        for a in top_attackers:
            a["types"] = sorted((a["types"] or "").split(",")) if a["types"] else []

        # Live feed shows hacker activity only: attacks, decoy actions and
        # failed logins (brute-force probes). Benign successful logins from
        # regular users ('login_success') are excluded.
        feed = [_event(r) for r in conn.execute(
            "SELECT * FROM events WHERE event_type != 'login_success'"
            " ORDER BY id DESC LIMIT 40").fetchall()]

        # One row per source IP for the world map: where it is + what it did.
        geo_rows = _rows(conn, f"""
            SELECT ip,
                   COUNT(*)                                  AS events,
                   {SCORE_SQL}                               AS score,
                   SUM(event_type IN {ATTACK_IN})            AS attacks,
                   SUM(event_type = 'decoy_action') > 0      AS in_decoy,
                   GROUP_CONCAT(DISTINCT CASE WHEN event_type IN {ATTACK_IN} THEN event_type END) AS types,
                   MAX(ts)                                   AS last_seen
            FROM events WHERE ip IS NOT NULL AND ip != ''
            GROUP BY ip""", ATTACKS + ATTACKS)

    geo_points = []
    for g in geo_rows:
        loc = geo.locate(g["ip"])
        if not loc:
            continue
        geo_points.append({
            "ip": g["ip"], "lat": loc["lat"], "lon": loc["lon"],
            "country": loc["country"], "city": loc["city"], "approx": loc["approx"],
            "events": g["events"], "score": g["score"], "attacks": g["attacks"],
            "in_decoy": bool(g["in_decoy"]), "last_seen": g["last_seen"],
            "types": sorted((g["types"] or "").split(",")) if g["types"] else [],
        })

    return {
        "latest_id": latest,
        "totals": {k: totals[k] or 0 for k in totals.keys()},
        "by_type": by_type,
        "top_passwords": top_passwords,
        "top_brute_passwords": top_brute_passwords,
        "top_usernames": top_usernames,
        "top_attackers": top_attackers,
        "feed": feed,
        "geo": geo_points,
    }


def attacker_profile(ip):
    with events.connect(readonly=True) as conn:
        head = conn.execute(f"""
            SELECT COUNT(*) AS events, {SCORE_SQL} AS score,
                   MIN(ts) AS first_seen, MAX(ts) AS last_seen
            FROM events WHERE ip = ?""", (ip,)).fetchone()
        if not head or not head["events"]:
            return None
        by_type = _rows(conn, "SELECT event_type, COUNT(*) AS n FROM events WHERE ip = ? GROUP BY 1 ORDER BY n DESC", (ip,))
        user_agents = [r["user_agent"] for r in conn.execute(
            "SELECT DISTINCT user_agent FROM events WHERE ip = ? LIMIT 5", (ip,))]
        credentials = _rows(conn, """
            SELECT username, password, COUNT(*) AS n FROM events
            WHERE ip = ? AND event_type IN ('login_failed','login_success')
            GROUP BY username, password ORDER BY n DESC LIMIT 15""", (ip,))
        timeline = [_event(r) for r in conn.execute(
            "SELECT * FROM events WHERE ip = ? AND event_type != 'login_failed' ORDER BY id LIMIT 300", (ip,))]
        failed = conn.execute("SELECT COUNT(*) FROM events WHERE ip = ? AND event_type = 'login_failed'", (ip,)).fetchone()[0]
    return {
        "ip": ip, **dict(head), "by_type": by_type, "user_agents": user_agents,
        "credentials": credentials, "failed_logins": failed, "timeline": timeline,
    }
