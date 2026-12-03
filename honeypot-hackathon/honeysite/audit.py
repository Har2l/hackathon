"""Small helper that fills in request details for every logged event."""
from flask import request, session

from shared import events


def log(event_type, *, username=None, password=None, evidence=None):
    path = request.full_path if request.query_string else request.path
    events.log_event(
        event_type,
        ip=request.remote_addr,
        method=request.method,
        path=path,
        user_agent=request.headers.get("User-Agent", ""),
        session_id=session.get("sid"),
        username=username,
        password=password,
        evidence=evidence,
    )
