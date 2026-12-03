"""Believable fake responses. The attacker should think the attack worked
(or almost worked), so they keep going and we learn more."""
from flask import Response

from . import fake_data


def fake_db_error(payload):
    """Looks like a classic PHP + MySQL error page leaking the query."""
    shown = (payload or "")[:60].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    html = f"""<!DOCTYPE html><html><head><title>Database error</title></head>
<body style="font-family:monospace;padding:20px">
<b>Warning</b>: mysqli_query(): (42000/1064): You have an error in your SQL syntax;
check the manual that corresponds to your MySQL server version for the right syntax
to use near '{shown}' at line 1 in <b>/var/www/acme/portal/includes/db.php</b> on line <b>48</b><br>
<b>Fatal error</b>: Uncaught mysqli_sql_exception in /var/www/acme/portal/includes/db.php:48
</body></html>"""
    return Response(html, status=500, mimetype="text/html")


def fake_file(value):
    """Response to a path traversal attempt on /invoice?file=...

    The attacker climbs out of the invoices folder with ../ (or ..\\). We make the
    climb feel real: a folder shows a directory listing with a tempting
    passwords/ folder, and the credential files inside it leak honeytokens.
    """
    raw = value or ""
    v = raw.replace("\\", "/").lower()

    # The jackpot the attacker is hunting for: a leaked passwords/credentials file.
    if any(k in v for k in ("password", "credential", "creds", "htpasswd",
                            ".env", "secret", "vault", "api_key", "apikey")):
        return Response(fake_data.FAKE_CREDENTIALS, mimetype="text/plain")
    if "passwd" in v:
        return Response(fake_data.FAKE_PASSWD, mimetype="text/plain")
    if "shadow" in v:
        return Response("Warning: readfile(/etc/shadow): Permission denied in "
                        "/var/www/acme/portal/invoice.php on line 22", status=500, mimetype="text/plain")

    # Climbed to a directory (ends in a slash, or the last segment has no .ext) ->
    # show a listing so they spot passwords/ and dig one level deeper.
    if ".." in v:
        last = v.rstrip("/").rsplit("/", 1)[-1]
        if v.endswith("/") or last in ("", "..") or "." not in last:
            return Response(fake_data.fake_dir_listing(raw), mimetype="text/plain")

    return Response(f"Warning: readfile({value}): failed to open stream: No such file or directory in "
                    "/var/www/acme/portal/invoice.php on line 22", status=404, mimetype="text/plain")


def _pdf_escape(text):
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def make_pdf(lines):
    """Minimal valid single-page PDF, no external libraries."""
    body = "BT /F1 12 Tf 50 780 Td 18 TL " + " ".join(f"({_pdf_escape(l)}) Tj T*" for l in lines) + " ET"
    objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
        "/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        f"<< /Length {len(body)} >>\nstream\n{body}\nendstream",
    ]
    out = "%PDF-1.4\n"
    offsets = []
    for i, obj in enumerate(objects, start=1):
        offsets.append(len(out.encode("latin-1")))
        out += f"{i} 0 obj\n{obj}\nendobj\n"
    xref = len(out.encode("latin-1"))
    out += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n"
    out += "".join(f"{o:010d} 00000 n \n" for o in offsets)
    out += f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
    return out.encode("latin-1", errors="replace")


def invoice_pdf(company, customer, filename, month):
    total = sum(p["premium"] for p in customer["policies"])
    lines = [company, f"Invoice {filename}", "", f"Customer #{customer['id']}: {customer['name']}",
             f"Email: {customer['email']}", f"Billing month: 2026-{month}", ""]
    lines += [f"{p['type']} policy {p['number']}: {p['premium']} ILS" for p in customer["policies"]]
    lines += ["", f"Total: {total} ILS"]
    return Response(make_pdf(lines), mimetype="application/pdf",
                    headers={"Content-Disposition": f'inline; filename="{filename}"'})
