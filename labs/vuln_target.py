#!/usr/bin/env python3
"""
VulnLab — a tiny, DELIBERATELY-VULNERABLE practice web app.

LOCAL TRAINING ONLY. Runs on your own machine on localhost; do NOT expose it
to a network. It uses an in-memory database of FAKE users — no real data, and
it never runs system commands, so it's safe to run on your own PC.

Run:   python vuln_target.py
Then:  http://localhost:5000

Intentional vulnerability: SQL injection on the user lookup ( /search?id= ).
Practice payloads:
    1' OR '1'='1                              -> dumps every user
    1' UNION SELECT id,user,password,role FROM users-- -   -> dumps creds
"""
import html
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs

PORT = 5000


def get_db():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE users (id INTEGER, user TEXT, password TEXT, role TEXT)")
    db.executemany("INSERT INTO users VALUES (?,?,?,?)", [
        (1, "admin",   "5f4dcc3b5aa765d61d8327deb882cf99", "admin"),  # md5('password')
        (2, "gordonb", "e99a18c428cb38d5f260853678922e03", "user"),    # md5('abc123')
        (3, "pablo",   "0d107d09f5bbe40cade3de5c71e9e9b7", "user"),     # md5('letmein')
        (4, "smithy",  "5f4dcc3b5aa765d61d8327deb882cf99", "user"),
    ])
    return db


HOME = """<!doctype html><html><head><title>VulnLab — Practice Target</title></head>
<body style="font-family:monospace;background:#0a0e14;color:#d7dee8;padding:32px;max-width:640px">
<h1 style="color:#2dd4bf">VulnLab — Practice Target</h1>
<p>Deliberately vulnerable web app. Local training only.</p>
<h3>User lookup</h3>
<form action="/search" method="get">
  User ID: <input name="id" value="1" style="background:#121823;border:1px solid #1e2836;color:#d7dee8;padding:6px">
  <button style="background:#2dd4bf;border:0;padding:7px 14px;cursor:pointer">Search</button>
</form>
<p style="color:#6b7787">Normal: <code>1</code> &nbsp; SQL injection: <code>1' OR '1'='1</code></p>
</body></html>"""


def page(body):
    return ("<!doctype html><html><head><title>VulnLab</title></head>"
            "<body style='font-family:monospace;background:#0a0e14;color:#d7dee8;padding:32px'>"
            "<a href='/' style='color:#2dd4bf'>&larr; back</a>" + body + "</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/":
            self._send(HOME)
        elif u.path == "/search":
            uid = (parse_qs(u.query).get("id") or [""])[0]
            db = get_db()
            try:
                # INTENTIONALLY VULNERABLE: SQL built by string concatenation
                sql = "SELECT id, user, password, role FROM users WHERE id = '%s'" % uid
                rows = db.execute(sql).fetchall()
                body = "<h2>Results</h2>"
                body += "<p>No user found.</p>" if not rows else "".join(
                    "<pre>" + html.escape(" | ".join(str(c) for c in r)) + "</pre>" for r in rows)
                self._send(page(body))
            except Exception as e:
                self._send(page("<pre>SQL error: %s</pre>" % html.escape(str(e))))
        elif u.path == "/robots.txt":
            self._send("User-agent: *\nDisallow: /admin\n")
        else:
            self._send(page("<h2>404</h2>"), 404)


if __name__ == "__main__":
    print(f"VulnLab running  ->  http://localhost:{PORT}     (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
