"""RMIT Smart ID portal - a small Flask app around the signed QR student ID
proposed in Assignment 1.

create_app(secure=False) builds the VULNERABLE version, create_app(secure=True)
the hardened one, so the same payload can be run against both.
Run locally only with the fake data from db.py. Never deploy secure=False.
"""
import hmac
import os
import secrets
import shlex
import sqlite3
import subprocess
import time
from pathlib import Path

from flask import (Flask, abort, make_response, redirect, render_template,
                   render_template_string, request, session)
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash

from db import CARDS_DIR, DB_PATH, TEMPLATES_DIR
from security import mfa
from security import validation as v
from security.audit import AuditLog
from security.qrtoken import TTL_SECONDS, NonceCache, QRSigner
from security.ratelimit import LoginGuard

BASE = Path(__file__).resolve().parent

DASHBOARD_VULN = """{% extends "dashboard.html" %}{% block reports %}
{% for a, b in rows %}<li><b>{{ a }}</b>: {{ b|safe }}</li>{% endfor %}{% endblock %}"""
DASHBOARD_SECURE = """{% extends "dashboard.html" %}{% block reports %}
{% for a, b in rows %}<li><b>{{ a }}</b>: {{ b }}</li>{% endfor %}{% endblock %}"""


def create_app(secure: bool, clock=time.time) -> Flask:
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("SMARTID_SECRET", "dev-only-secret")
    if secure:
        app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict")
    else:
        app.config.update(SESSION_COOKIE_HTTPONLY=False)
    guard = LoginGuard()
    signer = QRSigner()
    nonces = NonceCache()
    audit = AuditLog(BASE / "data" / ("audit_secure.log" if secure else "audit_vuln.log"),
                     key=os.environ.get("AUDIT_KEY", "dev-audit-key").encode())
    app.extensions.update(guard=guard, audit=audit, signer=signer)

    def db(read_only=False):
        if read_only:
            return sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
        return sqlite3.connect(DB_PATH)

    def ip():
        return request.remote_addr or "-"

    def current_user():
        uid = session.get("uid")
        if uid is None:
            return None
        con = db(read_only=True)
        row = con.execute("SELECT username, role, student_no FROM users WHERE id = ?",
                          (uid,)).fetchone()
        con.close()
        return row

    @app.context_processor
    def ui_context():
        return {"secure": secure, "user": current_user()}

    @app.get("/")
    def home():
        return render_template("home.html")

    @app.post("/logout")
    def logout():
        session.clear()
        return redirect("/")

    @app.errorhandler(HTTPException)
    def http_error(e):
        return render_template("error.html", e=e), e.code

    @app.after_request
    def headers(resp):
        wants_html = request.accept_mimetypes.best_match(["application/json", "text/html"])
        if resp.is_json and wants_html == "text/html":
            page = render_template("result.html", data=resp.get_json(),
                                   status=resp.status_code, path=request.path,
                                   token=request.form.get("token"))
            resp = make_response(page, resp.status_code)
        if secure:
            resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'"
            resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    @app.post("/login")
    def login():
        u, p = request.form.get("username", ""), request.form.get("password", "")
        if not secure:
            con = db()
            row = con.execute(
                f"SELECT id, role FROM users WHERE username = '{u}' "
                f"AND password_plain = '{p}'").fetchone()
            con.close()
            if row:
                session["uid"] = row[0]
                return {"ok": True, "role": row[1]}
            return {"ok": False, "error": "Invalid username or password"}, 401

        if guard.is_blocked(ip(), u):
            audit.write("login_blocked", u, ip())
            return {"ok": False, "error": "Too many attempts, try later"}, 429
        if not v.valid_username(u):
            guard.record_failure(ip(), u)
            return {"ok": False, "error": "Invalid username, password or code"}, 401
        otp = request.form.get("otp", "")
        con = db(read_only=True)
        row = con.execute("SELECT id, role, password_hash, totp_secret FROM users "
                          "WHERE username = ?", (u,)).fetchone()
        con.close()
        if row and check_password_hash(row[2], p) and mfa.verify(row[3], otp):
            guard.record_success(u)
            session.clear()
            session["uid"] = row[0]
            audit.write("login_ok", u, ip())
            return {"ok": True, "role": row[1]}
        guard.record_failure(ip(), u)
        audit.write("login_fail", u, ip())
        return {"ok": False, "error": "Invalid username, password or code"}, 401

    @app.get("/admin/students/search")
    def search():
        name = request.args.get("name", "")
        if not secure:
            con = db()
            try:
                rows = con.execute(
                    f"SELECT student_no, name, program, status FROM students WHERE name = '{name}'"
                ).fetchall()
            except sqlite3.Error as e:
                return {"error": str(e)}, 500
            finally:
                con.close()
            return {"results": rows}
        user = current_user()
        if not user or user[1] not in ("admin", "guard"):
            abort(403)
        if not v.valid_name(name):
            audit.write("search_rejected", user[0], ip(), name)
            return {"error": "Invalid name"}, 400
        con = db(read_only=True)
        rows = con.execute(
            "SELECT student_no, name, program, status FROM students WHERE name = ?", (name,)
        ).fetchall()
        con.close()
        return {"results": rows}

    @app.post("/reports")
    def post_report():
        author, body = request.form.get("author", "student"), request.form.get("body", "")
        if secure and not v.valid_report(body):
            return {"error": "Report empty or too long"}, 400
        con = db()
        con.execute("INSERT INTO reports (author, body) VALUES (?, ?)", (author, body))
        con.commit()
        con.close()
        return {"ok": True}

    @app.get("/security/dashboard")
    def dashboard():
        con = db(read_only=secure)
        rows = con.execute("SELECT author, body FROM reports").fetchall()
        con.close()
        return render_template_string(DASHBOARD_SECURE if secure else DASHBOARD_VULN, rows=rows)

    @app.get("/cards/print")
    def print_card():
        sno = request.args.get("student", "")
        if not secure:
            out = subprocess.run(f"cat {shlex.quote(str(TEMPLATES_DIR))}/{sno}.txt", shell=True,
                                 capture_output=True, text=True, timeout=5)
            return {"output": out.stdout + out.stderr}
        if not v.valid_student_no(sno):
            audit.write("print_rejected", "-", ip(), sno)
            return {"error": "Invalid student number"}, 400
        path = (TEMPLATES_DIR / f"{sno}.txt").resolve()
        if not path.is_relative_to(TEMPLATES_DIR.resolve()) or not path.exists():
            abort(404)
        out = subprocess.run(["cat", str(path)], shell=False,
                             capture_output=True, text=True, timeout=5)
        return {"output": out.stdout}

    @app.get("/cards/<sno>/<path:filename>")
    def card_file(sno, filename):
        if not secure:
            try:
                with open(os.path.join(CARDS_DIR, sno, filename)) as f:
                    return {"file": f.read()}
            except OSError:
                abort(404)
        user = current_user()
        if not user or user[2] != sno:
            audit.write("card_forbidden", user[0] if user else "-", ip(), f"{sno}/{filename}")
            abort(403)
        if not v.valid_filename(filename):
            abort(400)
        base = (CARDS_DIR / sno).resolve()
        path = (base / filename).resolve()
        if not path.is_relative_to(base) or not path.exists():
            abort(404)
        return {"file": path.read_text()}

    @app.get("/qr/<sno>")
    def issue_qr(sno):
        if not secure:
            return {"token": signer.static_token(sno)}
        user = current_user()
        if not user or user[2] != sno:
            audit.write("qr_forbidden", user[0] if user else "-", ip(), sno)
            abort(403)
        return {"token": signer.dynamic_token(sno, clock()), "expires_in": TTL_SECONDS}

    @app.post("/gate/verify")
    def gate_verify():
        claims = signer.verify(request.form.get("token", ""))
        if not claims:
            return {"entry": False, "reason": "bad signature"}, 403
        con = db(read_only=True)
        row = con.execute("SELECT name, status FROM students WHERE student_no = ?",
                          (claims.get("sid"),)).fetchone()
        con.close()
        if not row or row[1] != "valid":
            return {"entry": False, "reason": "card not valid"}, 403
        if secure:
            now = clock()
            if "iat" not in claims or not (0 <= now - claims["iat"] <= TTL_SECONDS):
                audit.write("qr_expired", claims["sid"], ip())
                return {"entry": False, "reason": "QR expired"}, 403
            if not nonces.use(claims["nonce"], now):
                audit.write("qr_replayed", claims["sid"], ip())
                return {"entry": False, "reason": "QR already used"}, 403
            audit.write("gate_entry", claims["sid"], ip())
        return {"entry": True, "name": row[0]}

    @app.post("/profile/update")
    def profile_update():
        user = current_user()
        if not user or not user[2]:
            if secure:
                audit.write("profile_forbidden", user[0] if user else "-", ip())
            abort(403)
        con = db()
        if not secure:
            columns = {c[1] for c in con.execute("PRAGMA table_info(students)")}
            for field, value in request.form.items():
                if field in columns:
                    con.execute(f"UPDATE students SET {field} = ? WHERE student_no = ?",
                                (value, user[2]))
            con.commit()
            con.close()
            return {"ok": True, "message": "Profile updated"}

        extra = sorted(set(request.form) - v.PROFILE_FIELDS)
        if extra:
            con.close()
            audit.write("mass_assignment_blocked", user[0], ip(), ",".join(extra))
            return {"error": "Field(s) not allowed: " + ", ".join(extra)}, 400
        new_name = request.form.get("name", "")
        if not v.valid_name(new_name):
            con.close()
            audit.write("profile_rejected", user[0], ip(), new_name)
            return {"error": "Invalid name"}, 400
        con.execute("UPDATE students SET name = ? WHERE student_no = ?", (new_name, user[2]))
        con.commit()
        con.close()
        return {"ok": True, "message": "Profile updated"}

    @app.get("/cards/report-lost")
    def report_lost_form():
        user = current_user()
        if not user or not user[2]:
            abort(403)
        con = db(read_only=True)
        status = con.execute("SELECT status FROM students WHERE student_no = ?",
                             (user[2],)).fetchone()[0]
        con.close()
        token = None
        if secure:
            token = session.setdefault("csrf_token", secrets.token_urlsafe(32))
        return render_template("report_lost.html", sno=user[2], status=status, token=token)

    @app.post("/cards/report-lost")
    def report_lost():
        user = current_user()
        if not user or not user[2]:
            if secure:
                audit.write("report_lost_forbidden", user[0] if user else "-", ip())
            abort(403)
        if secure:
            sent = request.form.get("csrf_token", "").encode()
            expected = session.get("csrf_token", "").encode()
            if not expected or not hmac.compare_digest(sent, expected):
                audit.write("csrf_blocked", user[0], ip(), request.headers.get("Origin", "-"))
                return {"error": "CSRF token missing or wrong"}, 403
        con = db()
        con.execute("UPDATE students SET status = 'cancelled' WHERE student_no = ?", (user[2],))
        con.commit()
        con.close()
        if secure:
            audit.write("card_reported_lost", user[0], ip())
        return {"ok": True, "message": f"Card {user[2]} reported lost and cancelled"}

    return app


if __name__ == "__main__":
    from db import init_db
    init_db()
    mode = os.environ.get("SECURE_MODE", "1") == "1"
    print("Starting RMIT Smart ID portal, secure =", mode)
    create_app(secure=mode).run(host="127.0.0.1", port=5000, debug=False)
