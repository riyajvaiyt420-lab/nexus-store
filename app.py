
import os
import hashlib
import secrets
import hmac
import threading
from functools import wraps
from contextlib import contextmanager

import psycopg
from psycopg.rows import dict_row
from flask import Flask, jsonify, request, send_from_directory, make_response, g
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__, static_folder=None)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE_URL = os.environ.get("DATABASE_URL")

MEMBER_COOKIE = "nexus_member_session"
ADMIN_COOKIE = "nexus_admin_session"

MEMBER_SESSION_DAYS = 365
ADMIN_SESSION_HOURS = 12

_schema_ready = False
_schema_lock = threading.Lock()


@contextmanager
def database():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not configured")

    with psycopg.connect(
        DATABASE_URL,
        connect_timeout=10,
        row_factory=dict_row
    ) as conn:
        yield conn


def hash_token(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_tables():
    global _schema_ready

    if _schema_ready:
        return

    with _schema_lock:
        if _schema_ready:
            return

        with database() as conn:
            with conn.cursor() as cur:

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS members (
                        id BIGSERIAL PRIMARY KEY,
                        member_id TEXT UNIQUE,
                        name TEXT NOT NULL,
                        username TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'active',
                        created_at TIMESTAMPTZ DEFAULT NOW()
                    )
                """)

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS wallets (
                        member_id BIGINT PRIMARY KEY
                            REFERENCES members(id) ON DELETE CASCADE,
                        balance NUMERIC(12,2) NOT NULL DEFAULT 0
                    )
                """)

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS member_sessions (
                        id BIGSERIAL PRIMARY KEY,
                        member_id BIGINT NOT NULL
                            REFERENCES members(id) ON DELETE CASCADE,
                        token_hash TEXT UNIQUE NOT NULL,
                        expires_at TIMESTAMPTZ NOT NULL,
                        created_at TIMESTAMPTZ DEFAULT NOW()
                    )
                """)

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS admin_sessions (
                        id BIGSERIAL PRIMARY KEY,
                        token_hash TEXT UNIQUE NOT NULL,
                        expires_at TIMESTAMPTZ NOT NULL,
                        created_at TIMESTAMPTZ DEFAULT NOW()
                    )
                """)

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS member_status_logs (
                        id BIGSERIAL PRIMARY KEY,
                        member_id BIGINT NOT NULL
                            REFERENCES members(id),
                        action TEXT NOT NULL,
                        admin_username TEXT NOT NULL,
                        created_at TIMESTAMPTZ DEFAULT NOW()
                    )
                """)

                cur.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_member_sessions_token
                    ON member_sessions(token_hash)
                """)

                cur.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_admin_sessions_token
                    ON admin_sessions(token_hash)
                """)

        _schema_ready = True


@app.before_request
def prepare_database():
    if request.path.startswith("/api/") and request.path != "/api/health":
        create_tables()


# Basic same-origin protection for browser requests.
@app.before_request
def check_request_origin():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        if request.path.startswith("/api/"):
            origin = request.headers.get("Origin")

            if origin:
                expected = request.scheme + "://" + request.host

                if origin.rstrip("/") != expected.rstrip("/"):
                    return jsonify({
                        "success": False,
                        "error": "Invalid request origin"
                    }), 403


def get_member():
    token = request.cookies.get(MEMBER_COOKIE)

    if not token:
        return None

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT
                    m.id,
                    m.member_id,
                    m.name,
                    m.username,
                    m.status
                FROM member_sessions s
                JOIN members m ON m.id = s.member_id
                WHERE s.token_hash = %s
                  AND s.expires_at > NOW()
            """, (hash_token(token),))

            member = cur.fetchone()

    if not member or member["status"] != "active":
        return None

    return member


def get_admin():
    token = request.cookies.get(ADMIN_COOKIE)

    if not token:
        return None

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id
                FROM admin_sessions
                WHERE token_hash = %s
                  AND expires_at > NOW()
            """, (hash_token(token),))

            return cur.fetchone()


def member_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        member = get_member()

        if not member:
            return jsonify({
                "success": False,
                "error": "Login required"
            }), 401

        g.member = member
        return func(*args, **kwargs)

    return wrapper


def admin_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not get_admin():
            return jsonify({
                "success": False,
                "error": "Admin login required"
            }), 401

        return func(*args, **kwargs)

    return wrapper


def create_member_session(member_id):
    token = secrets.token_urlsafe(48)

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO member_sessions
                (member_id, token_hash, expires_at)
                VALUES (
                    %s,
                    %s,
                    NOW() + INTERVAL '365 days'
                )
            """, (member_id, hash_token(token)))

    return token


def create_admin_session():
    token = secrets.token_urlsafe(48)

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO admin_sessions
                (token_hash, expires_at)
                VALUES (
                    %s,
                    NOW() + INTERVAL '12 hours'
                )
            """, (hash_token(token),))

    return token


def set_session_cookie(response, cookie_name, token, max_age):
    response.set_cookie(
        cookie_name,
        token,
        max_age=max_age,
        httponly=True,
        secure=True,
        samesite="Lax",
        path="/"
    )
    return response


def clear_session_cookie(response, cookie_name):
    response.delete_cookie(
        cookie_name,
        path="/",
        secure=True,
        httponly=True,
        samesite="Lax"
    )
    return response


# =========================
# WEBSITE PAGES
# =========================

@app.get("/")
def home():
    return send_from_directory(BASE_DIR, "index.html")


@app.get("/admin.html")
def admin_page():
    # This is the login page only.
    # Dashboard data and admin actions require admin authentication.
    return send_from_directory(BASE_DIR, "admin.html")


@app.get("/style.css")
def stylesheet():
    return send_from_directory(BASE_DIR, "style.css")


# =========================
# HEALTH CHECK
# =========================

@app.get("/api/health")
def health():
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()

        return jsonify({
            "status": "online",
            "service": "NEXUS STORE",
            "database": "ready",
            "message": "Database connected successfully"
        })

    except Exception:
        app.logger.exception("Health check failed")

        return jsonify({
            "status": "online",
            "service": "NEXUS STORE",
            "database": "error",
            "message": "Database connection failed"
        }), 503


# =========================
# MEMBER REGISTER
# =========================

@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}

    name = str(data.get("name", "")).strip()
    username = str(data.get("username", "")).strip().lower()
    password = str(data.get("password", ""))

    if not name or not username or not password:
        return jsonify({"error": "All fields are required"}), 400

    if len(name) > 100:
        return jsonify({"error": "Name is too long"}), 400

    if len(username) < 3 or len(username) > 30:
        return jsonify({
            "error": "Username must be 3-30 characters"
        }), 400

    if not username.replace("_", "").isalnum():
        return jsonify({"error": "Invalid username"}), 400

    if len(password) < 8:
        return jsonify({
            "error": "Password must be at least 8 characters"
        }), 400

    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO members
                    (name, username, password_hash)
                    VALUES (%s, %s, %s)
                    RETURNING id
                """, (
                    name,
                    username,
                    generate_password_hash(password)
                ))

                member = cur.fetchone()
                member_id = member["id"]
                public_id = f"NXS-{10000 + member_id}"

                cur.execute("""
                    UPDATE members
                    SET member_id = %s
                    WHERE id = %s
                """, (public_id, member_id))

                # New member always starts with zero balance.
                cur.execute("""
                    INSERT INTO wallets (member_id, balance)
                    VALUES (%s, 0)
                """, (member_id,))

        token = create_member_session(member_id)

        response = make_response(jsonify({
            "success": True,
            "message": "Registration successful",
            "member_id": public_id
        }))

        return set_session_cookie(
            response,
            MEMBER_COOKIE,
            token,
            MEMBER_SESSION_DAYS * 24 * 60 * 60
        )

    except psycopg.errors.UniqueViolation:
        return jsonify({"error": "Username already exists"}), 409

    except Exception:
        app.logger.exception("Registration failed")
        return jsonify({"error": "Registration failed"}), 500


# =========================
# MEMBER LOGIN
# =========================

@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}

    username = str(data.get("username", "")).strip().lower()
    password = str(data.get("password", ""))

    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, member_id, password_hash, status
                FROM members
                WHERE username = %s
            """, (username,))

            member = cur.fetchone()

    if not member or not check_password_hash(
        member["password_hash"], password
    ):
        return jsonify({
            "error": "Invalid username or password"
        }), 401

    if member["status"] != "active":
        return jsonify({
            "error": "Your account is banned",
            "status": "banned"
        }), 403

    token = create_member_session(member["id"])

    response = make_response(jsonify({
        "success": True,
        "message": "Login successful",
        "member_id": member["member_id"]
    }))

    return set_session_cookie(
        response,
        MEMBER_COOKIE,
        token,
        MEMBER_SESSION_DAYS * 24 * 60 * 60
    )


# =========================
# MEMBER LOGOUT
# =========================

@app.post("/api/logout")
def logout():
    token = request.cookies.get(MEMBER_COOKIE)

    if token:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    DELETE FROM member_sessions
                    WHERE token_hash = %s
                """, (hash_token(token),))

    response = make_response(jsonify({"success": True}))

    return clear_session_cookie(response, MEMBER_COOKIE)


# =========================
# MEMBER PROFILE
# =========================

@app.get("/api/me")
@member_required
def member_profile():
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT balance
                FROM wallets
                WHERE member_id = %s
            """, (g.member["id"],))

            wallet = cur.fetchone()

    return jsonify({
        "success": True,
        "member": g.member,
        "balance": float(wallet["balance"]) if wallet else 0
    })


# =========================
# ADMIN LOGIN
# =========================

@app.post("/api/admin/login")
def admin_login():
    admin_username = os.environ.get("ADMIN_USERNAME")
    admin_password = os.environ.get("ADMIN_PASSWORD")

    if not admin_username or not admin_password:
        return jsonify({
            "error": "Admin environment variables are missing"
        }), 503

    data = request.get_json(silent=True) or {}

    username = str(data.get("username", ""))
    password = str(data.get("password", ""))

    if not (
        hmac.compare_digest(username, admin_username)
        and hmac.compare_digest(password, admin_password)
    ):
        return jsonify({
            "error": "Invalid admin credentials"
        }), 401

    token = create_admin_session()

    response = make_response(jsonify({
        "success": True,
        "message": "Admin login successful"
    }))

    return set_session_cookie(
        response,
        ADMIN_COOKIE,
        token,
        ADMIN_SESSION_HOURS * 60 * 60
    )


# =========================
# ADMIN LOGOUT
# =========================

@app.post("/api/admin/logout")
@admin_required
def admin_logout():
    token = request.cookies.get(ADMIN_COOKIE)

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                DELETE FROM admin_sessions
                WHERE token_hash = %s
            """, (hash_token(token),))

    response = make_response(jsonify({"success": True}))

    return clear_session_cookie(response, ADMIN_COOKIE)


# =========================
# ADMIN DASHBOARD
# =========================

@app.get("/api/admin/dashboard")
@admin_required
def admin_dashboard():
    with database() as conn:
        with conn.cursor() as cur:

            cur.execute("""
                SELECT COUNT(*) AS total
                FROM members
            """)
            total = cur.fetchone()["total"]

            cur.execute("""
                SELECT COUNT(*) AS total
                FROM members
                WHERE status = 'active'
            """)
            active = cur.fetchone()["total"]

            cur.execute("""
                SELECT COUNT(*) AS total
                FROM members
                WHERE status = 'banned'
            """)
            banned = cur.fetchone()["total"]

            cur.execute("""
                SELECT COALESCE(SUM(balance), 0) AS total
                FROM wallets
            """)
            balance = cur.fetchone()["total"]

    return jsonify({
        "success": True,
        "members": total,
        "active_members": active,
        "banned_members": banned,
        "total_wallet_balance": float(balance)
    })


# =========================
# ADMIN MEMBER SEARCH
# =========================

@app.get("/api/admin/members")
@admin_required
def admin_members():
    search = request.args.get("search", "").strip()

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT
                    m.member_id,
                    m.name,
                    m.username,
                    m.status,
                    m.created_at,
                    COALESCE(w.balance, 0) AS balance
                FROM members m
                LEFT JOIN wallets w ON w.member_id = m.id
                WHERE
                    (%s = '')
                    OR m.member_id ILIKE %s
                    OR m.username ILIKE %s
                    OR m.name ILIKE %s
                ORDER BY m.id DESC
                LIMIT 200
            """, (
                search,
                f"%{search}%",
                f"%{search}%",
                f"%{search}%"
            ))

            members = cur.fetchall()

    return jsonify({
        "success": True,
        "members": members
    })


# =========================
# BAN MEMBER
# =========================

@app.post("/api/admin/members/<member_id>/ban")
@admin_required
def ban_member(member_id):
    admin_username = os.environ.get("ADMIN_USERNAME", "admin")

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, status
                FROM members
                WHERE member_id = %s
                FOR UPDATE
            """, (member_id,))

            member = cur.fetchone()

            if not member:
                return jsonify({"error": "Member not found"}), 404

            if member["status"] == "banned":
                return jsonify({
                    "error": "Member is already banned"
                }), 400

            cur.execute("""
                UPDATE members
                SET status = 'banned'
                WHERE id = %s
            """, (member["id"],))

            cur.execute("""
                DELETE FROM member_sessions
                WHERE member_id = %s
            """, (member["id"],))

            cur.execute("""
                INSERT INTO member_status_logs
                (member_id, action, admin_username)
                VALUES (%s, 'ban', %s)
            """, (member["id"], admin_username))

    return jsonify({
        "success": True,
        "message": "Member banned successfully"
    })


# =========================
# UNBAN MEMBER
# =========================

@app.post("/api/admin/members/<member_id>/unban")
@admin_required
def unban_member(member_id):
    admin_username = os.environ.get("ADMIN_USERNAME", "admin")

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, status
                FROM members
                WHERE member_id = %s
                FOR UPDATE
            """, (member_id,))

            member = cur.fetchone()

            if not member:
                return jsonify({"error": "Member not found"}), 404

            if member["status"] == "active":
                return jsonify({
                    "error": "Member is already active"
                }), 400

            cur.execute("""
                UPDATE members
                SET status = 'active'
                WHERE id = %s
            """, (member["id"],))

            cur.execute("""
                INSERT INTO member_status_logs
                (member_id, action, admin_username)
                VALUES (%s, 'unban', %s)
            """, (member["id"], admin_username))

    return jsonify({
        "success": True,
        "message": "Member unbanned successfully"
    })


# =========================
# MEMBER BAN HISTORY
# =========================

@app.get("/api/admin/members/<member_id>/history")
@admin_required
def member_history(member_id):
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT
                    l.action,
                    l.admin_username,
                    l.created_at
                FROM member_status_logs l
                JOIN members m ON m.id = l.member_id
                WHERE m.member_id = %s
                ORDER BY l.id DESC
            """, (member_id,))

            history = cur.fetchall()

    return jsonify({
        "success": True,
        "history": history
    })


# =========================
# ERROR HANDLERS
# =========================

@app.errorhandler(404)
def not_found(error):
    return jsonify({"error": "Page not found"}), 404


@app.errorhandler(500)
def server_error(error):
    app.logger.exception("Internal server error")
    return jsonify({"error": "Internal server error"}), 500


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 10000))
    )
