
import os
import hashlib
import secrets
import hmac
import threading
from functools import wraps
from contextlib import contextmanager
from decimal import Decimal, InvalidOperation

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

PAYMENT_METHODS = ("bkash", "nagad", "rocket")
MIN_ADD_MONEY_AMOUNT = Decimal("200.00")
MAX_ADD_MONEY_AMOUNT = Decimal("100000.00")

# Server-side package catalog.
# The frontend price is never trusted.
PACKAGE_CATALOG = {
    "Free Fire": {
        "25 Diamond": "21",
        "50 Diamond": "35",
        "100 Diamond": "70",
        "115 Diamond": "77",
        "240 Diamond": "152",
        "355 Diamond": "228",
        "480 Diamond": "303",
        "505 Diamond": "324",
        "610 Diamond": "384",
        "850 Diamond": "526",
        "1090 Diamond": "687",
        "1240 Diamond": "754",
        "1850 Diamond": "1132",
        "2530 Diamond": "1511",
        "5060 Diamond": "3026",
        "10120 Diamond": "6052",
        "Weekly Lite": "35",
        "Weekly Membership": "140",
        "Monthly Membership": "740"
    },
    "PUBG Mobile": {
        "60 UC": "119",
        "325 UC": "594",
        "660 UC": "1187",
        "1800 UC": "2963",
        "3850 UC": "5900",
        "8100 UC": "11910"
    },
    "Blood Strike": {
        "51 Gold": "52",
        "105 Gold": "100",
        "320 Gold": "289",
        "540 Gold": "479",
        "1100 Gold": "958",
        "2260 Gold": "1928",
        "5800 Gold": "5273",
        "Strike Pass Elite": "423",
        "Strike Pass Premium": "949"
    },
    "NEW STATE Mobile": {
        "300 NC": "132",
        "1580 NC": "657",
        "3850 NC": "1576",
        "10230 NC": "4072",
        "16800 NC": "6566",
        "35000 NC": "13132"
    },
    "Farlight 84": {
        "30 Diamond": "39",
        "50 Diamond": "65",
        "100 Diamond": "123",
        "165 Diamond": "190",
        "220 Diamond": "254",
        "330 Diamond": "365",
        "880 Diamond": "970",
        "2240 Diamond": "2513",
        "4700 Diamond": "5033"
    },
    "Ludo King": {
        "60 Gems": "127",
        "32.5K Coins": "159",
        "130K Coins": "284",
        "100K Coins + 250 Gems": "366"
    },
    "CapCut Premium": {
        "CapCut Pro 1 Month (US Official)": "1640",
        "CapCut Pro 1 Month (Shared)": "569"
    },
    "WhatsApp Premium": {
        "Personal Plus - 1 Month": "347",
        "Personal Plus - 3 Months": "1041",
        "Personal Plus - 6 Months": "2082",
        "Personal Plus - 12 Months": "4164",
        "Business Standard - 1 Month": "1737",
        "Business Plus - 1 Month": "5794",
        "Business Premium - 1 Month": "17384",
        "Business Max - 1 Month": "57949"
    }
}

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
                        member_id BIGINT NOT NULL REFERENCES members(id),
                        action TEXT NOT NULL,
                        admin_username TEXT NOT NULL,
                        created_at TIMESTAMPTZ DEFAULT NOW()
                    )
                """)

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS add_money_requests (
                        id BIGSERIAL PRIMARY KEY,
                        member_id BIGINT NOT NULL
                            REFERENCES members(id) ON DELETE CASCADE,
                        amount NUMERIC(12,2) NOT NULL,
                        method TEXT NOT NULL,
                        transaction_id TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'pending',
                        reviewed_by TEXT,
                        reviewed_at TIMESTAMPTZ,
                        rejection_reason TEXT,
                        created_at TIMESTAMPTZ DEFAULT NOW(),
                        CONSTRAINT add_money_amount_positive
                            CHECK (amount > 0),
                        CONSTRAINT add_money_method_valid
                            CHECK (method IN ('bkash', 'nagad', 'rocket')),
                        CONSTRAINT add_money_status_valid
                            CHECK (status IN ('pending', 'approved', 'rejected'))
                    )
                """)

                cur.execute("""
                    CREATE UNIQUE INDEX IF NOT EXISTS
                    idx_add_money_unique_transaction
                    ON add_money_requests(method, LOWER(BTRIM(transaction_id)))
                """)

                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_add_money_member
                    ON add_money_requests(member_id, id DESC)
                """)

                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_add_money_status
                    ON add_money_requests(status, id DESC)
                """)

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS wallet_transactions (
                        id BIGSERIAL PRIMARY KEY,
                        member_id BIGINT NOT NULL
                            REFERENCES members(id) ON DELETE CASCADE,
                        transaction_type TEXT NOT NULL,
                        amount NUMERIC(12,2) NOT NULL,
                        balance_after NUMERIC(12,2) NOT NULL,
                        reference_type TEXT,
                        reference_id BIGINT,
                        description TEXT,
                        created_at TIMESTAMPTZ DEFAULT NOW()
                    )
                """)

                cur.execute("""
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_wallet_add_money_once
                    ON wallet_transactions(reference_type, reference_id)
                    WHERE reference_type = 'add_money'
                """)

                cur.execute("""
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_wallet_order_debit_once
                    ON wallet_transactions(reference_type, reference_id)
                    WHERE reference_type = 'order_debit'
                """)

                cur.execute("""
                    CREATE UNIQUE INDEX IF NOT EXISTS idx_wallet_order_refund_once
                    ON wallet_transactions(reference_type, reference_id)
                    WHERE reference_type = 'order_refund'
                """)

                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_member_sessions_token
                    ON member_sessions(token_hash)
                """)

                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_admin_sessions_token
                    ON admin_sessions(token_hash)
                """)

                cur.execute("""
                    CREATE TABLE IF NOT EXISTS payment_settings (
                        method TEXT PRIMARY KEY,
                        number TEXT NOT NULL DEFAULT '',
                        updated_at TIMESTAMPTZ DEFAULT NOW(),
                        CONSTRAINT payment_settings_method_valid
                            CHECK (method IN ('bkash', 'nagad', 'rocket'))
                    )
                """)

                # Order System
                cur.execute("""
                    CREATE TABLE IF NOT EXISTS orders (
                        id BIGSERIAL PRIMARY KEY,
                        member_id BIGINT NOT NULL
                            REFERENCES members(id) ON DELETE CASCADE,
                        game TEXT NOT NULL,
                        package_name TEXT NOT NULL,
                        player_id TEXT NOT NULL DEFAULT '',
                        amount NUMERIC(12,2) NOT NULL,
                        payment_method TEXT NOT NULL,
                        instant_method TEXT,
                        transaction_id TEXT,
                        status TEXT NOT NULL DEFAULT 'pending',
                        reviewed_by TEXT,
                        reviewed_at TIMESTAMPTZ,
                        rejection_reason TEXT,
                        created_at TIMESTAMPTZ DEFAULT NOW(),
                        CONSTRAINT order_amount_positive CHECK (amount > 0),
                        CONSTRAINT order_payment_method_valid
                            CHECK (payment_method IN ('wallet', 'instant')),
                        CONSTRAINT order_status_valid
                            CHECK (status IN ('pending', 'approved', 'rejected')),
                        CONSTRAINT order_instant_method_valid
                            CHECK (
                                instant_method IS NULL OR
                                instant_method IN ('bkash', 'nagad', 'rocket')
                            )
                    )
                """)

                cur.execute("""
                    CREATE UNIQUE INDEX IF NOT EXISTS
                    idx_orders_unique_instant_transaction
                    ON orders(instant_method, LOWER(BTRIM(transaction_id)))
                    WHERE payment_method = 'instant'
                      AND transaction_id IS NOT NULL
                      AND BTRIM(transaction_id) <> ''
                """)

                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_orders_member
                    ON orders(member_id, id DESC)
                """)

                cur.execute("""
                    CREATE INDEX IF NOT EXISTS idx_orders_status
                    ON orders(status, id DESC)
                """)

        _schema_ready = True


@app.before_request
def prepare_database():
    if request.path.startswith("/api/") and request.path != "/api/health":
        create_tables()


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
                SELECT m.id, m.member_id, m.name, m.username, m.status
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
                VALUES (%s, %s, NOW() + INTERVAL '365 days')
            """, (member_id, hash_token(token)))

    return token


def create_admin_session():
    token = secrets.token_urlsafe(48)

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO admin_sessions (token_hash, expires_at)
                VALUES (%s, NOW() + INTERVAL '12 hours')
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


def payment_number(method):
    env_names = {
        "bkash": "BKASH_NUMBER",
        "nagad": "NAGAD_NUMBER",
        "rocket": "ROCKET_NUMBER"
    }

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT number FROM payment_settings WHERE method = %s
            """, (method,))
            setting = cur.fetchone()

    if setting is not None:
        return str(setting["number"] or "").strip()

    return os.environ.get(env_names.get(method, ""), "").strip()


def request_json():
    return request.get_json(silent=True) or {}


def money_request_dict(row):
    return {
        "id": row["id"],
        "member_id": row.get("member_id"),
        "name": row.get("name"),
        "username": row.get("username"),
        "amount": float(row["amount"]),
        "method": row["method"],
        "transaction_id": row["transaction_id"],
        "status": row["status"],
        "reviewed_by": row.get("reviewed_by"),
        "reviewed_at": row.get("reviewed_at"),
        "rejection_reason": row.get("rejection_reason"),
        "created_at": row["created_at"]
    }


def order_dict(row):
    return {
        "id": row["id"],
        "member_id": row.get("member_id"),
        "name": row.get("name"),
        "username": row.get("username"),
        "game": row["game"],
        "package_name": row["package_name"],
        "player_id": row["player_id"],
        "amount": float(row["amount"]),
        "payment_method": row["payment_method"],
        "instant_method": row["instant_method"],
        "transaction_id": row["transaction_id"],
        "status": row["status"],
        "reviewed_by": row["reviewed_by"],
        "reviewed_at": row["reviewed_at"],
        "rejection_reason": row["rejection_reason"],
        "created_at": row["created_at"]
    }


# =========================
# WEBSITE PAGES
# =========================

@app.get("/")
def home():
    return send_from_directory(BASE_DIR, "index.html")


@app.get("/admin.html")
def admin_page():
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
    data = request_json()
    name = str(data.get("name", "")).strip()
    username = str(data.get("username", "")).strip().lower()
    password = str(data.get("password", ""))

    if not name or not username or not password:
        return jsonify({"error": "All fields are required"}), 400

    if len(name) > 100:
        return jsonify({"error": "Name is too long"}), 400

    if len(username) < 3 or len(username) > 30:
        return jsonify({"error": "Username must be 3-30 characters"}), 400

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
                    INSERT INTO members (name, username, password_hash)
                    VALUES (%s, %s, %s)
                    RETURNING id
                """, (
                    name,
                    username,
                    generate_password_hash(password)
                ))

                member_id = cur.fetchone()["id"]
                public_id = f"NXS-{10000 + member_id}"

                cur.execute("""
                    UPDATE members SET member_id = %s WHERE id = %s
                """, (public_id, member_id))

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
    data = request_json()
    username = str(data.get("username", "")).strip().lower()
    password = str(data.get("password", ""))

    if not username or not password:
        return jsonify({"error": "Username and password required"}), 400

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, member_id, password_hash, status
                FROM members WHERE username = %s
            """, (username,))
            member = cur.fetchone()

    if not member or not check_password_hash(
        member["password_hash"], password
    ):
        return jsonify({"error": "Invalid username or password"}), 401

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
                    DELETE FROM member_sessions WHERE token_hash = %s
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
                SELECT balance FROM wallets WHERE member_id = %s
            """, (g.member["id"],))
            wallet = cur.fetchone()

    return jsonify({
        "success": True,
        "member": g.member,
        "balance": float(wallet["balance"]) if wallet else 0
    })


# =========================
# PAYMENT METHODS
# =========================

@app.get("/api/payment-methods")
def get_payment_methods():
    methods = []

    for method in PAYMENT_METHODS:
        number = payment_number(method)
        methods.append({
            "method": method,
            "name": method.capitalize(),
            "number": number,
            "available": bool(number)
        })

    return jsonify({"success": True, "methods": methods})


# =========================
# ADMIN PAYMENT SETTINGS
# =========================

@app.get("/api/admin/payment-settings")
@admin_required
def admin_get_payment_settings():
    settings = {}

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT method, number FROM payment_settings")
            rows = cur.fetchall()

    for method in PAYMENT_METHODS:
        settings[method] = ""

    for row in rows:
        settings[row["method"]] = row["number"]

    env_names = {
        "bkash": "BKASH_NUMBER",
        "nagad": "NAGAD_NUMBER",
        "rocket": "ROCKET_NUMBER"
    }

    for method in PAYMENT_METHODS:
        if not any(row["method"] == method for row in rows):
            settings[method] = os.environ.get(
                env_names[method], ""
            ).strip()

    return jsonify({"success": True, "methods": settings})


@app.post("/api/admin/payment-settings")
@admin_required
def admin_save_payment_settings():
    data = request_json()
    methods_data = data.get("methods")

    if not isinstance(methods_data, dict):
        return jsonify({"error": "Payment settings data is required"}), 400

    cleaned = {}

    for method in PAYMENT_METHODS:
        number = str(methods_data.get(method, "")).strip()

        if number and (
            len(number) != 11
            or not number.isdigit()
            or not number.startswith("01")
        ):
            return jsonify({
                "error": (
                    method.capitalize()
                    + " নম্বর সঠিক নয়। ১১ ডিজিটের বাংলাদেশি মোবাইল নম্বর দিন।"
                )
            }), 400

        cleaned[method] = number

    try:
        with database() as conn:
            with conn.cursor() as cur:
                for method, number in cleaned.items():
                    cur.execute("""
                        INSERT INTO payment_settings
                            (method, number, updated_at)
                        VALUES (%s, %s, NOW())
                        ON CONFLICT (method)
                        DO UPDATE SET
                            number = EXCLUDED.number,
                            updated_at = NOW()
                    """, (method, number))

        return jsonify({
            "success": True,
            "message": "Payment settings saved successfully",
            "methods": cleaned
        })
    except Exception:
        app.logger.exception("Payment settings save failed")
        return jsonify({"error": "Payment settings could not be saved"}), 500


# =========================
# MEMBER ADD MONEY REQUEST
# =========================

@app.post("/api/add-money/request")
@member_required
def create_add_money_request():
    data = request_json()
    method = str(data.get("method", "")).strip().lower()
    transaction_id = str(data.get("transaction_id", "")).strip()

    if method not in PAYMENT_METHODS:
        return jsonify({"error": "Invalid payment method"}), 400

    if not payment_number(method):
        return jsonify({
            "error": "This payment method is not configured yet"
        }), 400

    try:
        amount = Decimal(str(data.get("amount", "")))
    except (InvalidOperation, TypeError, ValueError):
        return jsonify({"error": "Invalid amount"}), 400

    if not amount.is_finite():
        return jsonify({"error": "Invalid amount"}), 400

    if amount < MIN_ADD_MONEY_AMOUNT:
        return jsonify({
            "error": "রিকোয়েস্ট দেওয়া যাবে না। সর্বনিম্ন Add Money ২০০ টাকা।"
        }), 400

    if amount > MAX_ADD_MONEY_AMOUNT:
        return jsonify({"error": "সর্বোচ্চ Add Money ১০০০০০ টাকা।"}), 400

    if amount.quantize(Decimal("0.01")) != amount:
        return jsonify({
            "error": "Amount can have at most 2 decimal places"
        }), 400

    if len(transaction_id) < 4 or len(transaction_id) > 100:
        return jsonify({
            "error": "Transaction ID must be 4-100 characters"
        }), 400

    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO add_money_requests
                    (member_id, amount, method, transaction_id)
                    VALUES (%s, %s, %s, %s)
                    RETURNING id, amount, method, transaction_id,
                              status, created_at
                """, (
                    g.member["id"], amount, method, transaction_id
                ))
                saved = cur.fetchone()

        return jsonify({
            "success": True,
            "message": "Add Money request submitted. Waiting for admin verification.",
            "request": money_request_dict(saved)
        }), 201

    except psycopg.errors.UniqueViolation:
        return jsonify({
            "error": "This Transaction ID has already been submitted for this payment method"
        }), 409
    except Exception:
        app.logger.exception("Add Money request failed")
        return jsonify({"error": "Could not submit request"}), 500


# =========================
# MEMBER ADD MONEY HISTORY
# =========================

@app.get("/api/add-money/requests")
@member_required
def member_add_money_history():
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, amount, method, transaction_id, status,
                       reviewed_at, rejection_reason, created_at
                FROM add_money_requests
                WHERE member_id = %s
                ORDER BY id DESC
                LIMIT 100
            """, (g.member["id"],))
            rows = cur.fetchall()

    return jsonify({
        "success": True,
        "requests": [money_request_dict(row) for row in rows]
    })


# =========================
# MEMBER CREATE ORDER
# =========================

@app.post("/api/orders")
@member_required
def create_order():
    data = request_json()

    game = str(data.get("game", "")).strip()
    package_name = str(data.get("package_name", "")).strip()
    player_id = str(data.get("player_id", "")).strip()
    payment_method = str(data.get("payment_method", "")).strip().lower()

    # Validate package and price using server catalog.
    game_packages = PACKAGE_CATALOG.get(game)
    if not game_packages or package_name not in game_packages:
        return jsonify({"error": "Invalid game or package"}), 400

    amount = Decimal(game_packages[package_name])

    if len(player_id) > 120:
        return jsonify({"error": "Player ID is too long"}), 400

    instant_method = None
    transaction_id = None

    if payment_method == "instant":
        instant_method = str(
            data.get("instant_method", "")
        ).strip().lower()

        transaction_id = str(
            data.get("transaction_id", "")
        ).strip()

        if instant_method not in PAYMENT_METHODS:
            return jsonify({"error": "Select a valid payment method"}), 400

        if not payment_number(instant_method):
            return jsonify({
                "error": "This payment method is not configured yet"
            }), 400

        if len(transaction_id) < 4 or len(transaction_id) > 100:
            return jsonify({
                "error": "Transaction ID must be 4-100 characters"
            }), 400

    elif payment_method != "wallet":
        return jsonify({"error": "Invalid payment method"}), 400

    try:
        with database() as conn:
            with conn.cursor() as cur:

                if payment_method == "wallet":
                    cur.execute("""
                        INSERT INTO wallets (member_id, balance)
                        VALUES (%s, 0)
                        ON CONFLICT (member_id) DO NOTHING
                    """, (g.member["id"],))

                    cur.execute("""
                        SELECT balance
                        FROM wallets
                        WHERE member_id = %s
                        FOR UPDATE
                    """, (g.member["id"],))
                    wallet = cur.fetchone()

                    if wallet["balance"] < amount:
                        return jsonify({
                            "error": "Insufficient wallet balance",
                            "required": float(amount),
                            "balance": float(wallet["balance"])
                        }), 400

                    new_balance = wallet["balance"] - amount

                    cur.execute("""
                        UPDATE wallets
                        SET balance = %s
                        WHERE member_id = %s
                    """, (new_balance, g.member["id"]))

                    cur.execute("""
                        INSERT INTO orders (
                            member_id, game, package_name, player_id,
                            amount, payment_method
                        )
                        VALUES (%s, %s, %s, %s, %s, 'wallet')
                        RETURNING *
                    """, (
                        g.member["id"], game, package_name,
                        player_id, amount
                    ))
                    order = cur.fetchone()

                    cur.execute("""
                        INSERT INTO wallet_transactions (
                            member_id, transaction_type, amount,
                            balance_after, reference_type, reference_id,
                            description
                        )
                        VALUES (
                            %s, 'debit', %s, %s, 'order_debit', %s, %s
                        )
                    """, (
                        g.member["id"], amount, new_balance,
                        order["id"],
                        f"Order #{order['id']} - {game} / {package_name}"
                    ))

                else:
                    cur.execute("""
                        INSERT INTO orders (
                            member_id, game, package_name, player_id,
                            amount, payment_method, instant_method,
                            transaction_id
                        )
                        VALUES (%s, %s, %s, %s, %s, 'instant', %s, %s)
                        RETURNING *
                    """, (
                        g.member["id"], game, package_name,
                        player_id, amount, instant_method, transaction_id
                    ))
                    order = cur.fetchone()

        return jsonify({
            "success": True,
            "message": "Order submitted successfully",
            "order": order_dict(order),
            "new_balance": (
                float(new_balance) if payment_method == "wallet" else None
            )
        }), 201

    except psycopg.errors.UniqueViolation:
        return jsonify({
            "error": "This Transaction ID has already been submitted"
        }), 409
    except Exception:
        app.logger.exception("Order creation failed")
        return jsonify({"error": "Could not submit order"}), 500


# =========================
# MEMBER ORDER HISTORY
# =========================

@app.get("/api/orders")
@member_required
def member_orders():
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT
                    id, game, package_name, player_id, amount,
                    payment_method, instant_method, transaction_id,
                    status, reviewed_by, reviewed_at,
                    rejection_reason, created_at
                FROM orders
                WHERE member_id = %s
                ORDER BY id DESC
                LIMIT 200
            """, (g.member["id"],))
            rows = cur.fetchall()

    return jsonify({
        "success": True,
        "orders": [order_dict(row) for row in rows]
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

    data = request_json()
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))

    if not (
        hmac.compare_digest(username, admin_username)
        and hmac.compare_digest(password, admin_password)
    ):
        return jsonify({"error": "Invalid admin credentials"}), 401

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
                DELETE FROM admin_sessions WHERE token_hash = %s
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
            cur.execute("SELECT COUNT(*) AS total FROM members")
            total = cur.fetchone()["total"]

            cur.execute("""
                SELECT COUNT(*) AS total FROM members
                WHERE status = 'active'
            """)
            active = cur.fetchone()["total"]

            cur.execute("""
                SELECT COUNT(*) AS total FROM members
                WHERE status = 'banned'
            """)
            banned = cur.fetchone()["total"]

            cur.execute("""
                SELECT COALESCE(SUM(balance), 0) AS total FROM wallets
            """)
            balance = cur.fetchone()["total"]

            cur.execute("""
                SELECT COUNT(*) AS total FROM add_money_requests
                WHERE status = 'pending'
            """)
            pending_add_money = cur.fetchone()["total"]

            cur.execute("""
                SELECT COUNT(*) AS total FROM orders
                WHERE status = 'pending'
            """)
            pending_orders = cur.fetchone()["total"]

    return jsonify({
        "success": True,
        "members": total,
        "active_members": active,
        "banned_members": banned,
        "total_wallet_balance": float(balance),
        "pending_add_money": pending_add_money,
        "pending_orders": pending_orders
    })


# =========================
# ADMIN ORDER LIST
# =========================

@app.get("/api/admin/orders")
@admin_required
def admin_orders():
    status = request.args.get("status", "pending").strip().lower()

    if status not in ("pending", "approved", "rejected", "all"):
        return jsonify({"error": "Invalid status filter"}), 400

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT
                    o.id,
                    o.member_id,
                    m.member_id AS public_member_id,
                    m.name,
                    m.username,
                    o.game,
                    o.package_name,
                    o.player_id,
                    o.amount,
                    o.payment_method,
                    o.instant_method,
                    o.transaction_id,
                    o.status,
                    o.reviewed_by,
                    o.reviewed_at,
                    o.rejection_reason,
                    o.created_at
                FROM orders o
                JOIN members m ON m.id = o.member_id
                WHERE (%s = 'all' OR o.status = %s)
                ORDER BY
                    CASE WHEN o.status = 'pending' THEN 0 ELSE 1 END,
                    o.id DESC
                LIMIT 500
            """, (status, status))
            rows = cur.fetchall()

    result = []
    for row in rows:
        item = order_dict(row)
        item["member_id"] = row["public_member_id"]
        result.append(item)

    return jsonify({"success": True, "orders": result})


# =========================
# ADMIN APPROVE ORDER
# =========================

@app.post("/api/admin/orders/<int:order_id>/approve")
@admin_required
def approve_order(order_id):
    admin_username = os.environ.get("ADMIN_USERNAME", "admin")

    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT *
                    FROM orders
                    WHERE id = %s
                    FOR UPDATE
                """, (order_id,))
                order = cur.fetchone()

                if not order:
                    return jsonify({"error": "Order not found"}), 404

                if order["status"] != "pending":
                    return jsonify({
                        "error": "This order has already been reviewed"
                    }), 409

                cur.execute("""
                    UPDATE orders
                    SET status = 'approved',
                        reviewed_by = %s,
                        reviewed_at = NOW(),
                        rejection_reason = NULL
                    WHERE id = %s AND status = 'pending'
                """, (admin_username, order_id))

                if cur.rowcount != 1:
                    raise RuntimeError("Order approval state changed")

        return jsonify({
            "success": True,
            "message": "Order approved successfully",
            "order_id": order_id
        })

    except Exception:
        app.logger.exception("Order approval failed")
        return jsonify({"error": "Order approval failed"}), 500


# =========================
# ADMIN REJECT ORDER
# =========================

@app.post("/api/admin/orders/<int:order_id>/reject")
@admin_required
def reject_order(order_id):
    admin_username = os.environ.get("ADMIN_USERNAME", "admin")
    data = request_json()
    reason = str(data.get("reason", "")).strip()[:250]

    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT *
                    FROM orders
                    WHERE id = %s
                    FOR UPDATE
                """, (order_id,))
                order = cur.fetchone()

                if not order:
                    return jsonify({"error": "Order not found"}), 404

                if order["status"] != "pending":
                    return jsonify({
                        "error": "This order has already been reviewed"
                    }), 409

                refunded_amount = Decimal("0.00")
                new_balance = None

                # Refund only Wallet Pay orders.
                # Instant payment orders never change wallet balance.
                if order["payment_method"] == "wallet":
                    cur.execute("""
                        INSERT INTO wallets (member_id, balance)
                        VALUES (%s, 0)
                        ON CONFLICT (member_id) DO NOTHING
                    """, (order["member_id"],))

                    cur.execute("""
                        SELECT balance
                        FROM wallets
                        WHERE member_id = %s
                        FOR UPDATE
                    """, (order["member_id"],))
                    wallet = cur.fetchone()

                    new_balance = wallet["balance"] + order["amount"]

                    cur.execute("""
                        UPDATE wallets
                        SET balance = %s
                        WHERE member_id = %s
                    """, (new_balance, order["member_id"]))

                    cur.execute("""
                        INSERT INTO wallet_transactions (
                            member_id, transaction_type, amount,
                            balance_after, reference_type, reference_id,
                            description
                        )
                        VALUES (
                            %s, 'credit', %s, %s, 'order_refund', %s, %s
                        )
                    """, (
                        order["member_id"],
                        order["amount"],
                        new_balance,
                        order_id,
                        f"Refund for rejected order #{order_id}"
                    ))

                    refunded_amount = order["amount"]

                cur.execute("""
                    UPDATE orders
                    SET status = 'rejected',
                        reviewed_by = %s,
                        reviewed_at = NOW(),
                        rejection_reason = %s
                    WHERE id = %s AND status = 'pending'
                """, (
                    admin_username,
                    reason or None,
                    order_id
                ))

                if cur.rowcount != 1:
                    raise RuntimeError("Order rejection state changed")

        return jsonify({
            "success": True,
            "message": "Order rejected successfully",
            "order_id": order_id,
            "refunded_amount": float(refunded_amount),
            "new_balance": float(new_balance) if new_balance is not None else None
        })

    except psycopg.errors.UniqueViolation:
        app.logger.exception("Duplicate order refund prevented")
        return jsonify({
            "error": "This order has already been refunded"
        }), 409
    except Exception:
        app.logger.exception("Order rejection failed")
        return jsonify({"error": "Order rejection failed"}), 500


# =========================
# ADMIN ADD MONEY REQUEST LIST
# =========================

@app.get("/api/admin/add-money")
@admin_required
def admin_add_money_list():
    status = request.args.get("status", "pending").strip().lower()

    if status not in ("pending", "approved", "rejected", "all"):
        return jsonify({"error": "Invalid status filter"}), 400

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT
                    r.id, r.member_id,
                    m.member_id AS public_member_id,
                    m.name, m.username,
                    r.amount, r.method, r.transaction_id,
                    r.status, r.reviewed_by, r.reviewed_at,
                    r.rejection_reason, r.created_at
                FROM add_money_requests r
                JOIN members m ON m.id = r.member_id
                WHERE (%s = 'all' OR r.status = %s)
                ORDER BY
                    CASE WHEN r.status = 'pending' THEN 0 ELSE 1 END,
                    r.id DESC
                LIMIT 500
            """, (status, status))
            rows = cur.fetchall()

    requests_list = []
    for row in rows:
        item = money_request_dict(row)
        item["member_id"] = row["public_member_id"]
        requests_list.append(item)

    return jsonify({"success": True, "requests": requests_list})


# =========================
# ADMIN APPROVE ADD MONEY
# =========================

@app.post("/api/admin/add-money/<int:request_id>/approve")
@admin_required
def approve_add_money(request_id):
    admin_username = os.environ.get("ADMIN_USERNAME", "admin")

    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    SELECT *
                    FROM add_money_requests
                    WHERE id = %s
                    FOR UPDATE
                """, (request_id,))
                money_request = cur.fetchone()

                if not money_request:
                    return jsonify({"error": "Add Money request not found"}), 404

                if money_request["status"] != "pending":
                    return jsonify({
                        "error": "This request has already been reviewed"
                    }), 409

                cur.execute("""
                    INSERT INTO wallets (member_id, balance)
                    VALUES (%s, 0)
                    ON CONFLICT (member_id) DO NOTHING
                """, (money_request["member_id"],))

                cur.execute("""
                    SELECT balance FROM wallets
                    WHERE member_id = %s
                    FOR UPDATE
                """, (money_request["member_id"],))
                wallet = cur.fetchone()

                new_balance = wallet["balance"] + money_request["amount"]

                cur.execute("""
                    UPDATE wallets SET balance = %s
                    WHERE member_id = %s
                """, (new_balance, money_request["member_id"]))

                cur.execute("""
                    INSERT INTO wallet_transactions (
                        member_id, transaction_type, amount,
                        balance_after, reference_type, reference_id,
                        description
                    )
                    VALUES (%s, 'credit', %s, %s, 'add_money', %s, %s)
                """, (
                    money_request["member_id"],
                    money_request["amount"],
                    new_balance,
                    request_id,
                    f"Add Money approved via {money_request['method']}"
                ))

                cur.execute("""
                    UPDATE add_money_requests
                    SET status = 'approved',
                        reviewed_by = %s,
                        reviewed_at = NOW()
                    WHERE id = %s AND status = 'pending'
                """, (admin_username, request_id))

                if cur.rowcount != 1:
                    raise RuntimeError("Request approval state changed")

        return jsonify({
            "success": True,
            "message": "Request approved and wallet credited",
            "request_id": request_id,
            "credited_amount": float(money_request["amount"]),
            "new_balance": float(new_balance)
        })

    except psycopg.errors.UniqueViolation:
        app.logger.exception("Duplicate wallet credit prevented")
        return jsonify({
            "error": "This request has already been credited"
        }), 409
    except Exception:
        app.logger.exception("Add Money approval failed")
        return jsonify({"error": "Approval failed"}), 500


# =========================
# ADMIN REJECT ADD MONEY
# =========================

@app.post("/api/admin/add-money/<int:request_id>/reject")
@admin_required
def reject_add_money(request_id):
    admin_username = os.environ.get("ADMIN_USERNAME", "admin")
    data = request_json()
    reason = str(data.get("reason", "")).strip()[:250]

    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, status
                FROM add_money_requests
                WHERE id = %s
                FOR UPDATE
            """, (request_id,))
            money_request = cur.fetchone()

            if not money_request:
                return jsonify({"error": "Add Money request not found"}), 404

            if money_request["status"] != "pending":
                return jsonify({
                    "error": "This request has already been reviewed"
                }), 409

            cur.execute("""
                UPDATE add_money_requests
                SET status = 'rejected',
                    reviewed_by = %s,
                    reviewed_at = NOW(),
                    rejection_reason = %s
                WHERE id = %s AND status = 'pending'
            """, (admin_username, reason or None, request_id))

            if cur.rowcount != 1:
                return jsonify({
                    "error": "Request status changed. Refresh and try again."
                }), 409

    return jsonify({
        "success": True,
        "message": "Add Money request rejected"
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
                    m.member_id, m.name, m.username,
                    m.status, m.created_at,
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

    return jsonify({"success": True, "members": members})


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
                SELECT id, status FROM members
                WHERE member_id = %s
                FOR UPDATE
            """, (member_id,))
            member = cur.fetchone()

            if not member:
                return jsonify({"error": "Member not found"}), 404

            if member["status"] == "banned":
                return jsonify({"error": "Member is already banned"}), 400

            cur.execute("""
                UPDATE members SET status = 'banned' WHERE id = %s
            """, (member["id"],))

            cur.execute("""
                DELETE FROM member_sessions WHERE member_id = %s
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
                SELECT id, status FROM members
                WHERE member_id = %s
                FOR UPDATE
            """, (member_id,))
            member = cur.fetchone()

            if not member:
                return jsonify({"error": "Member not found"}), 404

            if member["status"] == "active":
                return jsonify({"error": "Member is already active"}), 400

            cur.execute("""
                UPDATE members SET status = 'active' WHERE id = %s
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
                SELECT l.action, l.admin_username, l.created_at
                FROM member_status_logs l
                JOIN members m ON m.id = l.member_id
                WHERE m.member_id = %s
                ORDER BY l.id DESC
            """, (member_id,))
            history = cur.fetchall()

    return jsonify({"success": True, "history": history})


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
