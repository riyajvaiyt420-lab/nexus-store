import os, hashlib, secrets, hmac, threading
import json
import urllib.request
import urllib.parse
import urllib.error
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
PAYMENT_METHODS = ("bkash", "nagad", "rocket")
MIN_ADD_MONEY_AMOUNT = Decimal("200.00")
MAX_ADD_MONEY_AMOUNT = Decimal("100000.00")

# Server-side package catalog. Frontend price is never trusted.
PACKAGE_CATALOG = {
    "Free Fire": {"25 Diamond":"21","50 Diamond":"35","100 Diamond":"70","115 Diamond":"77","240 Diamond":"152","355 Diamond":"228","480 Diamond":"303","505 Diamond":"324","610 Diamond":"384","850 Diamond":"526","1090 Diamond":"687","1240 Diamond":"754","1850 Diamond":"1132","2530 Diamond":"1511","5060 Diamond":"3026","10120 Diamond":"6052","Weekly Lite":"35","Weekly Membership":"140","Monthly Membership":"740"},
    "PUBG Mobile": {"60 UC":"119","325 UC":"594","660 UC":"1187","1800 UC":"2963","3850 UC":"5900","8100 UC":"11910"},
    "Blood Strike": {"51 Gold":"52","105 Gold":"100","320 Gold":"289","540 Gold":"479","1100 Gold":"958","2260 Gold":"1928","5800 Gold":"5273","Strike Pass Elite":"423","Strike Pass Premium":"949"},
    "NEW STATE Mobile": {"300 NC":"132","1580 NC":"657","3850 NC":"1576","10230 NC":"4072","16800 NC":"6566","35000 NC":"13132"},
    # ScarFall 2.0 price list dile ekhane package add korte hobe, jemon: "100 Diamond": "80"
    "ScarFall 2.0": {},
    "Farlight 84": {"30 Diamond":"39","50 Diamond":"65","100 Diamond":"123","165 Diamond":"190","220 Diamond":"254","330 Diamond":"365","880 Diamond":"970","2240 Diamond":"2513","4700 Diamond":"5033"},
    "Ludo King": {"60 Gems":"127","32.5K Coins":"159","130K Coins":"284","100K Coins + 250 Gems":"366"},
    "CapCut Premium": {"CapCut Pro 1 Month (US Official)":"1640","CapCut Pro 1 Month (Shared)":"569"},
    "WhatsApp Premium": {"Personal Plus - 1 Month":"347","Personal Plus - 3 Months":"1041","Personal Plus - 6 Months":"2082","Personal Plus - 12 Months":"4164","Business Standard - 1 Month":"1737","Business Plus - 1 Month":"5794","Business Premium - 1 Month":"17384","Business Max - 1 Month":"57949"},
}

_schema_ready = False
_schema_lock = threading.Lock()

@contextmanager
def database():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not configured")
    with psycopg.connect(DATABASE_URL, connect_timeout=10, row_factory=dict_row) as conn:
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
                cur.execute("""CREATE TABLE IF NOT EXISTS members (
                    id BIGSERIAL PRIMARY KEY, member_id TEXT UNIQUE,
                    name TEXT NOT NULL, username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TIMESTAMPTZ DEFAULT NOW())""")
                cur.execute("ALTER TABLE members ADD COLUMN IF NOT EXISTS email TEXT")
                cur.execute("ALTER TABLE members ADD COLUMN IF NOT EXISTS google_sub TEXT")
                cur.execute("ALTER TABLE members ADD COLUMN IF NOT EXISTS photo TEXT")
                cur.execute("""CREATE TABLE IF NOT EXISTS wallets (
                    member_id BIGINT PRIMARY KEY REFERENCES members(id) ON DELETE CASCADE,
                    balance NUMERIC(12,2) NOT NULL DEFAULT 0)""")
                cur.execute("""CREATE TABLE IF NOT EXISTS member_sessions (
                    id BIGSERIAL PRIMARY KEY,
                    member_id BIGINT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
                    token_hash TEXT UNIQUE NOT NULL, expires_at TIMESTAMPTZ NOT NULL,
                    created_at TIMESTAMPTZ DEFAULT NOW())""")
                cur.execute("""CREATE TABLE IF NOT EXISTS admin_sessions (
                    id BIGSERIAL PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL,
                    expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW())""")
                cur.execute("""CREATE TABLE IF NOT EXISTS member_status_logs (
                    id BIGSERIAL PRIMARY KEY,
                    member_id BIGINT NOT NULL REFERENCES members(id),
                    action TEXT NOT NULL, admin_username TEXT NOT NULL,
                    created_at TIMESTAMPTZ DEFAULT NOW())""")
                cur.execute("""CREATE TABLE IF NOT EXISTS add_money_requests (
                    id BIGSERIAL PRIMARY KEY,
                    member_id BIGINT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
                    amount NUMERIC(12,2) NOT NULL, method TEXT NOT NULL,
                    transaction_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
                    reviewed_by TEXT, reviewed_at TIMESTAMPTZ, rejection_reason TEXT,
                    created_at TIMESTAMPTZ DEFAULT NOW(),
                    CHECK (amount > 0),
                    CHECK (method IN ('bkash','nagad','rocket')),
                    CHECK (status IN ('pending','approved','rejected')))""")
                cur.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_add_money_unique_transaction
                    ON add_money_requests(method, LOWER(BTRIM(transaction_id)))""")
                cur.execute("""CREATE TABLE IF NOT EXISTS wallet_transactions (
                    id BIGSERIAL PRIMARY KEY,
                    member_id BIGINT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
                    transaction_type TEXT NOT NULL, amount NUMERIC(12,2) NOT NULL,
                    balance_after NUMERIC(12,2) NOT NULL, reference_type TEXT,
                    reference_id BIGINT, description TEXT,
                    created_at TIMESTAMPTZ DEFAULT NOW())""")
                for name, ref in [("idx_wallet_add_money_once","add_money"),
                                  ("idx_wallet_order_debit_once","order_debit"),
                                  ("idx_wallet_order_refund_once","order_refund")]:
                    cur.execute(f"""CREATE UNIQUE INDEX IF NOT EXISTS {name}
                        ON wallet_transactions(reference_type, reference_id)
                        WHERE reference_type = '{ref}'""")
                cur.execute("""CREATE TABLE IF NOT EXISTS payment_settings (
                    method TEXT PRIMARY KEY, number TEXT NOT NULL DEFAULT '',
                    updated_at TIMESTAMPTZ DEFAULT NOW(),
                    CHECK (method IN ('bkash','nagad','rocket')))""")
                cur.execute("""CREATE TABLE IF NOT EXISTS orders (
                    id BIGSERIAL PRIMARY KEY,
                    member_id BIGINT NOT NULL REFERENCES members(id) ON DELETE CASCADE,
                    game TEXT NOT NULL, package_name TEXT NOT NULL,
                    player_id TEXT NOT NULL DEFAULT '', amount NUMERIC(12,2) NOT NULL,
                    payment_method TEXT NOT NULL, instant_method TEXT, transaction_id TEXT,
                    status TEXT NOT NULL DEFAULT 'pending', reviewed_by TEXT,
                    reviewed_at TIMESTAMPTZ, rejection_reason TEXT,
                    created_at TIMESTAMPTZ DEFAULT NOW(),
                    CHECK (amount > 0),
                    CHECK (payment_method IN ('wallet','instant')),
                    CHECK (status IN ('pending','approved','rejected')),
                    CHECK (instant_method IS NULL OR instant_method IN ('bkash','nagad','rocket')))""")
                cur.execute("ALTER TABLE orders ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ")
                cur.execute("""CREATE TABLE IF NOT EXISTS custom_games(
                    id BIGSERIAL PRIMARY KEY,name TEXT UNIQUE NOT NULL,logo TEXT DEFAULT '',
                    player_label TEXT DEFAULT 'Player ID *',active BOOLEAN DEFAULT TRUE,
                    created_at TIMESTAMPTZ DEFAULT NOW())""")
                cur.execute("""CREATE TABLE IF NOT EXISTS custom_packages(
                    id BIGSERIAL PRIMARY KEY,game_name TEXT NOT NULL,package_name TEXT NOT NULL,
                    price NUMERIC(12,2) NOT NULL,sort_order INT DEFAULT 0,
                    UNIQUE(game_name,package_name))""")
                cur.execute("""CREATE TABLE IF NOT EXISTS notices(
                    id BIGSERIAL PRIMARY KEY,title TEXT NOT NULL,body TEXT DEFAULT '',
                    active BOOLEAN DEFAULT TRUE,created_at TIMESTAMPTZ DEFAULT NOW())""")
                cur.execute("""CREATE TABLE IF NOT EXISTS package_stock(
                    game_name TEXT NOT NULL,package_name TEXT NOT NULL,
                    stock_out BOOLEAN DEFAULT FALSE,PRIMARY KEY(game_name,package_name))""")
                cur.execute("ALTER TABLE notices ADD COLUMN IF NOT EXISTS thumbnail TEXT DEFAULT ''")
                cur.execute("ALTER TABLE custom_games ADD COLUMN IF NOT EXISTS need_id BOOLEAN DEFAULT TRUE")
                cur.execute("ALTER TABLE custom_games ADD COLUMN IF NOT EXISTS need_password BOOLEAN DEFAULT FALSE")
                cur.execute("ALTER TABLE custom_games ADD COLUMN IF NOT EXISTS need_whatsapp BOOLEAN DEFAULT FALSE")
                cur.execute("ALTER TABLE custom_games ADD COLUMN IF NOT EXISTS packages_edited BOOLEAN DEFAULT FALSE")
                cur.execute("ALTER TABLE custom_games ADD COLUMN IF NOT EXISTS need_video BOOLEAN DEFAULT FALSE")
                cur.execute("CREATE TABLE IF NOT EXISTS social_links(name TEXT PRIMARY KEY,url TEXT DEFAULT '')")
                cur.execute("CREATE TABLE IF NOT EXISTS banner_thumbnails(id BIGSERIAL PRIMARY KEY,image TEXT NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW())")
                cur.execute("""CREATE TABLE IF NOT EXISTS notifications(
                    id BIGSERIAL PRIMARY KEY,title TEXT NOT NULL,body TEXT DEFAULT '',
                    created_at TIMESTAMPTZ DEFAULT NOW())""")
                cur.execute("""CREATE TABLE IF NOT EXISTS notification_reads(
                    member_pk BIGINT PRIMARY KEY,last_id BIGINT DEFAULT 0)""")
                cur.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_unique_instant_transaction
                    ON orders(instant_method, LOWER(BTRIM(transaction_id)))
                    WHERE payment_method='instant' AND transaction_id IS NOT NULL
                    AND BTRIM(transaction_id) <> ''""")
        _schema_ready = True

@app.before_request
def prepare_database():
    if request.path.startswith("/api/") and request.path != "/api/health":
        create_tables()

@app.before_request
def check_request_origin():
    if request.method in ("POST","PUT","PATCH","DELETE") and request.path.startswith("/api/"):
        origin = request.headers.get("Origin")
        if origin:
            expected = request.scheme + "://" + request.host
            if origin.rstrip("/") != expected.rstrip("/"):
                return jsonify({"success": False, "error": "Invalid request origin"}), 403

def get_member():
    token = request.cookies.get(MEMBER_COOKIE)
    if not token:
        return None
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT m.id, m.member_id, m.name, m.username, m.status, m.email, m.photo
                FROM member_sessions s JOIN members m ON m.id=s.member_id
                WHERE s.token_hash=%s AND s.expires_at > NOW()""", (hash_token(token),))
            member = cur.fetchone()
    return member if member and member["status"] == "active" else None

def get_admin():
    token = request.cookies.get(ADMIN_COOKIE)
    if not token:
        return None
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM admin_sessions WHERE token_hash=%s AND expires_at > NOW()",
                        (hash_token(token),))
            return cur.fetchone()

def member_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        member = get_member()
        if not member:
            return jsonify({"success": False, "error": "Login required"}), 401
        g.member = member
        return func(*args, **kwargs)
    return wrapper

def admin_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not get_admin():
            return jsonify({"success": False, "error": "Admin login required"}), 401
        return func(*args, **kwargs)
    return wrapper

def create_session(table, member_id=None):
    token = secrets.token_urlsafe(48)
    with database() as conn:
        with conn.cursor() as cur:
            if table == "member_sessions":
                cur.execute("""INSERT INTO member_sessions (member_id, token_hash, expires_at)
                    VALUES (%s,%s,NOW() + INTERVAL '365 days')""", (member_id, hash_token(token)))
            else:
                cur.execute("""INSERT INTO admin_sessions (token_hash, expires_at)
                    VALUES (%s,NOW() + INTERVAL '12 hours')""", (hash_token(token),))
    return token

def set_cookie(response, name, token, max_age):
    response.set_cookie(name, token, max_age=max_age, httponly=True,
                        secure=True, samesite="Lax", path="/")
    return response

def clear_cookie(response, name):
    response.delete_cookie(name, path="/", secure=True, httponly=True, samesite="Lax")
    return response

def payment_number(method):
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT number FROM payment_settings WHERE method=%s", (method,))
            row = cur.fetchone()
    if row is not None:
        return str(row["number"] or "").strip()
    return os.environ.get(method.upper() + "_NUMBER", "").strip()

def request_json():
    return request.get_json(silent=True) or {}

def clean_row(row):
    if not row:
        return row
    out = dict(row)
    for key, value in out.items():
        if isinstance(value, Decimal):
            out[key] = float(value)
    return out

# ================= WEBSITE PAGES =================
@app.get("/")
def home():
    return send_from_directory(BASE_DIR, "index.html")

@app.get("/robots.txt")
def robots_file():
    body = "User-agent: *\nAllow: /\nDisallow: /admin.html\nDisallow: /api/\n\nSitemap: https://nexus-store-qahx.onrender.com/sitemap.xml\n"
    return make_response(body, 200, {"Content-Type": "text/plain; charset=utf-8"})

@app.get("/sitemap.xml")
def sitemap_file():
    body = ('<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            '<url><loc>https://nexus-store-qahx.onrender.com/</loc>'
            '<changefreq>daily</changefreq><priority>1.0</priority></url>\n'
            '</urlset>\n')
    return make_response(body, 200, {"Content-Type": "application/xml; charset=utf-8"})

@app.get("/admin.html")
def admin_page():
    return send_from_directory(BASE_DIR, "admin.html")

@app.get("/admin-manifest.json")
def admin_manifest_file():
    return send_from_directory(BASE_DIR, "admin-manifest.json", mimetype="application/manifest+json")
@app.get("/manifest.json")
def manifest_file():
    return send_from_directory(BASE_DIR, "manifest.json", mimetype="application/manifest+json")

@app.get("/sw.js")
def service_worker():
    return send_from_directory(BASE_DIR, "sw.js", mimetype="application/javascript")

@app.get("/icon-192.png")
def icon_192():
    return send_from_directory(BASE_DIR, "icon-192.png")

@app.get("/icon-512.png")
def icon_512():
    return send_from_directory(BASE_DIR, "icon-512.png")

@app.get("/nexus-store-v2.apk")
def download_apk():
    return send_from_directory(BASE_DIR, "nexus-store-v2.apk", as_attachment=True, download_name="nexus-store-v2.apk", mimetype="application/vnd.android.package-archive")

@app.get("/style.css")
def stylesheet():
    return send_from_directory(BASE_DIR, "style.css")

# ================= HEALTH =================
@app.get("/api/health")
def health():
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
        return jsonify({"status":"online","service":"NEXUS STORE","database":"ready",
                        "message":"Database connected successfully"})
    except Exception:
        app.logger.exception("Health check failed")
        return jsonify({"status":"online","service":"NEXUS STORE","database":"error",
                        "message":"Database connection failed"}), 503

# ================= FREE FIRE UID CHECK =================
@app.get("/api/free-fire/player")
def free_fire_player():
    uid = request.args.get("uid", "").strip()
    if not uid.isdigit() or not 5 <= len(uid) <= 15:
        return jsonify({"success": False,
                        "error": "সঠিক Free Fire UID দিন (৫-১৫ ডিজিট)।"}), 400
    api_key = os.environ.get("FREE_FIRE_API_KEY", "").strip()
    if not api_key:
        return jsonify({"success": False,
                        "error": "Free Fire API Key সেট করা নেই।"}), 503
    url = "https://api.gameskinbo.com/ff-info/get?" + urllib.parse.urlencode({
        "uid": uid, "region": "BD"})
    req = urllib.request.Request(url, headers={
        "x-api-key": api_key, "User-Agent": "NexusStore/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            data = json.loads(response.read().decode("utf-8"))
        account_info = data.get("AccountInfo") or {}
        nickname = str(account_info.get("AccountName") or "").strip()
        if not nickname:
            return jsonify({"success": False,
                            "error": "এই UID-এর প্লেয়ার পাওয়া যায়নি।"}), 404
        return jsonify({"success": True, "uid": uid, "nickname": nickname,
                        "region": account_info.get("AccountRegion", "BD")})
    except urllib.error.HTTPError as e:
        if e.code == 404:
            message = "এই UID-এর প্লেয়ার পাওয়া যায়নি।"
        elif e.code in (401, 403):
            message = "API Key ভুল অথবা API Access নেই।"
        elif e.code == 429:
            message = "API Request Limit শেষ হয়েছে। পরে চেষ্টা করুন।"
        else:
            message = "Free Fire সার্ভার থেকে তথ্য পাওয়া যায়নি।"
        return jsonify({"success": False, "error": message}), 502
    except Exception:
        app.logger.exception("Free Fire UID check failed")
        return jsonify({"success": False,
                        "error": "সার্ভারের সাথে সংযোগ করা যায়নি।"}), 502

# ================= MEMBER AUTH =================
@app.post("/api/register")
def register():
    data = request_json()
    name = str(data.get("name","")).strip()
    username = str(data.get("username","")).strip().lower()
    password = str(data.get("password",""))
    if not name or not username or not password:
        return jsonify({"error":"All fields are required"}), 400
    if len(name) > 100:
        return jsonify({"error":"Name is too long"}), 400
    if not (3 <= len(username) <= 30) or not username.replace("_","").isalnum():
        return jsonify({"error":"Username must be 3-30 characters (letters, numbers, _)"}), 400
    if len(password) < 8:
        return jsonify({"error":"Password must be at least 8 characters"}), 400
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("""INSERT INTO members (name, username, password_hash)
                    VALUES (%s,%s,%s) RETURNING id""",
                    (name, username, generate_password_hash(password)))
                member_id = cur.fetchone()["id"]
                public_id = f"NXS-{10000 + member_id}"
                cur.execute("UPDATE members SET member_id=%s WHERE id=%s", (public_id, member_id))
                cur.execute("INSERT INTO wallets (member_id, balance) VALUES (%s,0)", (member_id,))
        token = create_session("member_sessions", member_id)
        response = make_response(jsonify({"success":True,"message":"Registration successful",
                                          "member_id":public_id}))
        return set_cookie(response, MEMBER_COOKIE, token, 365*24*60*60)
    except psycopg.errors.UniqueViolation:
        return jsonify({"error":"Username already exists"}), 409
    except Exception:
        app.logger.exception("Registration failed")
        return jsonify({"error":"Registration failed"}), 500

@app.post("/api/login")
def login():
    data = request_json()
    username = str(data.get("username","")).strip().lower()
    password = str(data.get("password",""))
    if not username or not password:
        return jsonify({"error":"Username and password required"}), 400
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, member_id, password_hash, status FROM members WHERE username=%s",
                        (username,))
            member = cur.fetchone()
    if not member or not check_password_hash(member["password_hash"], password):
        return jsonify({"error":"Invalid username or password"}), 401
    if member["status"] != "active":
        return jsonify({"error":"Your account is banned","status":"banned"}), 403
    token = create_session("member_sessions", member["id"])
    response = make_response(jsonify({"success":True,"message":"Login successful",
                                      "member_id":member["member_id"]}))
    return set_cookie(response, MEMBER_COOKIE, token, 365*24*60*60)

@app.post("/api/logout")
def logout():
    token = request.cookies.get(MEMBER_COOKIE)
    if token:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM member_sessions WHERE token_hash=%s", (hash_token(token),))
    return clear_cookie(make_response(jsonify({"success":True})), MEMBER_COOKIE)

@app.get("/api/me")
@member_required
def member_profile():
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT balance FROM wallets WHERE member_id=%s", (g.member["id"],))
            wallet = cur.fetchone()
    return jsonify({"success":True,"member":g.member,
                    "balance":float(wallet["balance"]) if wallet else 0})


@app.get("/api/config")
def public_config():
    return jsonify({"success":True,"google_client_id":os.environ.get("GOOGLE_CLIENT_ID","")})

@app.post("/api/auth/google")
def google_login():
    try:
        client_id=os.environ.get("GOOGLE_CLIENT_ID","").strip()
        if not client_id:
            return jsonify({"error":"Google login is not set up yet"}),503
        credential=str(request_json().get("credential","")).strip()
        if not credential:
            return jsonify({"error":"Google credential required"}),400
        url="https://oauth2.googleapis.com/tokeninfo?id_token="+urllib.parse.quote(credential)
        try:
            with urllib.request.urlopen(url,timeout=10) as r:
                info=json.loads(r.read().decode())
        except Exception:
            return jsonify({"error":"Invalid Google login"}),401
        if info.get("aud")!=client_id or str(info.get("email_verified"))!="true":
            return jsonify({"error":"Invalid Google login"}),401
        email=(info.get("email") or "").lower();sub=info.get("sub") or ""
        name=info.get("name") or email.split("@")[0];photo=info.get("picture") or ""
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("ALTER TABLE members ADD COLUMN IF NOT EXISTS email TEXT")
                cur.execute("ALTER TABLE members ADD COLUMN IF NOT EXISTS google_sub TEXT")
                cur.execute("ALTER TABLE members ADD COLUMN IF NOT EXISTS photo TEXT")
                cur.execute("SELECT id,member_id,status FROM members WHERE (google_sub IS NOT NULL AND google_sub=%s) OR LOWER(email)=%s ORDER BY id LIMIT 1",(sub,email))
                member=cur.fetchone()
                if not member:
                    base="".join(c for c in email.split("@")[0] if c.isalnum() or c=="_")[:24] or "member"
                    username=base;n=1
                    while True:
                        cur.execute("SELECT id FROM members WHERE LOWER(username)=LOWER(%s)",(username,))
                        if not cur.fetchone():break
                        n+=1;username=base+str(n)
                    cur.execute("""INSERT INTO members(name,username,password_hash,email,google_sub,photo)
                        VALUES(%s,%s,%s,%s,%s,%s) RETURNING id""",
                        (name,username,generate_password_hash(secrets.token_urlsafe(32)),email,sub,photo))
                    mid=cur.fetchone()["id"];public=f"NXS-{10000+mid}"
                    cur.execute("SELECT id FROM members WHERE member_id=%s AND id<>%s",(public,mid))
                    if cur.fetchone():public=f"NXS-{10000+mid}-{mid}"
                    cur.execute("UPDATE members SET member_id=%s WHERE id=%s",(public,mid))
                    cur.execute("INSERT INTO wallets(member_id,balance) VALUES(%s,0) ON CONFLICT (member_id) DO NOTHING",(mid,))
                    member={"id":mid,"member_id":public,"status":"active"}
                else:
                    cur.execute("UPDATE members SET email=%s,google_sub=%s,photo=COALESCE(NULLIF(photo,''),%s) WHERE id=%s",
                        (email,sub,photo,member["id"]))
                    cur.execute("INSERT INTO wallets(member_id,balance) VALUES(%s,0) ON CONFLICT (member_id) DO NOTHING",(member["id"],))
        if member["status"]!="active":
            return jsonify({"error":"Your account is banned"}),403
        token=create_session("member_sessions",member["id"])
        resp=make_response(jsonify({"success":True,"message":"Login successful","member_id":member["member_id"]}))
        return set_cookie(resp,MEMBER_COOKIE,token,365*24*60*60)
    except Exception as e:
        app.logger.exception("Google login failed")
        return jsonify({"error":"Google login error: "+str(e)[:180]}),500


@app.get("/api/leaderboard")
def leaderboard():
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("ALTER TABLE members ADD COLUMN IF NOT EXISTS photo TEXT")
                cur.execute("""SELECT m.name,m.username,COALESCE(m.photo,'') AS photo,
                    SUM(o.amount) AS total
                    FROM orders o JOIN members m ON m.id=o.member_id
                    WHERE o.status='approved' AND o.created_at >= NOW() - INTERVAL '24 hours'
                    GROUP BY m.id,m.name,m.username,m.photo
                    ORDER BY total DESC LIMIT 10""")
                rows=cur.fetchall()
        out=[]
        for i,r in enumerate(rows,1):
            out.append({"rank":i,"name":r["name"],"username":r["username"],
                        "photo":r["photo"] or "","total":float(r["total"] or 0)})
        return jsonify({"success":True,"leaderboard":out})
    except Exception as e:
        app.logger.exception("Leaderboard failed")
        return jsonify({"error":"Leaderboard error: "+str(e)[:180]}),500

@app.post("/api/me/photo")
@member_required
def save_photo():
    photo=str(request_json().get("photo","")).strip()
    if not photo.startswith("data:image/") or len(photo)>400000:
        return jsonify({"error":"Invalid photo"}),400
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE members SET photo=%s WHERE id=%s",(photo,g.member["id"]))
    return jsonify({"success":True,"message":"Photo updated","photo":photo})

# ================= PAYMENT METHODS =================
@app.get("/api/payment-methods")
def get_payment_methods():
    methods = []
    for method in PAYMENT_METHODS:
        number = payment_number(method)
        methods.append({"method":method,"name":method.capitalize(),
                        "number":number,"available":bool(number)})
    return jsonify({"success":True,"methods":methods})

@app.get("/api/social-links")
def public_social_links():
    links={"youtube":"https://www.youtube.com/@NexusStoreOfficial","facebook":"","tiktok":"","telegram":"","livechat":"https://t.me/NEXUS_OFFICIAL_channel_1","help":"https://t.me/NEXUS_OFFICIAL_channel_1"}
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT name,url FROM social_links")
                for r in cur.fetchall():
                    if r["name"] in links and r["url"]:links[r["name"]]=r["url"]
    except Exception:pass
    return jsonify({"success":True,"links":links})

@app.get("/api/admin/social-links")
@admin_required
def admin_social_links():
    return public_social_links()

@app.post("/api/admin/social-links")
@admin_required
def admin_save_social_links():
    links=request_json().get("links") or {}
    with database() as conn:
        with conn.cursor() as cur:
            for name in ("youtube","facebook","tiktok","telegram","livechat","help"):
                url=str(links.get(name,"")).strip()[:300]
                if url and not url.startswith(("http://","https://")):url="https://"+url
                cur.execute("""INSERT INTO social_links(name,url) VALUES(%s,%s)
                    ON CONFLICT(name) DO UPDATE SET url=EXCLUDED.url""",(name,url))
    tg_broadcast("📢 <b>আপডেট</b>\nআমাদের সোশ্যাল লিংক আপডেট হয়েছে, ওয়েবসাইটে দেখে নিন।")
    return jsonify({"success":True,"message":"Social link save hoyeche"})

@app.get("/api/admin/payment-settings")
@admin_required
def admin_get_payment_settings():
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT method, number FROM payment_settings")
            rows = {r["method"]: r["number"] for r in cur.fetchall()}
    settings = {m: rows.get(m, os.environ.get(m.upper()+"_NUMBER","").strip())
                for m in PAYMENT_METHODS}
    return jsonify({"success":True,"methods":settings})

@app.post("/api/admin/payment-settings")
@admin_required
def admin_save_payment_settings():
    methods_data = request_json().get("methods")
    if not isinstance(methods_data, dict):
        return jsonify({"error":"Payment settings data is required"}), 400
    cleaned = {}
    for method in PAYMENT_METHODS:
        number = str(methods_data.get(method,"")).strip()
        if number and (len(number) != 11 or not number.isdigit() or not number.startswith("01")):
            return jsonify({"error": method.capitalize() +
                " নম্বর সঠিক নয়। ১১ ডিজিটের বাংলাদেশি মোবাইল নম্বর দিন।"}), 400
        cleaned[method] = number
    try:
        with database() as conn:
            with conn.cursor() as cur:
                for method, number in cleaned.items():
                    cur.execute("""INSERT INTO payment_settings (method, number, updated_at)
                        VALUES (%s,%s,NOW()) ON CONFLICT (method)
                        DO UPDATE SET number=EXCLUDED.number, updated_at=NOW()""",
                        (method, number))
        tg_broadcast("📢 <b>পেমেন্ট আপডেট</b>\nবিকাশ/নগদ/রকেট নম্বর আপডেট হয়েছে। পেমেন্টের আগে নতুন নম্বরটা দেখে নিন।")
        return jsonify({"success":True,"message":"Payment settings saved successfully",
                        "methods":cleaned})
    except Exception:
        app.logger.exception("Payment settings save failed")
        return jsonify({"error":"Payment settings could not be saved"}), 500

# ================= ADD MONEY =================
@app.post("/api/add-money/request")
@member_required
def create_add_money_request():
    data = request_json()
    method = str(data.get("method","")).strip().lower()
    transaction_id = str(data.get("transaction_id","")).strip()
    if method not in PAYMENT_METHODS:
        return jsonify({"error":"Invalid payment method"}), 400
    if not payment_number(method):
        return jsonify({"error":"This payment method is not configured yet"}), 400
    try:
        amount = Decimal(str(data.get("amount","")))
    except (InvalidOperation, TypeError, ValueError):
        return jsonify({"error":"Invalid amount"}), 400
    if not amount.is_finite():
        return jsonify({"error":"Invalid amount"}), 400
    if amount < MIN_ADD_MONEY_AMOUNT:
        return jsonify({"error":"রিকোয়েস্ট দেওয়া যাবে না। সর্বনিম্ন Add Money ২০০ টাকা।"}), 400
    if amount > MAX_ADD_MONEY_AMOUNT:
        return jsonify({"error":"সর্বোচ্চ Add Money ১০০০০০ টাকা।"}), 400
    if amount.quantize(Decimal("0.01")) != amount:
        return jsonify({"error":"Amount can have at most 2 decimal places"}), 400
    if not (4 <= len(transaction_id) <= 100):
        return jsonify({"error":"Transaction ID must be 4-100 characters"}), 400
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("""INSERT INTO add_money_requests
                    (member_id, amount, method, transaction_id) VALUES (%s,%s,%s,%s)
                    RETURNING id, amount, method, transaction_id, status, created_at""",
                    (g.member["id"], amount, method, transaction_id))
                saved = cur.fetchone()
        return jsonify({"success":True,
            "message":"Add Money request submitted. Waiting for admin verification.",
            "request":clean_row(saved)}), 201
    except psycopg.errors.UniqueViolation:
        return jsonify({"error":"This Transaction ID has already been submitted for this payment method"}), 409
    except Exception:
        app.logger.exception("Add Money request failed")
        return jsonify({"error":"Could not submit request"}), 500

@app.get("/api/add-money/requests")
@member_required
def member_add_money_history():
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT id, amount, method, transaction_id, status,
                reviewed_at, rejection_reason, created_at FROM add_money_requests
                WHERE member_id=%s ORDER BY id DESC LIMIT 100""", (g.member["id"],))
            rows = cur.fetchall()
    return jsonify({"success":True,"requests":[clean_row(r) for r in rows]})


def game_settings():
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT name,logo,player_label,need_id,need_password,need_whatsapp,need_video,packages_edited,active FROM custom_games ORDER BY id")
                return [clean_row(r) for r in cur.fetchall()]
    except Exception:
        return []

def merged_catalog():
    catalog={g:dict(p) for g,p in PACKAGE_CATALOG.items()}
    settings={g["name"]:g for g in game_settings()}
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT game_name,package_name,price FROM custom_packages ORDER BY sort_order,id")
                rows=cur.fetchall()
        edited={n for n,g in settings.items() if g.get("packages_edited")}
        for n in edited:
            catalog[n]={}
        for r in rows:
            catalog.setdefault(r["game_name"],{})[r["package_name"]]=str(r["price"])
    except Exception:
        pass
    for n,g in settings.items():
        if not g.get("active",True):
            catalog.pop(n,None)
    return catalog

@app.get("/api/catalog")
def public_catalog():
    games=[]
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT name,logo,player_label,need_id,need_password,need_whatsapp,need_video FROM custom_games WHERE active ORDER BY id")
                games=[clean_row(r) for r in cur.fetchall()]
    except Exception:
        pass
    hidden=[g["name"] for g in game_settings() if not g.get("active",True)]
    return jsonify({"success":True,"catalog":merged_catalog(),"custom_games":games,"hidden_games":hidden,"stock_out":stock_out_list()})


def stock_out_list():
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT game_name,package_name FROM package_stock WHERE stock_out")
                return [r["game_name"]+"|"+r["package_name"] for r in cur.fetchall()]
    except Exception:
        return []

@app.post("/api/admin/package-control")
@admin_required
def admin_package_control():
    data=request_json();game=str(data.get("game","")).strip();items=data.get("items") or []
    if not game or not items:return jsonify({"error":"Game/package nai"}),400
    with database() as conn:
        with conn.cursor() as cur:
            for idx,it in enumerate(items):
                pn=str(it.get("name","")).strip()
                try:price=Decimal(str(it.get("price","")))
                except Exception:return jsonify({"error":"Dam thik nai: "+pn}),400
                if not pn or price<=0:return jsonify({"error":"Package/dam thik nai"}),400
                cur.execute("""INSERT INTO custom_packages(game_name,package_name,price,sort_order)
                    VALUES(%s,%s,%s,%s) ON CONFLICT(game_name,package_name)
                    DO UPDATE SET price=EXCLUDED.price""",(game,pn,price,idx))
                cur.execute("""INSERT INTO package_stock(game_name,package_name,stock_out)
                    VALUES(%s,%s,%s) ON CONFLICT(game_name,package_name)
                    DO UPDATE SET stock_out=EXCLUDED.stock_out""",(game,pn,bool(it.get("stock_out"))))
    try:
        with database() as conn:
            with conn.cursor() as cur:add_notification(cur,"💰 "+game+" Price Update","Package er dam/stock update hoyeche!")
    except Exception:pass
    tg_broadcast(f"💰 <b>{tg_esc(game)} Price Update</b>\nপ্যাকেজের দাম/স্টক আপডেট হয়েছে! 🛍️ দোকানে দেখে নিন।")
    return jsonify({"success":True,"message":"Price ar stock save hoyeche"})


def add_notification(cur,title,body=""):
    try:cur.execute("INSERT INTO notifications(title,body) VALUES(%s,%s)",(title,body))
    except Exception:pass

@app.get("/api/notifications")
def list_notifications():
    member=get_member();rows=[];unread=0
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id,title,body,created_at FROM notifications ORDER BY id DESC LIMIT 30")
                rows=[clean_row(r) for r in cur.fetchall()]
                if member:
                    cur.execute("SELECT last_id FROM notification_reads WHERE member_pk=%s",(member["id"],))
                    r=cur.fetchone();last=r["last_id"] if r else 0
                    unread=sum(1 for x in rows if x["id"]>last)
    except Exception:pass
    return jsonify({"success":True,"notifications":rows,"unread":unread})

@app.post("/api/notifications/read")
def read_notifications():
    member=get_member()
    if not member:return jsonify({"success":True})
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COALESCE(MAX(id),0) AS m FROM notifications")
            m=cur.fetchone()["m"]
            cur.execute("""INSERT INTO notification_reads(member_pk,last_id) VALUES(%s,%s)
                ON CONFLICT(member_pk) DO UPDATE SET last_id=EXCLUDED.last_id""",(member["id"],m))
    return jsonify({"success":True})

@app.get("/api/notices")
def public_notices():
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id,title,body,thumbnail,created_at FROM notices WHERE active ORDER BY id DESC LIMIT 20")
                rows=[clean_row(r) for r in cur.fetchall()]
    except Exception:
        rows=[]
    return jsonify({"success":True,"notices":rows})

@app.get("/api/admin/games")
@admin_required
def admin_games():
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM custom_games ORDER BY id")
            games=[clean_row(r) for r in cur.fetchall()]
            cur.execute("SELECT * FROM custom_packages ORDER BY game_name,sort_order,id")
            pkgs=[clean_row(r) for r in cur.fetchall()]
    catalog=merged_catalog(); settings={g["name"]:g for g in games}
    names=list(catalog.keys())+[n for n in PACKAGE_CATALOG if n not in catalog]
    all_games=[]
    for n in names:
        g=settings.get(n,{})
        pkgs=catalog.get(n) or PACKAGE_CATALOG.get(n,{})
        all_games.append({"name":n,"logo":g.get("logo",""),"player_label":g.get("player_label","Player ID *"),
            "need_id":g.get("need_id",True),"need_password":g.get("need_password",False),
            "need_whatsapp":g.get("need_whatsapp",False),"need_video":g.get("need_video",False),"active":g.get("active",True),
            "packages":[{"name":k,"price":v} for k,v in pkgs.items()]})
    return jsonify({"success":True,"base_games":list(PACKAGE_CATALOG.keys()),
        "custom_games":games,"custom_packages":pkgs,"catalog":catalog,"all_games":all_games,"stock_out":stock_out_list()})

@app.post("/api/admin/games")
@admin_required
def admin_save_game():
    data=request_json();name=str(data.get("name","")).strip()
    old_name=str(data.get("old_name","")).strip()
    logo=str(data.get("logo","")).strip();label=str(data.get("player_label","")).strip() or "Player ID *"
    need_id=bool(data.get("need_id",True));need_password=bool(data.get("need_password",False));need_whatsapp=bool(data.get("need_whatsapp",False));need_video=bool(data.get("need_video",False))
    packages=data.get("packages") or []
    if not name or len(name)>80:return jsonify({"error":"Game name dao"}),400
    if not (need_id or need_password or need_whatsapp or need_video):return jsonify({"error":"Kom pokkhe 1ta ghor on koro"}),400
    if len(logo)>900000:return jsonify({"error":"Logo chobi boro, choto chobi dao"}),400
    clean=[]
    for p in packages:
        pn=str(p.get("name","")).strip()
        try:price=Decimal(str(p.get("price","")))
        except Exception:return jsonify({"error":"Package dam thik nai: "+pn}),400
        if not pn or price<=0:return jsonify({"error":"Package name/dam thik nai"}),400
        clean.append((pn,price))
    if not clean:return jsonify({"error":"Kom pokkhe 1ta package dao"}),400
    with database() as conn:
        with conn.cursor() as cur:
            if not logo:
                cur.execute("SELECT logo FROM custom_games WHERE name IN (%s,%s) AND logo<>'' ORDER BY (name=%s) DESC LIMIT 1",(name,old_name,name))
                r=cur.fetchone();logo=r["logo"] if r else ""
            if old_name and old_name!=name:
                cur.execute("DELETE FROM custom_packages WHERE game_name=%s",(old_name,))
                cur.execute("DELETE FROM package_stock WHERE game_name=%s",(old_name,))
                if old_name in PACKAGE_CATALOG:
                    cur.execute("""INSERT INTO custom_games(name,active) VALUES(%s,FALSE)
                        ON CONFLICT(name) DO UPDATE SET active=FALSE""",(old_name,))
                else:
                    cur.execute("DELETE FROM custom_games WHERE name=%s",(old_name,))
            cur.execute("""INSERT INTO custom_games(name,logo,player_label,need_id,need_password,need_whatsapp,need_video,packages_edited,active)
                VALUES(%s,%s,%s,%s,%s,%s,%s,TRUE,TRUE)
                ON CONFLICT(name) DO UPDATE SET logo=EXCLUDED.logo,player_label=EXCLUDED.player_label,
                need_id=EXCLUDED.need_id,need_password=EXCLUDED.need_password,need_whatsapp=EXCLUDED.need_whatsapp,need_video=EXCLUDED.need_video,
                packages_edited=TRUE,active=TRUE""",(name,logo,label,need_id,need_password,need_whatsapp,need_video))
            cur.execute("DELETE FROM custom_packages WHERE game_name=%s",(name,))
            for idx,(pn,price) in enumerate(clean):
                cur.execute("""INSERT INTO custom_packages(game_name,package_name,price,sort_order)
                    VALUES(%s,%s,%s,%s)""",(name,pn,price,idx))
    try:
        with database() as conn:
            with conn.cursor() as cur:add_notification(cur,"🎮 "+name,"Notun package/dam update hoyeche, dekhe nao!")
    except Exception:pass
    tg_broadcast(f"🎮 <b>{tg_esc(name)} আপডেট!</b>\nনতুন প্যাকেজ/দাম আপডেট হয়েছে, 🛍️ দোকানে দেখে নিন।")
    return jsonify({"success":True,"message":"Game save hoyeche"})

@app.post("/api/admin/games/delete")
@admin_required
def admin_delete_game():
    name=str(request_json().get("name","")).strip()
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM custom_packages WHERE game_name=%s",(name,))
            cur.execute("DELETE FROM package_stock WHERE game_name=%s",(name,))
            if name in PACKAGE_CATALOG:
                cur.execute("""INSERT INTO custom_games(name,active,packages_edited) VALUES(%s,FALSE,FALSE)
                    ON CONFLICT(name) DO UPDATE SET active=FALSE""",(name,))
            else:
                cur.execute("DELETE FROM custom_games WHERE name=%s",(name,))
    tg_broadcast(f"📢 <b>আপডেট</b>\n{tg_esc(name)} এখন আর পাওয়া যাচ্ছে না।")
    return jsonify({"success":True,"message":"Delete hoyeche"})

@app.get("/api/admin/notices")
@admin_required
def admin_notices():
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM notices ORDER BY id DESC LIMIT 50")
            rows=[clean_row(r) for r in cur.fetchall()]
    return jsonify({"success":True,"notices":rows})

@app.post("/api/admin/notices")
@admin_required
def admin_save_notice():
    data=request_json();title=str(data.get("title","")).strip();body=str(data.get("body","")).strip()
    thumb=str(data.get("thumbnail","")).strip()
    if len(thumb)>900000:return jsonify({"error":"Thumbnail chobi boro, choto chobi dao"}),400
    if not title:return jsonify({"error":"Notice title dao"}),400
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("INSERT INTO notices(title,body,thumbnail) VALUES(%s,%s,%s) RETURNING *",(title,body,thumb))
            row=cur.fetchone();add_notification(cur,"📢 "+title,body)
    tg_broadcast_photo(thumb,"📢 <b>"+tg_esc(title)+"</b>"+("\n"+tg_esc(body) if body else ""))
    return jsonify({"success":True,"notice":clean_row(row)})

@app.post("/api/admin/notices/delete")
@admin_required
def admin_delete_notice():
    nid=request_json().get("id")
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM notices WHERE id=%s",(nid,))
    return jsonify({"success":True})

@app.get("/api/banner-thumbnails")
def public_banner_thumbnails():
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("CREATE TABLE IF NOT EXISTS banner_thumbnails(id BIGSERIAL PRIMARY KEY,image TEXT NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW())")
                cur.execute("SELECT id,image FROM banner_thumbnails ORDER BY id")
                rows=[clean_row(r) for r in cur.fetchall()]
    except Exception:
        rows=[]
    return jsonify({"success":True,"thumbnails":rows})

@app.get("/api/admin/banner-thumbnails")
@admin_required
def admin_banner_thumbnails():
    return public_banner_thumbnails()

@app.post("/api/admin/banner-thumbnails")
@admin_required
def admin_add_banner_thumbnail():
    image=str(request_json().get("image","")).strip()
    if not image:return jsonify({"error":"Thumbnail chobi dao"}),400
    if len(image)>1500000:return jsonify({"error":"Thumbnail chobi boro, choto chobi dao"}),400
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("CREATE TABLE IF NOT EXISTS banner_thumbnails(id BIGSERIAL PRIMARY KEY,image TEXT NOT NULL,created_at TIMESTAMPTZ DEFAULT NOW())")
            cur.execute("INSERT INTO banner_thumbnails(image) VALUES(%s) RETURNING id",(image,))
            nid=cur.fetchone()["id"]
    tg_broadcast_photo(image,"📢 <b>নতুন অফার!</b>\nওয়েবসাইটে নতুন ব্যানার/অফার এসেছে, দেখে নিন।")
    return jsonify({"success":True,"message":"Thumbnail upore geche","id":nid})

@app.post("/api/admin/banner-thumbnails/delete")
@admin_required
def admin_delete_banner_thumbnail():
    nid=request_json().get("id")
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM banner_thumbnails WHERE id=%s",(nid,))
    tg_broadcast("📢 <b>আপডেট</b>\nওয়েবসাইটের অফার ব্যানার আপডেট হয়েছে।")
    return jsonify({"success":True,"message":"Thumbnail remove hoyeche"})

# ================= ORDERS =================

def expire_instant_orders(cur):
    cur.execute("""UPDATE orders SET status='rejected',
        rejection_reason='সময় শেষ (১৫ মিনিটের ভিতরে পেমেন্ট হয়নি)',
        reviewed_by='auto', reviewed_at=NOW()
        WHERE payment_method='instant' AND status='pending'
        AND transaction_id IS NULL AND expires_at IS NOT NULL AND expires_at<NOW()""")

def player_details_ok(game,player_id):
    g=next((x for x in game_settings() if x["name"]==game),None)
    if not g:
        return game in ("CapCut Premium","WhatsApp Premium") or bool(player_id)
    if g.get("need_password") and "Password:" not in player_id:return False
    if g.get("need_whatsapp") and "WhatsApp:" not in player_id:return False
    if g.get("need_video") and "Video Link:" not in player_id:return False
    if g.get("need_id") and not player_id.strip():return False
    return bool(player_id.strip())

@app.post("/api/orders/instant/start")
@member_required
def start_instant_order():
    data=request_json();game=str(data.get("game","")).strip()
    package_name=str(data.get("package_name","")).strip()
    player_id=str(data.get("player_id","")).strip()
    pkgs=merged_catalog().get(game)
    if not pkgs or package_name not in pkgs:
        return jsonify({"error":"Invalid game or package"}),400
    if game+"|"+package_name in stock_out_list():
        return jsonify({"error":"Ei package stock out"}),400
    amount=Decimal(pkgs[package_name])
    if amount<Decimal("200"):
        return jsonify({"error":"২০০ টাকার কম প্যাকেজে Instant Payment হবে না। আগে Add Money করুন।","add_money":True}),400
    if not player_details_ok(game,player_id):
        return jsonify({"error":"ID / Password / WhatsApp, sob ghor puron koro"}),400
    with database() as conn:
        with conn.cursor() as cur:
            expire_instant_orders(cur)
            cur.execute("""SELECT * FROM orders WHERE member_id=%s AND game=%s
                AND package_name=%s AND player_id=%s AND payment_method='instant'
                AND status='pending' AND transaction_id IS NULL AND expires_at>NOW()
                ORDER BY id DESC LIMIT 1""",(g.member["id"],game,package_name,player_id))
            order=cur.fetchone()
            if not order:
                cur.execute("""INSERT INTO orders(member_id,game,package_name,player_id,amount,
                    payment_method,expires_at) VALUES(%s,%s,%s,%s,%s,'instant',NOW()+INTERVAL '15 minutes')
                    RETURNING *""",(g.member["id"],game,package_name,player_id,amount))
                order=cur.fetchone()
    return jsonify({"success":True,"order":clean_row(order)})

@app.post("/api/orders")
@member_required
def create_order():
    data = request_json()
    game = str(data.get("game","")).strip()
    package_name = str(data.get("package_name","")).strip()
    player_id = str(data.get("player_id","")).strip()
    payment_method = str(data.get("payment_method","")).strip().lower()
    game_packages = merged_catalog().get(game)
    if not game_packages or package_name not in game_packages:
        return jsonify({"error":"Invalid game or package"}), 400
    amount = Decimal(game_packages[package_name])
    if not player_details_ok(game,player_id):
        return jsonify({"error":"ID / Password / WhatsApp, sob ghor puron koro"}), 400
    if len(player_id) > 300:
        return jsonify({"error":"Player ID is too long"}), 400
    instant_method = transaction_id = None
    if payment_method == "instant":
        if amount < Decimal("200"):
            return jsonify({"error":"২০০ টাকার কম প্যাকেজে Instant Payment হবে না। আগে Add Money করুন।","add_money":True}), 400
        instant_method = str(data.get("instant_method","")).strip().lower()
        transaction_id = str(data.get("transaction_id","")).strip()
        if instant_method not in PAYMENT_METHODS:
            return jsonify({"error":"Select a valid payment method"}), 400
        if not payment_number(instant_method):
            return jsonify({"error":"This payment method is not configured yet"}), 400
        if not (4 <= len(transaction_id) <= 100):
            return jsonify({"error":"Transaction ID must be 4-100 characters"}), 400
    elif payment_method != "wallet":
        return jsonify({"error":"Invalid payment method"}), 400
    new_balance = None
    try:
        with database() as conn:
            with conn.cursor() as cur:
                if payment_method == "wallet":
                    cur.execute("""INSERT INTO wallets (member_id, balance) VALUES (%s,0)
                        ON CONFLICT (member_id) DO NOTHING""", (g.member["id"],))
                    cur.execute("SELECT balance FROM wallets WHERE member_id=%s FOR UPDATE",
                                (g.member["id"],))
                    wallet = cur.fetchone()
                    if wallet["balance"] < amount:
                        return jsonify({"error":"Insufficient wallet balance",
                            "required":float(amount),"balance":float(wallet["balance"])}), 400
                    new_balance = wallet["balance"] - amount
                    cur.execute("UPDATE wallets SET balance=%s WHERE member_id=%s",
                                (new_balance, g.member["id"]))
                    cur.execute("""INSERT INTO orders
                        (member_id, game, package_name, player_id, amount, payment_method)
                        VALUES (%s,%s,%s,%s,%s,'wallet') RETURNING *""",
                        (g.member["id"], game, package_name, player_id, amount))
                    order = cur.fetchone()
                    cur.execute("""INSERT INTO wallet_transactions
                        (member_id, transaction_type, amount, balance_after,
                         reference_type, reference_id, description)
                        VALUES (%s,'debit',%s,%s,'order_debit',%s,%s)""",
                        (g.member["id"], amount, new_balance, order["id"],
                         f"Order #{order['id']} - {game} / {package_name}"))
                else:
                    expire_instant_orders(cur)
                    try: order_id=int(data.get("order_id") or 0)
                    except (TypeError,ValueError): order_id=0
                    cur.execute("""UPDATE orders SET instant_method=%s, transaction_id=%s
                        WHERE id=%s AND member_id=%s AND game=%s AND package_name=%s
                        AND player_id=%s AND amount=%s AND payment_method='instant'
                        AND status='pending' AND transaction_id IS NULL AND expires_at>NOW()
                        RETURNING *""",(instant_method,transaction_id,order_id,g.member["id"],
                        game,package_name,player_id,amount))
                    order=cur.fetchone()
                    if not order:
                        return jsonify({"error":"সময় শেষ হয়ে গেছে, অর্ডার Auto Reject হয়েছে। নতুন করে অর্ডার করুন।"}),400
        return jsonify({"success":True,"message":"Order submitted successfully",
            "order":clean_row(order),
            "new_balance":float(new_balance) if new_balance is not None else None}), 201
    except psycopg.errors.UniqueViolation:
        return jsonify({"error":"This Transaction ID has already been submitted"}), 409
    except Exception:
        app.logger.exception("Order creation failed")
        return jsonify({"error":"Could not submit order"}), 500

@app.get("/api/orders")
@member_required
def member_orders():
    with database() as conn:
        with conn.cursor() as cur:
            expire_instant_orders(cur)
            cur.execute("""SELECT id, game, package_name, player_id, amount,
                payment_method, instant_method, transaction_id, status,
                reviewed_by, reviewed_at, rejection_reason, created_at, expires_at
                FROM orders WHERE member_id=%s ORDER BY id DESC LIMIT 200""",
                (g.member["id"],))
            rows = cur.fetchall()
    return jsonify({"success":True,"orders":[clean_row(r) for r in rows]})

# ================= ADMIN AUTH =================
@app.post("/api/admin/login")
def admin_login():
    admin_username = os.environ.get("ADMIN_USERNAME")
    admin_password = os.environ.get("ADMIN_PASSWORD")
    if not admin_username or not admin_password:
        return jsonify({"error":"Admin environment variables are missing"}), 503
    data = request_json()
    if not (hmac.compare_digest(str(data.get("username","")), admin_username)
            and hmac.compare_digest(str(data.get("password","")), admin_password)):
        return jsonify({"error":"Invalid admin credentials"}), 401
    token = create_session("admin_sessions")
    response = make_response(jsonify({"success":True,"message":"Admin login successful"}))
    return set_cookie(response, ADMIN_COOKIE, token, 12*60*60)

@app.post("/api/admin/logout")
@admin_required
def admin_logout():
    token = request.cookies.get(ADMIN_COOKIE)
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM admin_sessions WHERE token_hash=%s", (hash_token(token),))
    return clear_cookie(make_response(jsonify({"success":True})), ADMIN_COOKIE)

@app.get("/api/admin/dashboard")
@admin_required
def admin_dashboard():
    queries = {
        "members": "SELECT COUNT(*) AS total FROM members",
        "active_members": "SELECT COUNT(*) AS total FROM members WHERE status='active'",
        "banned_members": "SELECT COUNT(*) AS total FROM members WHERE status='banned'",
        "total_wallet_balance": "SELECT COALESCE(SUM(balance),0) AS total FROM wallets",
        "pending_add_money": "SELECT COUNT(*) AS total FROM add_money_requests WHERE status='pending'",
        "pending_orders": "SELECT COUNT(*) AS total FROM orders WHERE status='pending' AND NOT (payment_method='instant' AND transaction_id IS NULL)",
    }
    result = {"success": True}
    with database() as conn:
        with conn.cursor() as cur:
            for key, sql in queries.items():
                cur.execute(sql)
                value = cur.fetchone()["total"]
                result[key] = float(value) if isinstance(value, Decimal) else value
    return jsonify(result)

# ================= ADMIN ORDERS =================
@app.get("/api/admin/orders")
@admin_required
def admin_orders():
    status = request.args.get("status","pending").strip().lower()
    if status not in ("pending","approved","rejected","all"):
        return jsonify({"error":"Invalid status filter"}), 400
    with database() as conn:
        with conn.cursor() as cur:
            expire_instant_orders(cur)
            cur.execute("""SELECT o.*, m.member_id AS public_member_id, m.name, m.username
                FROM orders o JOIN members m ON m.id=o.member_id
                WHERE (%s='all' OR o.status=%s) AND NOT (o.status='pending' AND o.payment_method='instant' AND o.transaction_id IS NULL)
                ORDER BY CASE WHEN o.status='pending' THEN 0 ELSE 1 END, o.id DESC
                LIMIT 500""", (status, status))
            rows = cur.fetchall()
    result = []
    for row in rows:
        item = clean_row(row)
        item["member_id"] = row["public_member_id"]
        result.append(item)
    return jsonify({"success":True,"orders":result})

@app.post("/api/admin/orders/<int:order_id>/approve")
@admin_required
def approve_order(order_id):
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM orders WHERE id=%s FOR UPDATE", (order_id,))
                order = cur.fetchone()
                if not order:
                    return jsonify({"error":"Order not found"}), 404
                if order["status"] != "pending":
                    return jsonify({"error":"This order has already been reviewed"}), 409
                cur.execute("""UPDATE orders SET status='approved', reviewed_by=%s,
                    reviewed_at=NOW(), rejection_reason=NULL
                    WHERE id=%s AND status='pending'""",
                    (os.environ.get("ADMIN_USERNAME","admin"), order_id))
        tg_notify_member(order["member_id"],f"✅ <b>অর্ডার Approved!</b>\n🧾 অর্ডার #{order_id}\n🎮 {order['game']} — {order['package_name']}\n💰 ৳{Decimal(str(order['amount'])):g}\n🎉 ডেলিভারি হয়ে গেছে, ধন্যবাদ!")
        return jsonify({"success":True,"message":"Order approved successfully","order_id":order_id})
    except Exception:
        app.logger.exception("Order approval failed")
        return jsonify({"error":"Order approval failed"}), 500

@app.post("/api/admin/orders/<int:order_id>/reject")
@admin_required
def reject_order(order_id):
    reason = str(request_json().get("reason","")).strip()[:250]
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM orders WHERE id=%s FOR UPDATE", (order_id,))
                order = cur.fetchone()
                if not order:
                    return jsonify({"error":"Order not found"}), 404
                if order["status"] != "pending":
                    return jsonify({"error":"This order has already been reviewed"}), 409
                refunded = Decimal("0.00")
                new_balance = None
                if order["payment_method"] == "wallet":
                    cur.execute("""INSERT INTO wallets (member_id, balance) VALUES (%s,0)
                        ON CONFLICT (member_id) DO NOTHING""", (order["member_id"],))
                    cur.execute("SELECT balance FROM wallets WHERE member_id=%s FOR UPDATE",
                                (order["member_id"],))
                    new_balance = cur.fetchone()["balance"] + order["amount"]
                    cur.execute("UPDATE wallets SET balance=%s WHERE member_id=%s",
                                (new_balance, order["member_id"]))
                    cur.execute("""INSERT INTO wallet_transactions
                        (member_id, transaction_type, amount, balance_after,
                         reference_type, reference_id, description)
                        VALUES (%s,'credit',%s,%s,'order_refund',%s,%s)""",
                        (order["member_id"], order["amount"], new_balance, order_id,
                         f"Refund for rejected order #{order_id}"))
                    refunded = order["amount"]
                cur.execute("""UPDATE orders SET status='rejected', reviewed_by=%s,
                    reviewed_at=NOW(), rejection_reason=%s
                    WHERE id=%s AND status='pending'""",
                    (os.environ.get("ADMIN_USERNAME","admin"), reason or None, order_id))
        tg_notify_member(order["member_id"],f"❌ <b>অর্ডার Rejected</b>\n🧾 অর্ডার #{order_id}\n🎮 {order['game']} — {order['package_name']}"+(f"\n💸 ৳{Decimal(str(refunded)):g} ওয়ালেটে ফেরত দেওয়া হয়েছে।" if refunded else "")+(f"\nকারণ: {reason}" if reason else ""))
        return jsonify({"success":True,"message":"Order rejected successfully",
            "order_id":order_id,"refunded_amount":float(refunded),
            "new_balance":float(new_balance) if new_balance is not None else None})
    except psycopg.errors.UniqueViolation:
        return jsonify({"error":"This order has already been refunded"}), 409
    except Exception:
        app.logger.exception("Order rejection failed")
        return jsonify({"error":"Order rejection failed"}), 500

# ================= ADMIN ADD MONEY =================
@app.get("/api/admin/add-money")
@admin_required
def admin_add_money_list():
    status = request.args.get("status","pending").strip().lower()
    if status not in ("pending","approved","rejected","all"):
        return jsonify({"error":"Invalid status filter"}), 400
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT r.*, m.member_id AS public_member_id, m.name, m.username
                FROM add_money_requests r JOIN members m ON m.id=r.member_id
                WHERE (%s='all' OR r.status=%s)
                ORDER BY CASE WHEN r.status='pending' THEN 0 ELSE 1 END, r.id DESC
                LIMIT 500""", (status, status))
            rows = cur.fetchall()
    result = []
    for row in rows:
        item = clean_row(row)
        item["member_id"] = row["public_member_id"]
        result.append(item)
    return jsonify({"success":True,"requests":result})

@app.post("/api/admin/add-money/<int:request_id>/approve")
@admin_required
def approve_add_money(request_id):
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM add_money_requests WHERE id=%s FOR UPDATE", (request_id,))
                req = cur.fetchone()
                if not req:
                    return jsonify({"error":"Add Money request not found"}), 404
                if req["status"] != "pending":
                    return jsonify({"error":"This request has already been reviewed"}), 409
                cur.execute("""INSERT INTO wallets (member_id, balance) VALUES (%s,0)
                    ON CONFLICT (member_id) DO NOTHING""", (req["member_id"],))
                cur.execute("SELECT balance FROM wallets WHERE member_id=%s FOR UPDATE",
                            (req["member_id"],))
                new_balance = cur.fetchone()["balance"] + req["amount"]
                cur.execute("UPDATE wallets SET balance=%s WHERE member_id=%s",
                            (new_balance, req["member_id"]))
                cur.execute("""INSERT INTO wallet_transactions
                    (member_id, transaction_type, amount, balance_after,
                     reference_type, reference_id, description)
                    VALUES (%s,'credit',%s,%s,'add_money',%s,%s)""",
                    (req["member_id"], req["amount"], new_balance, request_id,
                     f"Add Money approved via {req['method']}"))
                cur.execute("""UPDATE add_money_requests SET status='approved',
                    reviewed_by=%s, reviewed_at=NOW()
                    WHERE id=%s AND status='pending'""",
                    (os.environ.get("ADMIN_USERNAME","admin"), request_id))
        tg_notify_member(req["member_id"],f"✅ <b>Add Money Approved!</b>\n💸 ৳{Decimal(str(req['amount'])):g} ওয়ালেটে যোগ হয়েছে।\n👛 নতুন ব্যালেন্স: <b>৳{Decimal(str(new_balance)):g}</b>")
        return jsonify({"success":True,"message":"Request approved and wallet credited",
            "request_id":request_id,"credited_amount":float(req["amount"]),
            "new_balance":float(new_balance)})
    except psycopg.errors.UniqueViolation:
        return jsonify({"error":"This request has already been credited"}), 409
    except Exception:
        app.logger.exception("Add Money approval failed")
        return jsonify({"error":"Approval failed"}), 500

@app.post("/api/admin/add-money/<int:request_id>/reject")
@admin_required
def reject_add_money(request_id):
    reason = str(request_json().get("reason","")).strip()[:250]
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM add_money_requests WHERE id=%s FOR UPDATE",
                        (request_id,))
            req = cur.fetchone()
            if not req:
                return jsonify({"error":"Add Money request not found"}), 404
            if req["status"] != "pending":
                return jsonify({"error":"This request has already been reviewed"}), 409
            cur.execute("""UPDATE add_money_requests SET status='rejected',
                reviewed_by=%s, reviewed_at=NOW(), rejection_reason=%s
                WHERE id=%s AND status='pending'""",
                (os.environ.get("ADMIN_USERNAME","admin"), reason or None, request_id))
    tg_notify_member(req["member_id"],f"❌ <b>Add Money Rejected</b>\n💸 ৳{Decimal(str(req['amount'])):g}"+(f"\nকারণ: {reason}" if reason else "")+"\nসমস্যা হলে সাহায্য বাটনে চাপ দিন।")
    return jsonify({"success":True,"message":"Add Money request rejected"})

# ================= ADMIN MEMBERS =================
@app.get("/api/admin/members")
@admin_required
def admin_members():
    search = request.args.get("search","").strip()
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT m.member_id, m.name, m.username, m.status, m.created_at,
                COALESCE(w.balance,0) AS balance
                FROM members m LEFT JOIN wallets w ON w.member_id=m.id
                WHERE (%s='') OR m.member_id ILIKE %s OR m.username ILIKE %s OR m.name ILIKE %s
                ORDER BY m.id DESC LIMIT 200""",
                (search, f"%{search}%", f"%{search}%", f"%{search}%"))
            members = cur.fetchall()
    return jsonify({"success":True,"members":[clean_row(m) for m in members]})

def change_member_status(member_id, new_status, action):
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, status FROM members WHERE member_id=%s FOR UPDATE", (member_id,))
            member = cur.fetchone()
            if not member:
                return jsonify({"error":"Member not found"}), 404
            if member["status"] == new_status:
                return jsonify({"error":f"Member is already {new_status}"}), 400
            cur.execute("UPDATE members SET status=%s WHERE id=%s", (new_status, member["id"]))
            if new_status == "banned":
                cur.execute("DELETE FROM member_sessions WHERE member_id=%s", (member["id"],))
            cur.execute("""INSERT INTO member_status_logs (member_id, action, admin_username)
                VALUES (%s,%s,%s)""",
                (member["id"], action, os.environ.get("ADMIN_USERNAME","admin")))
    return jsonify({"success":True,"message":f"Member {action}ned successfully"
                    if action == "ban" else "Member unbanned successfully"})

@app.post("/api/admin/members/<member_id>/ban")
@admin_required
def ban_member(member_id):
    return change_member_status(member_id, "banned", "ban")

@app.post("/api/admin/members/<member_id>/unban")
@admin_required
def unban_member(member_id):
    return change_member_status(member_id, "active", "unban")

@app.get("/api/admin/members/<member_id>/history")
@admin_required
def member_history(member_id):
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("""SELECT l.action, l.admin_username, l.created_at
                FROM member_status_logs l JOIN members m ON m.id=l.member_id
                WHERE m.member_id=%s ORDER BY l.id DESC""", (member_id,))
            history = cur.fetchall()
    return jsonify({"success":True,"history":history})


# ================= TELEGRAM BOT + LOGIN =================
import base64, time
TG_TOKEN=os.environ.get("TELEGRAM_BOT_TOKEN","").strip()
TG_BOT_USERNAME=os.environ.get("TELEGRAM_BOT_USERNAME","NexusStoreBD_bot").strip().lstrip("@")
SITE_URL=os.environ.get("SITE_URL","https://nexus-store-qahx.onrender.com").rstrip("/")
TG_CHANNEL="https://t.me/NEXUS_OFFICIAL_channel_1"
TG_HELP=os.environ.get("TELEGRAM_HELP_URL","https://t.me/RIYAJOFFICIALADMIN")
WELCOME_TEXT="✨ <b>স্বাগতম NEXUS STORE-এ!</b>\n━━━━━━━━━━━━━━\n🛍️ সব গেমের টপ-আপ এক জায়গায়\n⚡ দ্রুত ডেলিভারি\n🔒 নিরাপদ পেমেন্ট: বিকাশ, নগদ, রকেট\n💬 সার্বক্ষণিক কাস্টমার সাপোর্ট\n━━━━━━━━━━━━━━\n👇 নিচের বাটন থেকে বেছে নিন"

def tg_api(method,payload=None):
    if not TG_TOKEN: return None
    try:
        req=urllib.request.Request(f"https://api.telegram.org/bot{TG_TOKEN}/{method}",
            data=json.dumps(payload or {}).encode(),headers={"Content-Type":"application/json"})
        with urllib.request.urlopen(req,timeout=15) as r: return json.loads(r.read().decode())
    except Exception:
        app.logger.exception("Telegram API failed: "+method); return None

def tg_keyboard():
    def b(text,style): return {"text":text,"style":style}
    return {"keyboard":[
        [b("🛍️ দোকান খুলুন","success")],
        [b("🪪 আমার অ্যাকাউন্ট","danger"),b("💸 Add Money","primary")],
        [b("🧾 আমার অর্ডার","primary"),b("📲 Download App","primary")],
        [b("💬 সাহায্য","primary"),b("🔔 আমাদের চ্যানেল","primary")],
        [{"text":"🚀 Mini App","style":"success","web_app":{"url":SITE_URL}}],
    ],"resize_keyboard":True,"is_persistent":True}

def tg_send(chat,text,inline=None,keyboard=True):
    p={"chat_id":chat,"text":text,"parse_mode":"HTML"}
    if inline: p["reply_markup"]={"inline_keyboard":inline}
    elif keyboard: p["reply_markup"]=tg_keyboard()
    return tg_api("sendMessage",p)

def tg_photo(chat,image,caption,inline=None):
    markup={"inline_keyboard":inline} if inline else tg_keyboard()
    if image.startswith("data:image") and "," in image:
        try:
            raw=base64.b64decode(image.split(",",1)[1]); boundary="----nexus"+secrets.token_hex(8); body=b""
            for name,val in [("chat_id",str(chat)),("caption",caption),("parse_mode","HTML"),("reply_markup",json.dumps(markup))]:
                body+=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n").encode()
            body+=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"logo.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n").encode()+raw+f"\r\n--{boundary}--\r\n".encode()
            req=urllib.request.Request(f"https://api.telegram.org/bot{TG_TOKEN}/sendPhoto",data=body,headers={"Content-Type":f"multipart/form-data; boundary={boundary}"})
            with urllib.request.urlopen(req,timeout=20) as r: return json.loads(r.read().decode())
        except Exception: app.logger.exception("Photo failed"); return None
    if image.startswith("http"):
        return tg_api("sendPhoto",{"chat_id":chat,"photo":image,"caption":caption,"parse_mode":"HTML","reply_markup":markup})
    return None

def tg_notify_member(member_id,text):
    def run():
        try:
            with database() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT telegram_id FROM members WHERE id=%s",(member_id,)); row=cur.fetchone()
            if row and row["telegram_id"]: tg_send(int(row["telegram_id"]),text)
        except Exception: app.logger.exception("Bot notify failed")
    threading.Thread(target=run,daemon=True).start()

def tg_broadcast(text):
    def run():
        try:
            with database() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT telegram_id FROM members WHERE telegram_id IS NOT NULL AND status='active'")
                    ids=[r["telegram_id"] for r in cur.fetchall()]
            for tid in ids:
                tg_send(int(tid),text); time.sleep(0.05)
        except Exception: app.logger.exception("Bot broadcast failed")
    threading.Thread(target=run,daemon=True).start()

def tg_broadcast_photo(image,text):
    def run():
        try:
            with database() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT telegram_id FROM members WHERE telegram_id IS NOT NULL AND status='active'")
                    ids=[r["telegram_id"] for r in cur.fetchall()]
            for tid in ids:
                if not image or not tg_photo(int(tid),image,text[:1024]):
                    tg_send(int(tid),text)
                time.sleep(0.05)
        except Exception: app.logger.exception("Bot photo broadcast failed")
    threading.Thread(target=run,daemon=True).start()

def tg_esc(t):
    return str(t).replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")

def tg_banner(chat):
    image=""
    try:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT image FROM banner_thumbnails ORDER BY id DESC LIMIT 1")
                row=cur.fetchone(); image=row["image"] if row else ""
    except Exception: pass
    if image.startswith("data:image") and "," in image:
        try:
            raw=base64.b64decode(image.split(",",1)[1])
            boundary="----nexus"+secrets.token_hex(8)
            body=b""
            for name,val in [("chat_id",str(chat)),("caption",WELCOME_TEXT),("parse_mode","HTML"),("reply_markup",json.dumps(tg_keyboard()))]:
                body+=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n").encode()
            body+=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"banner.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n").encode()+raw+f"\r\n--{boundary}--\r\n".encode()
            req=urllib.request.Request(f"https://api.telegram.org/bot{TG_TOKEN}/sendPhoto",data=body,
                headers={"Content-Type":f"multipart/form-data; boundary={boundary}"})
            with urllib.request.urlopen(req,timeout=20) as r: return json.loads(r.read().decode())
        except Exception: app.logger.exception("Banner photo failed")
    elif image.startswith("http"):
        return tg_api("sendPhoto",{"chat_id":chat,"photo":image,"caption":WELCOME_TEXT,"parse_mode":"HTML","reply_markup":tg_keyboard()})
    return tg_send(chat,WELCOME_TEXT)

def tg_member(user):
    tid=str(user.get("id")); name=(str(user.get("first_name",""))+" "+str(user.get("last_name",""))).strip() or "Member"
    uname=str(user.get("username","") or "")
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("ALTER TABLE members ADD COLUMN IF NOT EXISTS telegram_id TEXT")
            cur.execute("ALTER TABLE members ADD COLUMN IF NOT EXISTS telegram_username TEXT")
            cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_members_telegram ON members(telegram_id) WHERE telegram_id IS NOT NULL")
            cur.execute("SELECT * FROM members WHERE telegram_id=%s",(tid,)); m=cur.fetchone()
            if not m:
                base="".join(c for c in (uname or ("tg"+tid)) if c.isalnum() or c=="_")[:24] or "member"
                username=base; n=1
                while True:
                    cur.execute("SELECT id FROM members WHERE LOWER(username)=LOWER(%s)",(username,))
                    if not cur.fetchone(): break
                    n+=1; username=base+str(n)
                cur.execute("INSERT INTO members(name,username,password_hash,telegram_id,telegram_username) VALUES(%s,%s,%s,%s,%s) RETURNING *",
                    (name,username,generate_password_hash(secrets.token_urlsafe(32)),tid,uname))
                m=cur.fetchone(); public=f"NXS-{10000+m['id']}"
                cur.execute("SELECT id FROM members WHERE member_id=%s AND id<>%s",(public,m["id"]))
                if cur.fetchone(): public=f"NXS-{10000+m['id']}-{m['id']}"
                cur.execute("UPDATE members SET member_id=%s WHERE id=%s RETURNING *",(public,m["id"])); m=cur.fetchone()
            else:
                cur.execute("UPDATE members SET telegram_username=%s WHERE id=%s",(uname,m["id"]))
            cur.execute("INSERT INTO wallets(member_id,balance) VALUES(%s,0) ON CONFLICT(member_id) DO NOTHING",(m["id"],))
            cur.execute("SELECT balance FROM wallets WHERE member_id=%s",(m["id"],)); m["balance"]=cur.fetchone()["balance"]
    return m

def tg_state(chat,data=None,clear=False):
    with database() as conn:
        with conn.cursor() as cur:
            cur.execute("CREATE TABLE IF NOT EXISTS bot_state(chat_id BIGINT PRIMARY KEY,state JSONB NOT NULL DEFAULT '{}')")
            cur.execute("ALTER TABLE bot_state ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW()")
            if clear: cur.execute("DELETE FROM bot_state WHERE chat_id=%s",(chat,)); return {}
            if data is not None:
                cur.execute("INSERT INTO bot_state(chat_id,state,updated_at) VALUES(%s,%s,NOW()) ON CONFLICT(chat_id) DO UPDATE SET state=EXCLUDED.state,updated_at=NOW()",(chat,json.dumps(data))); return data
            cur.execute("SELECT state FROM bot_state WHERE chat_id=%s",(chat,)); row=cur.fetchone()
            return row["state"] if row else {}

def tg_games():
    cat=merged_catalog(); return [(g,p) for g,p in cat.items() if p]

def tg_shop(chat):
    games=tg_games(); rows=[]
    for i in range(0,len(games),2):
        rows.append([{"text":"🎮 "+games[j][0],"callback_data":f"g:{j}"} for j in range(i,min(i+2,len(games)))])
    tg_send(chat,"🛍️ <b>দোকান</b>\nগেম বেছে নিন 👇",inline=rows)

def tg_packages(chat,gi):
    games=tg_games()
    if gi>=len(games): return tg_shop(chat)
    game,pkgs=games[gi]; stock=set(stock_out_list())
    items=sorted(pkgs.items(),key=lambda x:Decimal(str(x[1])))
    rows=[]
    for i,(name,price) in enumerate(items):
        out=(game+"|"+name) in stock
        rows.append([{"text":(("❌ " if out else "💎 ")+f"{name} — ৳{Decimal(str(price)):g}"+(" (Stock Out)" if out else "")),"callback_data":f"p:{gi}:{i}"}])
    rows.append([{"text":"⬅️ সব গেম","callback_data":"shop"}])
    caption=f"🎮 <b>{game}</b>\nপ্যাকেজ বেছে নিন 👇"
    g=next((x for x in game_settings() if x["name"]==game),None)
    if g and g.get("logo") and tg_photo(chat,g["logo"],caption,inline=rows): return
    tg_send(chat,caption,inline=rows)

def tg_payment_options(chat,member,st):
    amount=Decimal(str(st["amount"])); balance=Decimal(str(member["balance"]))
    rows=[[{"text":f"👛 Wallet Pay (৳{balance:g})","callback_data":"pay:wallet"},
           {"text":"⚡ Instant Pay","callback_data":"pay:instant"}],
          [{"text":"❌ বাতিল","callback_data":"cancel"}]]
    tg_send(chat,f"🧾 <b>{st['game']}</b>\n💎 {st['package']}\n👤 {tg_esc(st['player_id'])}\n💰 দাম: <b>৳{amount:g}</b>\n\n3️⃣ <b>Select Payment</b>\nChoose how you want to pay 👇",inline=rows)

def tg_add_money_start(chat,suggested=None):
    tg_state(chat,{"step":"add_amount"})
    extra=f"\nআপনার দরকার অন্তত <b>৳{suggested:g}</b>।" if suggested else ""
    tg_send(chat,f"💸 <b>Add Money</b>{extra}\nসর্বনিম্ন ২০০ টাকা।\n\nকত টাকা যোগ করবেন, লিখে পাঠান 👇",keyboard=False)

def tg_method_rows(prefix):
    rows=[]
    for method,label in [("bkash","বিকাশ"),("nagad","নগদ"),("rocket","রকেট")]:
        if payment_number(method): rows.append([{"text":f"📱 {label}","callback_data":prefix+method}])
    return rows

def tg_handle_text(chat,user,text):
    member=tg_member(user)
    if member["status"]!="active": return tg_send(chat,"⛔ আপনার অ্যাকাউন্ট বন্ধ আছে। সাহায্যের জন্য Admin-কে জানান।")
    st=tg_state(chat)
    if text.startswith("/start") or text=="🏠 মেনু":
        tg_state(chat,clear=True); return tg_banner(chat)
    buttons={"🛍️ দোকান খুলুন":"shop","🪪 আমার অ্যাকাউন্ট":"account","💸 Add Money":"add","🧾 আমার অর্ডার":"orders","📲 Download App":"app","💬 সাহায্য":"help","🔔 আমাদের চ্যানেল":"channel"}
    if text in buttons:
        tg_state(chat,clear=True); act=buttons[text]
        if act=="shop": return tg_shop(chat)
        if act=="account":
            return tg_send(chat,f"🪪 <b>আমার অ্যাকাউন্ট</b>\n━━━━━━━━━━━━━━\n👤 নাম: {member['name']}\n🆔 Member ID: {member.get('member_id') or ''}\n📛 ইউজারনেম: @{member.get('telegram_username') or member['username']}\n💸 ওয়ালেট ব্যালেন্স: <b>৳{Decimal(str(member['balance'])):g}</b>")
        if act=="add": return tg_add_money_start(chat)
        if act=="orders":
            with database() as conn:
                with conn.cursor() as cur:
                    expire_instant_orders(cur)
                    cur.execute("SELECT * FROM orders WHERE member_id=%s ORDER BY id DESC LIMIT 10",(member["id"],)); rows=cur.fetchall()
            if not rows: return tg_send(chat,"🧾 এখনো কোনো অর্ডার নেই।\n🛍️ দোকান থেকে অর্ডার করুন।")
            icon={"pending":"⏳ Pending","approved":"✅ Approved","rejected":"❌ Rejected"}
            lines=["🧾 <b>আমার অর্ডার</b>","━━━━━━━━━━━━━━"]
            for o in rows: lines.append(f"#{o['id']} 🎮 {o['game']}\n💎 {o['package_name']} — ৳{Decimal(str(o['amount'])):g}\n{icon.get(o['status'],o['status'])}")
            return tg_send(chat,"\n\n".join(lines))
        if act=="app":
            tg_send(chat,"📲 <b>NEXUS STORE App</b>\nনিচের বাটনে চাপ দিয়ে APK ডাউনলোড করে ইনস্টল করুন 👇",
                inline=[[{"text":"📲 APK ডাউনলোড করুন","url":SITE_URL+"/nexus-store-v2.apk"}]])
            path=os.path.join(BASE_DIR,"nexus-store-v2.apk")
            if os.path.exists(path) and os.path.getsize(path)<49*1024*1024:
                try:
                    raw=open(path,"rb").read(); boundary="----nexus"+secrets.token_hex(8); body=b""
                    for name,val in [("chat_id",str(chat)),("caption","📲 NEXUS STORE App")]:
                        body+=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{val}\r\n").encode()
                    body+=(f"--{boundary}\r\nContent-Disposition: form-data; name=\"document\"; filename=\"nexus-store-v2.apk\"\r\nContent-Type: application/vnd.android.package-archive\r\n\r\n").encode()+raw+f"\r\n--{boundary}--\r\n".encode()
                    req=urllib.request.Request(f"https://api.telegram.org/bot{TG_TOKEN}/sendDocument",data=body,headers={"Content-Type":f"multipart/form-data; boundary={boundary}"})
                    with urllib.request.urlopen(req,timeout=60) as r: return json.loads(r.read().decode())
                except Exception: app.logger.exception("APK send failed")
            return None
        if act=="help":
            return tg_send(chat,"💬 <b>সাহায্য</b>\nনিচের বাটনে চাপ দিয়ে সরাসরি কথা বলুন 👇",inline=[[{"text":"💬 Admin-কে মেসেজ করুন","url":TG_HELP}]])
        if act=="channel":
            return tg_send(chat,"🔔 <b>আমাদের চ্যানেল</b>\nঅফার আর আপডেট সবার আগে পেতে জয়েন করুন 👇",inline=[[{"text":"🔔 চ্যানেলে যান","url":TG_CHANNEL}]])
    step=st.get("step")
    if step=="field":
        if not text.strip(): return tg_send(chat,"⚠️ খালি রাখা যাবে না। লিখে পাঠান 👇",keyboard=False)
        st["values"].append(text.strip()[:300]); st["idx"]+=1
        if st["idx"]<len(st["fields"]):
            tg_state(chat,st)
            return tg_send(chat,f"👤 আপনার <b>{st['fields'][st['idx']][1]}</b> লিখে পাঠান 👇",keyboard=False)
        parts=[f"{label}: {val}" for (key,label),val in zip(st["fields"],st["values"])]
        st["player_id"]=parts[0].split(": ",1)[1] if len(parts)==1 and st["fields"][0][0]=="id" else "\n".join(parts)
        st["step"]="pay"; tg_state(chat,st)
        return tg_payment_options(chat,member,st)
    if step=="add_amount":
        try: amount=Decimal(text.replace(",","").strip())
        except Exception: return tg_send(chat,"⚠️ শুধু টাকার পরিমাণ লিখুন। যেমন: 200",keyboard=False)
        if amount<MIN_ADD_MONEY_AMOUNT: return tg_send(chat,"⚠️ রিকোয়েস্ট দেওয়া যাবে না। সর্বনিম্ন Add Money ২০০ টাকা।\nআবার পরিমাণ লিখুন 👇",keyboard=False)
        if amount>MAX_ADD_MONEY_AMOUNT: return tg_send(chat,"⚠️ সর্বোচ্চ Add Money ১০০০০০ টাকা।",keyboard=False)
        st={"step":"add_method","amount":str(amount)}; tg_state(chat,st)
        return tg_send(chat,f"💸 <b>৳{amount:g}</b> Add Money\nকোন মাধ্যমে পাঠাবেন? 👇",inline=tg_method_rows("am:"))
    if step in ("add_txn","order_txn"):
        txn=text.strip()
        if not (4<=len(txn)<=100): return tg_send(chat,"⚠️ Transaction ID ঠিকমতো লিখুন 👇",keyboard=False)
        try:
            with database() as conn:
                with conn.cursor() as cur:
                    if step=="add_txn":
                        cur.execute("INSERT INTO add_money_requests(member_id,amount,method,transaction_id) VALUES(%s,%s,%s,%s) RETURNING id",
                            (member["id"],Decimal(st["amount"]),st["method"],txn)); rid=cur.fetchone()["id"]
                        msg=f"✅ <b>Add Money রিকোয়েস্ট পাঠানো হয়েছে!</b>\n🧾 রিকোয়েস্ট #{rid}\n💸 ৳{Decimal(st['amount']):g} ({st['method']})\n⏳ Admin যাচাই করলেই ওয়ালেটে টাকা যোগ হবে।"
                    else:
                        expire_instant_orders(cur)
                        cur.execute("""UPDATE orders SET instant_method=%s,transaction_id=%s WHERE id=%s AND member_id=%s
                            AND status='pending' AND transaction_id IS NULL AND expires_at>NOW() RETURNING id""",
                            (st["method"],txn,st["order_id"],member["id"])); row=cur.fetchone()
                        if not row: msg="⚠️ সময় শেষ হয়ে গেছে, অর্ডার বাতিল হয়েছে। নতুন করে অর্ডার করুন।"
                        else: msg=f"✅ <b>অর্ডার পাঠানো হয়েছে!</b>\n🧾 অর্ডার #{row['id']}\n⏳ Admin যাচাই করে ডেলিভারি দিবে।"
            tg_state(chat,clear=True); return tg_send(chat,msg)
        except psycopg.errors.UniqueViolation:
            return tg_send(chat,"⚠️ এই Transaction ID আগেই দেওয়া হয়েছে। ঠিকটা লিখুন 👇",keyboard=False)
    return tg_send(chat,"👇 নিচের বাটন থেকে বেছে নিন।")

def tg_handle_callback(cb):
    chat=cb["message"]["chat"]["id"]; user=cb["from"]; data=cb.get("data","")
    tg_api("answerCallbackQuery",{"callback_query_id":cb["id"]})
    member=tg_member(user)
    if member["status"]!="active": return tg_send(chat,"⛔ আপনার অ্যাকাউন্ট বন্ধ আছে।")
    if data=="shop": tg_state(chat,clear=True); return tg_shop(chat)
    if data=="cancel": tg_state(chat,clear=True); return tg_send(chat,"❌ বাতিল করা হয়েছে।")
    if data.startswith("g:"): return tg_packages(chat,int(data[2:]))
    if data.startswith("p:"):
        _,gi,pi=data.split(":"); games=tg_games(); game,pkgs=games[int(gi)]
        items=sorted(pkgs.items(),key=lambda x:Decimal(str(x[1]))); name,price=items[int(pi)]
        if game+"|"+name in stock_out_list(): return tg_send(chat,"❌ দুঃখিত, এই প্যাকেজটা এখন Stock Out। অন্য প্যাকেজ বেছে নিন।")
        g=next((x for x in game_settings() if x["name"]==game),None)
        label=((g.get("player_label") if g else None) or "Player ID").replace("*","").strip()
        fields=[]
        if not g or g.get("need_id",True): fields.append(["id",label])
        if g and g.get("need_password"): fields.append(["password","Password"])
        if g and g.get("need_whatsapp"): fields.append(["whatsapp","WhatsApp"])
        if g and g.get("need_video"): fields.append(["video","Video Link"])
        if not fields: fields=[["id",label]]
        st={"step":"field","game":game,"package":name,"amount":str(price),"fields":fields,"values":[],"idx":0}; tg_state(chat,st)
        return tg_send(chat,f"🎮 <b>{game}</b>\n💎 {name} — ৳{Decimal(str(price)):g}\n\n👤 আপনার <b>{fields[0][1]}</b> লিখে পাঠান 👇",keyboard=False)
    if data.startswith("am:"):
        method=data[3:]; st=tg_state(chat); st.update({"step":"add_txn","method":method}); tg_state(chat,st)
        return tg_send(chat,f"📱 <b>{method.upper()}</b> নম্বর (Send Money):\n<code>{payment_number(method)}</code>\n💸 পরিমাণ: <b>৳{Decimal(st['amount']):g}</b>\n\nটাকা পাঠিয়ে Transaction ID লিখে পাঠান 👇",keyboard=False)
    if data.startswith("pay:"):
        method=data[4:]; st=tg_state(chat); amount=Decimal(str(st["amount"]))
        if method=="instant":
            rows=tg_method_rows("pay:"); rows.append([{"text":"⬅️ পিছনে","callback_data":"pay:back"}])
            return tg_send(chat,f"⚡ <b>Instant Pay</b>\n💰 পরিমাণ: <b>৳{amount:g}</b>\nকোন মাধ্যমে পাঠাবেন? 👇",inline=rows)
        if method=="back": return tg_payment_options(chat,member,st)
        if method=="wallet":
            with database() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT balance FROM wallets WHERE member_id=%s FOR UPDATE",(member["id"],))
                    balance=cur.fetchone()["balance"]
                    if balance<amount:
                        shortage=amount-balance; need=max(Decimal("200"),shortage)
                        tg_send(chat,f"⚠️ ওয়ালেটে টাকা কম আছে।\n💸 ব্যালেন্স: ৳{balance:g}\n💰 দাম: ৳{amount:g}\n➕ আরো লাগবে: <b>৳{shortage:g}</b>")
                        return tg_add_money_start(chat,need)
                    new_balance=balance-amount
                    cur.execute("UPDATE wallets SET balance=%s WHERE member_id=%s",(new_balance,member["id"]))
                    cur.execute("INSERT INTO orders(member_id,game,package_name,player_id,amount,payment_method) VALUES(%s,%s,%s,%s,%s,'wallet') RETURNING id",
                        (member["id"],st["game"],st["package"],st["player_id"],amount)); oid=cur.fetchone()["id"]
                    cur.execute("""INSERT INTO wallet_transactions(member_id,transaction_type,amount,balance_after,reference_type,reference_id,description)
                        VALUES(%s,'debit',%s,%s,'order_debit',%s,%s)""",(member["id"],amount,new_balance,oid,f"Order #{oid} - {st['game']} / {st['package']}"))
            tg_state(chat,clear=True)
            return tg_send(chat,f"✅ <b>অর্ডার হয়ে গেছে!</b>\n🧾 অর্ডার #{oid}\n🎮 {st['game']} — {st['package']}\n💸 বাকি ব্যালেন্স: ৳{new_balance:g}\n⏳ Admin ডেলিভারি দিলেই পেয়ে যাবেন।")
        with database() as conn:
            with conn.cursor() as cur:
                expire_instant_orders(cur)
                cur.execute("""INSERT INTO orders(member_id,game,package_name,player_id,amount,payment_method,expires_at)
                    VALUES(%s,%s,%s,%s,%s,'instant',NOW()+INTERVAL '15 minutes') RETURNING id""",
                    (member["id"],st["game"],st["package"],st["player_id"],amount)); oid=cur.fetchone()["id"]
        st.update({"step":"order_txn","method":method,"order_id":oid}); tg_state(chat,st)
        return tg_send(chat,f"📱 <b>{method.upper()}</b> নম্বর (Send Money):\n<code>{payment_number(method)}</code>\n💰 পরিমাণ: <b>৳{amount:g}</b>\n⏰ ১৫ মিনিটের ভিতরে পাঠান।\n\nটাকা পাঠিয়ে Transaction ID লিখে পাঠান 👇",keyboard=False)

@app.post("/api/telegram/webhook/<secret>")
def telegram_webhook(secret):
    if not TG_TOKEN or secret!=hashlib.sha256(TG_TOKEN.encode()).hexdigest()[:32]:
        return jsonify({"ok":False}),403
    create_tables(); update=request_json()
    try:
        if "callback_query" in update: tg_handle_callback(update["callback_query"])
        elif "message" in update:
            msg=update["message"]
            if msg.get("text"): tg_handle_text(msg["chat"]["id"],msg["from"],msg["text"].strip())
    except Exception: app.logger.exception("Telegram webhook failed")
    return jsonify({"ok":True})

def tg_setup():
    if not TG_TOKEN: return
    secret=hashlib.sha256(TG_TOKEN.encode()).hexdigest()[:32]
    tg_api("setWebhook",{"url":f"{SITE_URL}/api/telegram/webhook/{secret}","allowed_updates":["message","callback_query"]})
    tg_api("setChatMenuButton",{"menu_button":{"type":"web_app","text":"Mini App","web_app":{"url":SITE_URL}}})
    tg_api("setMyCommands",{"commands":[{"command":"start","description":"দোকান খুলুন"}]})

def tg_login_member(user):
    current=get_member()
    if current:
        with database() as conn:
            with conn.cursor() as cur:
                cur.execute("ALTER TABLE members ADD COLUMN IF NOT EXISTS telegram_id TEXT")
                cur.execute("SELECT id FROM members WHERE telegram_id=%s AND id<>%s",(str(user["id"]),current["id"]))
                if not cur.fetchone():
                    cur.execute("UPDATE members SET telegram_id=%s,telegram_username=%s WHERE id=%s",
                        (str(user["id"]),str(user.get("username","") or ""),current["id"]))
                    return current
    return tg_member(user)

@app.post("/api/auth/telegram")
def telegram_login():
    if not TG_TOKEN: return jsonify({"error":"Telegram login is not set up yet"}),503
    data=dict(request_json()); given=str(data.pop("hash",""))
    check="\n".join(f"{k}={data[k]}" for k in sorted(data))
    secret=hashlib.sha256(TG_TOKEN.encode()).digest()
    if not hmac.compare_digest(hmac.new(secret,check.encode(),hashlib.sha256).hexdigest(),given):
        return jsonify({"error":"Invalid Telegram login"}),401
    if time.time()-int(data.get("auth_date",0))>86400: return jsonify({"error":"Telegram login expired"}),401
    member=tg_login_member(data)
    if member["status"]!="active": return jsonify({"error":"Your account is banned"}),403
    token=create_session("member_sessions",member["id"])
    resp=make_response(jsonify({"success":True,"message":"Login successful"}))
    return set_cookie(resp,MEMBER_COOKIE,token,365*24*60*60)

@app.post("/api/auth/telegram-miniapp")
def telegram_miniapp_login():
    if not TG_TOKEN: return jsonify({"error":"Telegram login is not set up yet"}),503
    init_data=str(request_json().get("init_data",""))
    pairs=dict(urllib.parse.parse_qsl(init_data)); given=pairs.pop("hash","")
    check="\n".join(f"{k}={pairs[k]}" for k in sorted(pairs))
    secret=hmac.new(b"WebAppData",TG_TOKEN.encode(),hashlib.sha256).digest()
    if not hmac.compare_digest(hmac.new(secret,check.encode(),hashlib.sha256).hexdigest(),given):
        return jsonify({"error":"Invalid Telegram login"}),401
    user=json.loads(pairs.get("user","{}"))
    member=tg_login_member(user)
    if member["status"]!="active": return jsonify({"error":"Your account is banned"}),403
    token=create_session("member_sessions",member["id"])
    resp=make_response(jsonify({"success":True,"message":"Login successful"}))
    return set_cookie(resp,MEMBER_COOKIE,token,365*24*60*60)

def tg_timeout_watcher():
    while True:
        time.sleep(60)
        if not TG_TOKEN: continue
        try:
            create_tables()
            with database() as conn:
                with conn.cursor() as cur:
                    cur.execute("CREATE TABLE IF NOT EXISTS bot_state(chat_id BIGINT PRIMARY KEY,state JSONB NOT NULL DEFAULT '{}')")
                    cur.execute("ALTER TABLE bot_state ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW()")
                    cur.execute("UPDATE bot_state SET updated_at=NOW() WHERE updated_at IS NULL")
                    cur.execute("""SELECT o.id,o.game,o.package_name,o.amount,m.telegram_id FROM orders o
                        JOIN members m ON m.id=o.member_id
                        WHERE o.payment_method='instant' AND o.status='pending' AND o.transaction_id IS NULL
                        AND o.expires_at IS NOT NULL AND o.expires_at<NOW()""")
                    expired=cur.fetchall()
                    expire_instant_orders(cur)
                    for o in expired:
                        if o["telegram_id"]:
                            cur.execute("DELETE FROM bot_state WHERE chat_id=%s AND state->>'order_id'=%s",(int(o["telegram_id"]),str(o["id"])))
                    cur.execute("SELECT chat_id,state FROM bot_state WHERE updated_at<NOW()-INTERVAL '15 minutes'")
                    stale=cur.fetchall()
                    cur.execute("DELETE FROM bot_state WHERE updated_at<NOW()-INTERVAL '15 minutes'")
            for o in expired:
                if o["telegram_id"]:
                    tg_send(int(o["telegram_id"]),f"⏰ <b>Time Out!</b>\n🧾 অর্ডার #{o['id']} অটো Reject হয়ে গেছে।\n🎮 {o['game']} — {o['package_name']} (৳{Decimal(str(o['amount'])):g})\n১৫ মিনিটের ভিতরে পেমেন্ট শেষ হয়নি। আবার অর্ডার করতে 🛍️ দোকান খুলুন।")
            for row in stale:
                st=row["state"] or {}; step=st.get("step","")
                if step.startswith("add_"):
                    tg_send(row["chat_id"],"⏰ <b>Time Out!</b>\n💸 Add Money অটো Reject হয়ে গেছে।\n১৫ মিনিটের ভিতরে শেষ হয়নি। আবার করতে 💸 Add Money চাপ দিন।")
                elif step in ("field","pay","order_txn"):
                    tg_send(row["chat_id"],f"⏰ <b>Time Out!</b>\n🧾 অর্ডার অটো Reject হয়ে গেছে।\n🎮 {st.get('game','')} — {st.get('package','')}\n১৫ মিনিটের ভিতরে শেষ হয়নি। আবার অর্ডার করতে 🛍️ দোকান খুলুন।")
        except Exception: app.logger.exception("Timeout watcher failed")

threading.Thread(target=tg_setup,daemon=True).start()
threading.Thread(target=tg_timeout_watcher,daemon=True).start()


# ================= ERRORS =================
@app.errorhandler(404)
def not_found(error):
    return jsonify({"error":"Page not found"}), 404

@app.errorhandler(500)
def server_error(error):
    app.logger.exception("Internal server error")
    return jsonify({"error":"Internal server error"}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 10000)))
