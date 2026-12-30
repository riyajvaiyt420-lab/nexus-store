
import os
from flask import Flask, jsonify, send_from_directory
import psycopg

app = Flask(__name__, static_folder=None)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


@app.get("/")
def home():
    return send_from_directory(BASE_DIR, "index.html")


@app.get("/admin.html")
def admin_page():
    return send_from_directory(BASE_DIR, "admin.html")


@app.get("/style.css")
def stylesheet():
    return send_from_directory(BASE_DIR, "style.css")


@app.get("/api/health")
def health():
    database_url = os.environ.get("DATABASE_URL")

    if not database_url:
        return jsonify({
            "status": "online",
            "service": "NEXUS STORE",
            "database": "not_configured"
        }), 503

    try:
        with psycopg.connect(
            database_url,
            connect_timeout=5
        ) as conn:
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
        app.logger.exception("Database connection failed")
        return jsonify({
            "status": "online",
            "service": "NEXUS STORE",
            "database": "error",
            "message": "Database connection failed"
        }), 503


@app.errorhandler(404)
def not_found(error):
    return jsonify({"error": "Page not found"}), 404


@app.errorhandler(500)
def server_error(error):
    return jsonify({"error": "Internal server error"}), 500


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 10000))
    )
