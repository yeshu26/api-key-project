import secrets
import sqlite3
import hashlib
import time
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, request, jsonify, g

app = Flask(__name__)
DB = "api_keys.db"

# how long a key stays valid after creation
KEY_EXPIRY_DAYS = 36500

# how many requests a key can make per minute
RATE_LIMIT_PER_MINUTE = 10

# in-memory store for rate limiting: {key_hash: [timestamps]}
request_log = {}


def hash_key(raw_key):
    """Turn a raw key into a hash for storage/lookup, never store raw keys."""
    return hashlib.sha256(raw_key.encode()).hexdigest()


def get_db():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    db = get_db()
    db.execute("""
        CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_name TEXT NOT NULL,
            key_hash TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP NOT NULL,
            revoked INTEGER DEFAULT 0
        )
    """)
    db.commit()
    db.close()


init_db()


@app.route("/generate-key", methods=["POST"])
def generate_key():
    data = request.get_json()
    user_name = data.get("user_name")
    if not user_name:
        return jsonify({"error": "user_name is required"}), 400

    raw_key = secrets.token_hex(24)
    key_hash = hash_key(raw_key)
    expires_at = datetime.utcnow() + timedelta(days=KEY_EXPIRY_DAYS)

    db = get_db()
    db.execute(
        "INSERT INTO api_keys (user_name, key_hash, expires_at) VALUES (?, ?, ?)",
        (user_name, key_hash, expires_at)
    )
    db.commit()
    db.close()

    # raw_key is only ever shown here, once. It cannot be recovered later.
    return jsonify({
        "user_name": user_name,
        "api_key": raw_key,
        "expires_at": expires_at.isoformat(),
        "note": "Save this key now, it will not be shown again."
    })


def require_api_key(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        raw_key = request.headers.get("X-API-Key")
        if not raw_key:
            return jsonify({"error": "Missing API key"}), 401

        key_hash = hash_key(raw_key)

        db = get_db()
        row = db.execute(
            "SELECT * FROM api_keys WHERE key_hash = ?", (key_hash,)
        ).fetchone()
        db.close()

        if not row:
            return jsonify({"error": "Invalid API key"}), 403

        if row["revoked"]:
            return jsonify({"error": "This API key has been revoked"}), 403

        expires_at = datetime.fromisoformat(row["expires_at"])
        if datetime.utcnow() > expires_at:
            return jsonify({"error": "This API key has expired"}), 403

        # --- rate limiting ---
        now = time.time()
        window_start = now - 60  # 1 minute window
        timestamps = request_log.get(key_hash, [])
        timestamps = [t for t in timestamps if t > window_start]

        if len(timestamps) >= RATE_LIMIT_PER_MINUTE:
            return jsonify({"error": "Rate limit exceeded. Try again shortly."}), 429

        timestamps.append(now)
        request_log[key_hash] = timestamps
        # --- end rate limiting ---

        g.user_name = row["user_name"]
        g.key_hash = key_hash
        return f(*args, **kwargs)
    return decorated


@app.route("/protected-data", methods=["GET"])
@require_api_key
def protected_data():
    return jsonify({"message": f"Hello {g.user_name}, you accessed protected data!"})


@app.route("/keys/<user_name>", methods=["GET"])
def list_keys(user_name):
    """List all keys for a user (without revealing the raw key, only metadata)."""
    db = get_db()
    rows = db.execute(
        "SELECT id, user_name, created_at, expires_at, revoked FROM api_keys WHERE user_name = ?",
        (user_name,)
    ).fetchall()
    db.close()

    keys = [dict(row) for row in rows]
    return jsonify({"user_name": user_name, "keys": keys})


@app.route("/keys/<int:key_id>/revoke", methods=["POST"])
def revoke_key(key_id):
    """Revoke a key by its database id (shown in /keys/<user_name>)."""
    db = get_db()
    result = db.execute("UPDATE api_keys SET revoked = 1 WHERE id = ?", (key_id,))
    db.commit()
    db.close()

    if result.rowcount == 0:
        return jsonify({"error": "Key id not found"}), 404

    return jsonify({"message": f"Key {key_id} has been revoked"})


if __name__ == "__main__":
    app.run(debug=false)