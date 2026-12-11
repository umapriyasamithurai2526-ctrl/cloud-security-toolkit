"""Cloud Security Toolkit - Flask backend.
Simulates common cloud-security controls: authentication, encryption,
config scanning, firewall rules and audit logging."""
import ipaddress
import json
import os
import re
import sqlite3
import time
from functools import wraps

from cryptography.fernet import Fernet, InvalidToken
from flask import Flask, g, jsonify, request, send_from_directory
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FRONTEND_DIR = os.path.join(BASE_DIR, "..", "frontend")
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "security.db"))
KEY_PATH = os.path.join(BASE_DIR, "secret.key")

MAX_FAILED = 5
LOCK_SECONDS = 60

app = Flask(__name__, static_folder=None)


# ---------- secrets ----------
def load_key(path, make):
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(make())
    with open(path, "rb") as f:
        return f.read()


import secrets  # noqa: E402

app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or load_key(
    os.path.join(BASE_DIR, "app.secret"), lambda: secrets.token_hex(32).encode()
).decode()
fernet = Fernet(load_key(KEY_PATH, Fernet.generate_key))
signer = URLSafeTimedSerializer(app.config["SECRET_KEY"])


# ---------- database ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    db = g.pop("db", None)
    if db:
        db.close()


def init_db():
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            failed INTEGER DEFAULT 0,
            locked_until REAL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS rules(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            port INTEGER NOT NULL,
            protocol TEXT NOT NULL,
            source TEXT NOT NULL,
            action TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS logs(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT DEFAULT CURRENT_TIMESTAMP,
            username TEXT, event TEXT, ip TEXT);
        """
    )
    db.commit()
    # Demo account so you can log in immediately
    if not db.execute("SELECT 1 FROM users WHERE username='demo'").fetchone():
        db.execute(
            "INSERT INTO users(username,password_hash) VALUES(?,?)",
            ("demo", generate_password_hash("Demo@12345", method="pbkdf2:sha256")),
        )
        db.commit()
    db.close()


def log(event, username="-"):
    db = get_db()
    db.execute(
        "INSERT INTO logs(username,event,ip) VALUES(?,?,?)",
        (username, event, request.remote_addr),
    )
    db.commit()


# ---------- security headers / CORS ----------
@app.before_request
def preflight():
    if request.method == "OPTIONS":
        return ("", 204)


@app.errorhandler(Exception)
def on_error(e):
    from werkzeug.exceptions import HTTPException
    if isinstance(e, HTTPException):
        return jsonify(error=e.description), e.code
    app.logger.exception(e)
    return jsonify(error="Internal server error."), 500


@app.after_request
def headers(resp):
    # Token-based auth (no cookies) so a permissive CORS policy is safe for this demo.
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'"
    )
    return resp


# ---------- auth ----------
def auth_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        token = request.headers.get("Authorization", "").replace("Bearer ", "")
        try:
            data = signer.loads(token, max_age=3600)
        except (BadSignature, SignatureExpired):
            return jsonify(error="Session expired or invalid. Please log in again."), 401
        g.user = data
        return fn(*a, **kw)

    return wrapper


def password_report(pw):
    checks = {
        "At least 8 characters": len(pw) >= 8,
        "12+ characters (better)": len(pw) >= 12,
        "Uppercase letter": bool(re.search(r"[A-Z]", pw)),
        "Lowercase letter": bool(re.search(r"[a-z]", pw)),
        "Number": bool(re.search(r"\d", pw)),
        "Special character": bool(re.search(r"[^A-Za-z0-9]", pw)),
        "Not a common password": pw.lower()
        not in {"password", "123456", "12345678", "qwerty", "admin", "welcome", "password123"},
    }
    score = sum(checks.values())
    label = "Weak" if score <= 3 else "Medium" if score <= 5 else "Strong"
    return {"score": score, "max": len(checks), "label": label, "checks": checks}


@app.post("/api/password-check")
def password_check():
    pw = (request.get_json(silent=True) or {}).get("password", "")
    return jsonify(password_report(pw))


@app.post("/api/register")
def register():
    d = request.get_json(silent=True) or {}
    u, p = d.get("username", "").strip(), d.get("password", "")
    if not re.fullmatch(r"[A-Za-z0-9_]{3,20}", u):
        return jsonify(error="Username must be 3-20 characters (letters, numbers and underscore only)."), 400
    if password_report(p)["label"] == "Weak":
        return jsonify(error="Password is too weak. Use 8+ characters with uppercase, lowercase, a number and a special character."), 400
    db = get_db()
    try:
        db.execute(
            "INSERT INTO users(username,password_hash) VALUES(?,?)",
            (u, generate_password_hash(p, method="pbkdf2:sha256")),
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify(error="Username already exists."), 409
    log("REGISTER", u)
    return jsonify(message="Registered successfully! You can now log in.")


@app.post("/api/login")
def login():
    d = request.get_json(silent=True) or {}
    u, p = d.get("username", ""), d.get("password", "")
    db = get_db()
    row = db.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
    if row and row["locked_until"] > time.time():
        wait = int(row["locked_until"] - time.time())
        log("LOGIN_BLOCKED", u)
        return jsonify(error=f"Account locked due to too many failed attempts. Try again in {wait} seconds."), 429
    if not row or not check_password_hash(row["password_hash"], p):
        if row:
            failed = row["failed"] + 1
            locked = time.time() + LOCK_SECONDS if failed >= MAX_FAILED else 0
            db.execute(
                "UPDATE users SET failed=?, locked_until=? WHERE id=?",
                (0 if locked else failed, locked, row["id"]),
            )
            db.commit()
        log("LOGIN_FAILED", u)
        return jsonify(error="Invalid username or password"), 401
    db.execute("UPDATE users SET failed=0, locked_until=0 WHERE id=?", (row["id"],))
    db.commit()
    log("LOGIN_SUCCESS", u)
    token = signer.dumps({"id": row["id"], "username": u})
    return jsonify(token=token, username=u)


# ---------- encryption ----------
@app.post("/api/encrypt")
@auth_required
def encrypt():
    text = (request.get_json(silent=True) or {}).get("text", "")
    if not text:
        return jsonify(error="Please enter some text."), 400
    log("ENCRYPT", g.user["username"])
    return jsonify(result=fernet.encrypt(text.encode()).decode())


@app.post("/api/decrypt")
@auth_required
def decrypt():
    text = (request.get_json(silent=True) or {}).get("text", "")
    try:
        out = fernet.decrypt(text.encode()).decode()
    except (InvalidToken, ValueError):
        return jsonify(error="Invalid / tampered encrypted text"), 400
    log("DECRYPT", g.user["username"])
    return jsonify(result=out)


# ---------- config scanner ----------
def scan_config(cfg):
    findings = []

    def add(sev, msg, fix):
        findings.append({"severity": sev, "issue": msg, "fix": fix})

    if cfg.get("public_access"):
        add("CRITICAL", "Storage bucket is publicly accessible", "Block public access")
    if not cfg.get("encryption_at_rest"):
        add("HIGH", "Encryption at rest disabled", "Enable AES-256 / KMS encryption")
    if not cfg.get("encryption_in_transit"):
        add("HIGH", "Encryption in transit (HTTPS/TLS) disabled", "Enforce TLS 1.2+")
    if not cfg.get("mfa_enabled"):
        add("HIGH", "MFA not enabled for admin users", "Enable MFA for all users")
    if not cfg.get("logging_enabled"):
        add("MEDIUM", "Audit logging disabled", "Enable CloudTrail / audit logs")
    if not cfg.get("versioning_enabled"):
        add("LOW", "Versioning / backups disabled", "Enable versioning and backups")
    if cfg.get("root_access_keys"):
        add("CRITICAL", "Root account has access keys", "Delete root access keys")
    for rule in cfg.get("open_ports", []):
        try:
            port, cidr = int(rule["port"]), rule["cidr"]
            net = ipaddress.ip_network(cidr, strict=False)
        except (KeyError, ValueError, TypeError):
            add("LOW", f"Invalid port rule: {rule}", "Fix rule format")
            continue
        if net.prefixlen == 0 and port in (22, 3389, 3306, 5432, 27017, 6379):
            add("CRITICAL", f"Port {port} open to the whole internet ({cidr})",
                "Restrict to trusted IPs / VPN")
        elif net.prefixlen == 0:
            add("MEDIUM", f"Port {port} open to {cidr}", "Restrict source range")
    weights = {"CRITICAL": 30, "HIGH": 20, "MEDIUM": 10, "LOW": 5}
    score = max(0, 100 - sum(weights[f["severity"]] for f in findings))
    return {"score": score, "findings": findings}


@app.post("/api/scan")
@auth_required
def scan():
    cfg = request.get_json(silent=True)
    if not isinstance(cfg, dict):
        return jsonify(error="Please provide a valid JSON configuration."), 400
    log("CONFIG_SCAN", g.user["username"])
    return jsonify(scan_config(cfg))


# ---------- firewall ----------
@app.get("/api/firewall")
@auth_required
def fw_list():
    rows = get_db().execute(
        "SELECT id,port,protocol,source,action FROM rules WHERE user_id=?",
        (g.user["id"],),
    ).fetchall()
    return jsonify(rules=[dict(r) for r in rows])


@app.post("/api/firewall")
@auth_required
def fw_add():
    d = request.get_json(silent=True) or {}
    try:
        port = int(d.get("port"))
        assert 1 <= port <= 65535
        ipaddress.ip_network(d.get("source", ""), strict=False)
    except (TypeError, ValueError, AssertionError):
        return jsonify(error="Enter a valid port (1-65535) and source CIDR (e.g. 10.0.0.0/24)."), 400
    proto = d.get("protocol", "TCP").upper()
    action = d.get("action", "ALLOW").upper()
    if proto not in ("TCP", "UDP") or action not in ("ALLOW", "DENY"):
        return jsonify(error="Invalid protocol/action"), 400
    db = get_db()
    db.execute(
        "INSERT INTO rules(user_id,port,protocol,source,action) VALUES(?,?,?,?,?)",
        (g.user["id"], port, proto, d["source"], action),
    )
    db.commit()
    log(f"FIREWALL_ADD {action} {proto}/{port} {d['source']}", g.user["username"])
    return jsonify(message="Rule added")


@app.delete("/api/firewall/<int:rule_id>")
@auth_required
def fw_delete(rule_id):
    db = get_db()
    db.execute("DELETE FROM rules WHERE id=? AND user_id=?", (rule_id, g.user["id"]))
    db.commit()
    log(f"FIREWALL_DELETE {rule_id}", g.user["username"])
    return jsonify(message="Rule deleted")


@app.post("/api/firewall/check")
@auth_required
def fw_check():
    d = request.get_json(silent=True) or {}
    try:
        port = int(d.get("port"))
        ip = ipaddress.ip_address(d.get("ip", ""))
    except (TypeError, ValueError):
        return jsonify(error="Enter a valid IP address and port."), 400
    proto = d.get("protocol", "TCP").upper()
    rules = get_db().execute(
        "SELECT * FROM rules WHERE user_id=? ORDER BY id", (g.user["id"],)
    ).fetchall()
    for r in rules:  # first match wins
        if r["port"] == port and r["protocol"] == proto and ip in ipaddress.ip_network(
            r["source"], strict=False
        ):
            return jsonify(result=r["action"], reason=f"Matched rule #{r['id']}")
    return jsonify(result="DENY", reason="No rule matched - default deny")


# ---------- logs ----------
@app.get("/api/logs")
@auth_required
def logs():
    rows = get_db().execute(
        "SELECT ts,username,event,ip FROM logs ORDER BY id DESC LIMIT 50"
    ).fetchall()
    return jsonify(logs=[dict(r) for r in rows])


# ---------- frontend ----------
@app.get("/")
def index():
    return send_from_directory(FRONTEND_DIR, "index.html")


@app.get("/<path:name>")
def static_files(name):
    if name in ("style.css", "script.js"):
        return send_from_directory(FRONTEND_DIR, name)
    return jsonify(error="Not found."), 404


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
