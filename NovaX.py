# -*- coding: utf-8 -*-
# ==========================================================
# NOVA X - INTERNET UNIVERSAL
# Independent single-source experimental messenger
# Python 3.11+
# ==========================================================

import os
import sys
import re
import json
import time
import hmac
import base64
import hashlib
import sqlite3
import secrets
import threading
import subprocess
import webbrowser
import urllib.request
import urllib.error
import tempfile
import zipfile
import shutil
import queue
import struct
import zlib
import tarfile
import io
import atexit

from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict, deque

# ==========================================================
# AUTOMATIC PYTHON DEPENDENCIES
# ==========================================================

if sys.version_info < (3, 11):
    print("Python 3.11 or newer is required.")
    raise SystemExit(1)

try:
    from flask import (
        Flask, request, jsonify, session,
        g, Response, abort
    )

    from werkzeug.security import (
        generate_password_hash,
        check_password_hash
    )

    from waitress import create_server

except ImportError:

    if os.getenv("NOVA_INSTALL_RETRY") == "1":
        print("Dependency installation failed.")
        raise SystemExit(1)

    print("Installing required Python packages...")

    subprocess.check_call([
        sys.executable,
        "-m",
        "pip",
        "install",
        "Flask>=3.1,<4",
        "waitress>=3.0.2,<4"
    ])

    os.environ["NOVA_INSTALL_RETRY"] = "1"

    os.execv(
        sys.executable,
        [sys.executable] + sys.argv
    )

# ==========================================================
# CONFIGURATION
# ==========================================================

ROOT = Path(__file__).resolve().parent

DATA = ROOT / "NovaX_Data"
BACKUPS = ROOT / "NovaX_Backups"

DATA.mkdir(parents=True, exist_ok=True)
BACKUPS.mkdir(parents=True, exist_ok=True)

DATABASE = DATA / "nova_universal.db"
KEYFILE = DATA / "server_secret.key"
CRYPTO_FILE = DATA / "nacl-fast-1.0.3.min.js"

INTERNET = "--internet" in sys.argv
HOSTED = os.getenv("NOVA_HOSTED") == "1"

PORT = int(os.getenv("PORT") or os.getenv("NOVA_PORT", "5000"))

MAX_FILE = 20 * 1024 * 1024
USER_QUOTA = 500 * 1024 * 1024

AI_KEY = os.getenv("OPENAI_API_KEY", "").strip()

AI_MODEL = os.getenv(
    "NOVA_AI_MODEL",
    "gpt-4.1-mini"
)

TURN_URL = os.getenv("NOVA_TURN_URL", "")
TURN_USER = os.getenv("NOVA_TURN_USER", "")
TURN_PASS = os.getenv("NOVA_TURN_PASSWORD", "")

ACCESS_CODE = (
    secrets.token_urlsafe(18)
    if INTERNET else ""
)

if not KEYFILE.exists():

    try:
        with KEYFILE.open("x", encoding="utf8") as f:
            f.write(secrets.token_hex(48))

        try:
            KEYFILE.chmod(0o600)
        except OSError:
            pass

    except FileExistsError:
        pass

SECRET = KEYFILE.read_text(
    encoding="utf8"
).strip()

if len(SECRET) < 64:
    raise RuntimeError("Invalid server secret file.")

app = Flask(__name__)

app.config.update(
    SECRET_KEY=SECRET,

    MAX_CONTENT_LENGTH=23 * 1024 * 1024,

    MAX_FORM_MEMORY_SIZE=2 * 1024 * 1024,

    SESSION_COOKIE_NAME="nova_session",

    SESSION_COOKIE_HTTPONLY=True,

    SESSION_COOKIE_SECURE=INTERNET or HOSTED,

    SESSION_COOKIE_SAMESITE="Strict",

    PERMANENT_SESSION_LIFETIME=timedelta(days=7)
)

# ==========================================================
# BROWSER ENCRYPTION LIBRARY
# ==========================================================

def download_crypto():

    if CRYPTO_FILE.exists() and CRYPTO_FILE.stat().st_size > 10000:
        return

    print("Downloading TweetNaCl 1.0.3...")

    url = "https://registry.npmjs.org/tweetnacl/1.0.3"

    with urllib.request.urlopen(
        url,
        timeout=35
    ) as response:

        info = json.loads(
            response.read(500000)
        )

    dist = info["dist"]

    package_url = dist["tarball"]

    if not package_url.startswith(
        "https://registry.npmjs.org/tweetnacl/"
    ):
        raise RuntimeError("Unexpected package URL.")

    integrity = dist["integrity"]

    if not integrity.startswith("sha512-"):
        raise RuntimeError("Missing package integrity.")

    with urllib.request.urlopen(
        package_url,
        timeout=45
    ) as response:

        package = response.read(3000000)

    actual = base64.b64encode(
        hashlib.sha512(package).digest()
    ).decode("ascii")

    if not hmac.compare_digest(
        actual,
        integrity.split("-", 1)[1]
    ):
        raise RuntimeError("Package integrity check failed.")

    with tarfile.open(
        fileobj=io.BytesIO(package),
        mode="r:gz"
    ) as archive:

        entry = archive.getmember(
            "package/nacl-fast.min.js"
        )

        if not entry.isfile() or entry.size > 300000:
            raise RuntimeError("Invalid library file.")

        source = archive.extractfile(entry).read()

    if len(source) < 10000:
        raise RuntimeError("Incomplete encryption library.")

    temp = DATA / "crypto.tmp"

    temp.write_bytes(source)
    temp.replace(CRYPTO_FILE)

    print("Encryption library downloaded.")

# ==========================================================
# DATABASE
# ==========================================================

def connect():

    con = sqlite3.connect(
        DATABASE,
        timeout=25
    )

    con.row_factory = sqlite3.Row

    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=25000")

    return con


def initialize():

    con = connect()

    con.executescript("""

    PRAGMA journal_mode=WAL;

    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        display TEXT NOT NULL,
        password TEXT NOT NULL,
        public_key TEXT NOT NULL UNIQUE,
        vault TEXT NOT NULL,
        bio TEXT DEFAULT '',
        seen INTEGER DEFAULT 0,
        created INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions(
        token TEXT PRIMARY KEY,
        uid INTEGER NOT NULL REFERENCES users(id),
        expires INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS rooms(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        kind TEXT NOT NULL,
        owner INTEGER NOT NULL REFERENCES users(id),
        pair TEXT UNIQUE
    );

    CREATE TABLE IF NOT EXISTS members(
        room INTEGER NOT NULL REFERENCES rooms(id),
        uid INTEGER NOT NULL REFERENCES users(id),
        lastread INTEGER DEFAULT 0,
        pinned INTEGER DEFAULT 0,
        archived INTEGER DEFAULT 0,
        PRIMARY KEY(room,uid)
    );

    CREATE TABLE IF NOT EXISTS messages(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        room INTEGER NOT NULL REFERENCES rooms(id),
        sender INTEGER NOT NULL REFERENCES users(id),
        cid TEXT NOT NULL,
        created INTEGER NOT NULL,
        edited INTEGER DEFAULT 0,
        size INTEGER DEFAULT 0,
        UNIQUE(sender,cid)
    );

    CREATE TABLE IF NOT EXISTS envelopes(
        mid INTEGER REFERENCES messages(id)
            ON DELETE CASCADE,
        uid INTEGER REFERENCES users(id),
        packet TEXT NOT NULL,
        PRIMARY KEY(mid,uid)
    );

    CREATE TABLE IF NOT EXISTS files(
        mid INTEGER PRIMARY KEY REFERENCES messages(id)
            ON DELETE CASCADE,
        content BLOB NOT NULL
    );

    CREATE TABLE IF NOT EXISTS reactions(
        mid INTEGER REFERENCES messages(id)
            ON DELETE CASCADE,
        uid INTEGER REFERENCES users(id),
        emoji TEXT NOT NULL,
        PRIMARY KEY(mid,uid)
    );

    CREATE TABLE IF NOT EXISTS blocked(
        uid INTEGER REFERENCES users(id),
        target INTEGER REFERENCES users(id),
        PRIMARY KEY(uid,target)
    );

    CREATE TABLE IF NOT EXISTS signals(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        room INTEGER REFERENCES rooms(id),
        sender INTEGER REFERENCES users(id),
        target INTEGER REFERENCES users(id),
        packet TEXT NOT NULL,
        created INTEGER NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_messages
        ON messages(room,id);

    CREATE INDEX IF NOT EXISTS idx_members
        ON members(uid,room);

    CREATE INDEX IF NOT EXISTS idx_envelopes
        ON envelopes(uid,mid);

    CREATE INDEX IF NOT EXISTS idx_signals
        ON signals(target,id);

    CREATE INDEX IF NOT EXISTS idx_sessions
        ON sessions(uid);

    CREATE INDEX IF NOT EXISTS idx_sender
        ON messages(sender);

    """)

    con.commit()
    con.close()


initialize()


def db():

    if "database" not in g:
        g.database = connect()

    return g.database


@app.teardown_appcontext
def close_database(error=None):

    con = g.pop("database", None)

    if con is not None:
        con.close()


def one(sql, params=()):
    return db().execute(sql, params).fetchone()


def many(sql, params=()):
    return db().execute(sql, params).fetchall()


def now():
    return int(time.time())


def body():

    result = request.get_json(silent=True)

    return result if isinstance(result, dict) else {}


def text(value):

    return value.strip() if isinstance(value, str) else ""


def number(value):

    try:
        result = int(value)

        if 0 <= result < 2**63:
            return result

    except (ValueError, TypeError, OverflowError):
        pass

    return 0


def fail(message, status=400):
    return jsonify(error=message), status


def valid64(value, low, high):

    if not isinstance(value, str):
        return False

    if len(value) > high * 2 + 10:
        return False

    try:
        raw = base64.b64decode(
            value,
            validate=True
        )

        return low <= len(raw) <= high

    except Exception:
        return False


def valid_packet(packet):

    return (
        isinstance(packet, dict)
        and set(packet) == {"n", "c"}
        and valid64(packet.get("n"), 24, 24)
        and valid64(packet.get("c"), 16, 50000)
    )

# ==========================================================
# SECURITY
# ==========================================================

LIMITS = defaultdict(deque)
LIMIT_LOCK = threading.Lock()


def allowed(key, maximum, seconds):

    stamp = time.monotonic()

    with LIMIT_LOCK:

        events = LIMITS[key]

        while events and events[0] < stamp - seconds:
            events.popleft()

        if len(events) >= maximum:
            return False

        events.append(stamp)

        if len(LIMITS) > 10000:

            for k in list(LIMITS):

                if (
                    not LIMITS[k]
                    or LIMITS[k][-1] < stamp - 3600
                ):
                    LIMITS.pop(k, None)

        return True


def gate_ok():

    if HOSTED or not INTERNET:
        return True

    saved = session.get("gate", "")

    return (
        isinstance(saved, str)
        and hmac.compare_digest(
            saved.encode(),
            hashlib.sha256(
                ACCESS_CODE.encode()
            ).hexdigest().encode()
        )
    )


@app.before_request
def security():

    if not request.path.startswith("/api/"):
        return None

    if request.method not in ("GET", "HEAD", "OPTIONS"):

        if request.headers.get("X-Nova") != "1":
            return fail("درخواست نامعتبر است", 403)

    if request.path == "/api/gate":
        return None

    if not gate_ok():
        return fail("کد دسترسی اینترنتی لازم است", 401)

    if request.path == "/api/auth":
        return None

    token = session.get("token", "")

    user = one("""
        SELECT u.*
        FROM sessions s
        JOIN users u ON u.id=s.uid
        WHERE s.token=? AND s.expires>?
    """, (token, now()))

    if not user:
        return fail("ابتدا وارد حساب شوید", 401)

    g.uid = user["id"]
    g.user = user

    if request.method == "POST":

        if not allowed(("post", g.uid), 180, 60):
            return fail("لطفاً کمی صبر کنید", 429)


@app.after_request
def headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = "no-referrer"

    response.headers["Permissions-Policy"] = (
        "camera=(self), microphone=(self)"
    )

    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"

    if INTERNET:
        response.headers["Strict-Transport-Security"] = (
            "max-age=86400"
        )

    return response


@app.errorhandler(403)
def forbidden(error):
    return fail("اجازه دسترسی ندارید", 403)


@app.errorhandler(404)
def missing(error):
    return fail("پیدا نشد", 404)


@app.errorhandler(413)
def too_large(error):
    return fail("حجم درخواست بیش از حد مجاز است", 413)


@app.post("/api/gate")
def internet_gate():

    if not INTERNET:
        return jsonify(ok=True)

    if not allowed(("gate", 0), 40, 60):
        return fail("یک دقیقه صبر کنید", 429)

    code = text(body().get("code"))

    if not hmac.compare_digest(
        code.encode("utf8"),
        ACCESS_CODE.encode("utf8")
    ):
        return fail("کد دسترسی اینترنتی اشتباه است", 403)

    session.clear()
    session.permanent = True

    session["gate"] = hashlib.sha256(
        ACCESS_CODE.encode()
    ).hexdigest()

    return jsonify(ok=True)

# ==========================================================
# ACCOUNTS
# ==========================================================

@app.post("/api/auth")
def auth():

    if not allowed(("auth", 0), 30, 60):
        return fail("تعداد تلاش‌ها زیاد است", 429)

    d = body()

    username = text(d.get("username")).lower()
    password = d.get("password")

    if not re.fullmatch(r"[a-z0-9_]{3,24}", username):
        return fail("نام کاربری باید ۳ تا ۲۴ حرف انگلیسی یا عدد باشد")

    if (
        not isinstance(password, str)
        or not 4 <= len(password) <= 128
    ):
        return fail("رمز ورود باید حداقل ۴ کاراکتر باشد")

    con = db()

    if d.get("register") is True:

        public = d.get("public")
        vault = d.get("vault")

        if not valid64(public, 32, 32):
            return fail("کلید عمومی نامعتبر است")

        if not isinstance(vault, dict):
            return fail("اطلاعات صندوق نامعتبر است")

        if (
            set(vault) != {"salt", "iv", "cipher"}
            or not valid64(vault.get("salt"), 16, 16)
            or not valid64(vault.get("iv"), 12, 12)
            or not valid64(vault.get("cipher"), 48, 48)
        ):
            return fail("اطلاعات صندوق نامعتبر است")

        display = text(d.get("display"))[:40] or username

        hashed = generate_password_hash(password)

        try:

            con.execute("BEGIN IMMEDIATE")

            cur = con.execute("""
                INSERT INTO users(
                    username,display,password,
                    public_key,vault,seen,created
                )
                VALUES(?,?,?,?,?,?,?)
            """, (
                username,
                display,
                hashed,
                public,
                json.dumps(vault),
                now(),
                now()
            ))

            uid = cur.lastrowid

            cur = con.execute("""
                INSERT INTO rooms(title,kind,owner)
                VALUES(?,?,?)
            """, ("پیام‌های ذخیره‌شده", "saved", uid))

            con.execute("""
                INSERT INTO members(room,uid)
                VALUES(?,?)
            """, (cur.lastrowid, uid))

        except sqlite3.IntegrityError:

            con.rollback()

            return fail("نام کاربری قبلاً ثبت شده است")

    else:

        user = one("""
            SELECT * FROM users WHERE username=?
        """, (username,))

        if not user or not check_password_hash(
            user["password"],
            password
        ):
            return fail("نام کاربری یا رمز ورود اشتباه است", 401)

        uid = user["id"]

    token = secrets.token_urlsafe(40)

    con.execute(
        "DELETE FROM sessions WHERE expires<=?",
        (now(),)
    )

    con.execute("""
        INSERT INTO sessions(token,uid,expires)
        VALUES(?,?,?)
    """, (token, uid, now() + 604800))

    con.commit()

    gate = session.get("gate")

    session.clear()
    session.permanent = True

    if gate:
        session["gate"] = gate

    session["token"] = token

    return jsonify(ok=True)


@app.get("/api/me")
def me():

    u = g.user

    used = one("""
        SELECT COALESCE(SUM(size),0) AS n
        FROM messages WHERE sender=?
    """, (g.uid,))["n"]

    return jsonify(
        id=g.uid,
        username=u["username"],
        display=u["display"],
        bio=u["bio"],
        public=u["public_key"],
        vault=json.loads(u["vault"]),
        used=used,
        quota=USER_QUOTA,
        ai=bool(AI_KEY)
    )


@app.post("/api/logout")
def logout():

    db().execute(
        "DELETE FROM sessions WHERE token=?",
        (session.get("token"),)
    )

    db().commit()
    session.clear()

    return jsonify(ok=True)


@app.post("/api/terminate")
def terminate():

    db().execute("""
        DELETE FROM sessions
        WHERE uid=? AND token<>?
    """, (g.uid, session.get("token")))

    db().commit()

    return jsonify(ok=True)


@app.post("/api/profile")
def profile():

    d = body()

    display = text(d.get("display"))[:40]
    bio = text(d.get("bio"))[:200]

    if not display:
        return fail("نام نمایشی لازم است")

    db().execute("""
        UPDATE users SET display=?,bio=?
        WHERE id=?
    """, (display, bio, g.uid))

    db().commit()

    return jsonify(ok=True)


@app.post("/api/password")
def password_change():

    d = body()

    old = d.get("old")
    new = d.get("new")

    if not isinstance(old, str) or not isinstance(new, str):
        return fail("رمز نامعتبر است")

    if not 10 <= len(new) <= 128 or old == new:
        return fail("یک رمز جدید حداقل ۱۰ کاراکتری انتخاب کنید")

    if not allowed(("password", g.uid), 5, 60):
        return fail("کمی صبر کنید", 429)

    if not check_password_hash(
        g.user["password"],
        old
    ):
        return fail("رمز فعلی اشتباه است")

    hashed = generate_password_hash(new)

    db().execute("""
        UPDATE users SET password=? WHERE id=?
    """, (hashed, g.uid))

    db().execute(
        "DELETE FROM sessions WHERE uid=?",
        (g.uid,)
    )

    db().commit()
    session.clear()

    return jsonify(ok=True)

# ==========================================================
# USERS AND ROOMS
# ==========================================================

def access(rid):

    room = one("""
        SELECT r.*,m.lastread,m.pinned,m.archived
        FROM rooms r
        JOIN members m ON m.room=r.id
        WHERE r.id=? AND m.uid=?
    """, (rid, g.uid))

    if not room:
        abort(403)

    return room


def blocked(a, b):

    return bool(one("""
        SELECT 1 FROM blocked
        WHERE (uid=? AND target=?)
        OR (uid=? AND target=?)
    """, (a, b, b, a)))


def other(rid):

    user = one("""
        SELECT uid FROM members
        WHERE room=? AND uid<>?
    """, (rid, g.uid))

    return user["uid"] if user else 0


def writable(room):

    if (
        room["kind"] == "channel"
        and room["owner"] != g.uid
    ):
        abort(403)

    if room["kind"] == "private":

        target = other(room["id"])

        if not target or blocked(g.uid, target):
            abort(403)


@app.get("/api/users")
def search_users():

    q = text(
        request.args.get("q")
    ).lower().lstrip("@")[:40]

    rows = many("""
        SELECT id,username,display,bio,
            public_key AS public
        FROM users
        WHERE id<>?
        AND (
            ?=''
            OR instr(lower(username),?)>0
            OR instr(lower(display),?)>0
        )
        ORDER BY display
        LIMIT 200
    """, (g.uid, q, q, q))

    return jsonify([dict(r) for r in rows])


@app.post("/api/create")
def create_room():

    d = body()
    kind = d.get("kind")

    if kind not in ("private", "group", "channel"):
        return fail("نوع گفت‌وگو نامعتبر است")

    members = {g.uid}
    pair = None

    if kind == "private":

        target = number(d.get("user"))

        if target == g.uid or not one(
            "SELECT id FROM users WHERE id=?",
            (target,)
        ):
            return fail("کاربر پیدا نشد")

        if blocked(g.uid, target):
            return fail("امکان ارتباط وجود ندارد", 403)

        members.add(target)

        pair = ":".join(map(str, sorted(members)))

        title = ""

    else:

        title = text(d.get("title"))[:80]

        if not title:
            return fail("نام گروه یا کانال لازم است")

        names = text(
            d.get("members")
        ).replace("،", ",")

        names = {
            n.strip().lower().lstrip("@")
            for n in names.split(",")
            if n.strip()
        }

        if len(names) > 20:
            return fail("حداکثر ۲۰ عضو اولیه")

        for name in names:

            user = one(
                "SELECT id FROM users WHERE username=?",
                (name,)
            )

            if not user:
                return fail("کاربر پیدا نشد: " + name[:30])

            members.add(user["id"])

    con = db()
    con.execute("BEGIN IMMEDIATE")

    if pair:

        previous = one(
            "SELECT id FROM rooms WHERE pair=?",
            (pair,)
        )

        if previous:

            con.rollback()

            return jsonify(id=previous["id"])

    cur = con.execute("""
        INSERT INTO rooms(title,kind,owner,pair)
        VALUES(?,?,?,?)
    """, (title, kind, g.uid, pair))

    rid = cur.lastrowid

    con.executemany("""
        INSERT INTO members(room,uid)
        VALUES(?,?)
    """, [(rid, uid) for uid in members])

    con.commit()

    return jsonify(id=rid)


@app.get("/api/rooms")
def rooms():

    if now() - g.user["seen"] > 10:

        db().execute(
            "UPDATE users SET seen=? WHERE id=?",
            (now(), g.uid)
        )

        db().commit()

    rows = many("""
        SELECT r.id,r.title,r.kind,r.owner,
            m.lastread,m.pinned,m.archived
        FROM rooms r
        JOIN members m ON m.room=r.id
        WHERE m.uid=?
    """, (g.uid,))

    result = []

    for row in rows:

        r = dict(row)
        rid = r["id"]

        r["online"] = False
        r["otherread"] = 0
        r["blocked"] = False
        r["blocked_by_me"] = False

        if r["kind"] == "private":

            user = one("""
                SELECT u.id,u.username,u.display,
                    u.seen,m.lastread
                FROM users u
                JOIN members m ON m.uid=u.id
                WHERE m.room=? AND u.id<>?
            """, (rid, g.uid))

            if user:

                r["title"] = user["display"]
                r["target"] = user["id"]
                r["username"] = user["username"]
                r["otherread"] = user["lastread"]

                r["blocked"] = blocked(
                    g.uid,
                    user["id"]
                )

                r["blocked_by_me"] = bool(one("""
                    SELECT 1 FROM blocked
                    WHERE uid=? AND target=?
                """, (g.uid, user["id"])))

                r["online"] = (
                    not r["blocked"]
                    and now() - user["seen"] < 35
                )

        stats = one("""
            SELECT MAX(m.id) AS latest,
                COUNT(
                    CASE WHEN m.id>? AND m.sender<>?
                    THEN 1 END
                ) AS unread
            FROM messages m
            JOIN envelopes e ON e.mid=m.id
            WHERE m.room=? AND e.uid=?
        """, (
            r["lastread"],
            g.uid,
            rid,
            g.uid
        ))

        r["latest"] = stats["latest"] or 0
        r["unread"] = stats["unread"]

        r["count"] = one("""
            SELECT COUNT(*) AS n FROM members
            WHERE room=?
        """, (rid,))["n"]

        result.append(r)

    result.sort(
        key=lambda r: (
            r["pinned"],
            r["latest"],
            r["id"]
        ),
        reverse=True
    )

    return jsonify(result)


@app.get("/api/members/<int:rid>")
def members(rid):

    access(rid)

    rows = many("""
        SELECT u.id,u.username,u.display,
            u.public_key AS public
        FROM users u
        JOIN members m ON m.uid=u.id
        WHERE m.room=?
        ORDER BY u.id
    """, (rid,))

    return jsonify([dict(r) for r in rows])


@app.post("/api/member/<int:rid>")
def add_member(rid):

    room = access(rid)

    if (
        room["owner"] != g.uid
        or room["kind"] not in ("group", "channel")
    ):
        abort(403)

    name = text(
        body().get("username")
    ).lower().lstrip("@")

    target = one(
        "SELECT id FROM users WHERE username=?",
        (name,)
    )

    if not target:
        return fail("کاربر پیدا نشد")

    con = db()
    con.execute("BEGIN IMMEDIATE")

    count = one("""
        SELECT COUNT(*) AS n FROM members
        WHERE room=?
    """, (rid,))["n"]

    if count >= 21:
        con.rollback()
        return fail("ظرفیت آزمایشی گروه تکمیل شده است")

    con.execute("""
        INSERT OR IGNORE INTO members(room,uid)
        VALUES(?,?)
    """, (rid, target["id"]))

    con.commit()

    return jsonify(ok=True)


@app.post("/api/preference/<int:rid>")
def preference(rid):

    access(rid)

    d = body()
    key = d.get("key")

    if key not in ("pinned", "archived"):
        return fail("گزینه نامعتبر است")

    value = int(d.get("value") is True)

    db().execute(
        f"UPDATE members SET {key}=? "
        "WHERE room=? AND uid=?",
        (value, rid, g.uid)
    )

    db().commit()

    return jsonify(ok=True)


@app.post("/api/block")
def block_user():

    d = body()

    target = number(d.get("user"))

    if target == g.uid or not one(
        "SELECT id FROM users WHERE id=?",
        (target,)
    ):
        return fail("کاربر نامعتبر است")

    if d.get("blocked") is True:

        db().execute("""
            INSERT OR IGNORE INTO blocked(uid,target)
            VALUES(?,?)
        """, (g.uid, target))

        db().execute("""
            DELETE FROM signals
            WHERE (sender=? AND target=?)
            OR (sender=? AND target=?)
        """, (g.uid, target, target, g.uid))

    else:

        db().execute("""
            DELETE FROM blocked
            WHERE uid=? AND target=?
        """, (g.uid, target))

    db().commit()

    return jsonify(ok=True)

# ==========================================================
# ENCRYPTED MESSAGING
# ==========================================================

def validate_packets(rid, packets):

    if not isinstance(packets, dict):
        return False

    recipients = {
        str(row["uid"])
        for row in many(
            "SELECT uid FROM members WHERE room=?",
            (rid,)
        )
    }

    return (
        len(packets) <= 21
        and set(packets) == recipients
        and all(
            valid_packet(p)
            for p in packets.values()
        )
    )


@app.post("/api/send/<int:rid>")
def send_message(rid):

    room = access(rid)
    writable(room)

    if not allowed(("send", g.uid), 50, 60):
        return fail("سرعت ارسال زیاد است", 429)

    cid = text(request.form.get("cid"))

    if not re.fullmatch(r"[a-f0-9]{32}", cid):
        return fail("شناسه پیام نامعتبر است")

    try:

        packets = json.loads(
            request.form.get("packets", "{}")
        )

    except Exception:
        return fail("اطلاعات رمزگذاری نامعتبر است")

    upload = request.files.get("file")

    content = None
    size = 0

    if upload:

        content = upload.read(MAX_FILE + 17)
        size = len(content)

        if not 17 <= size <= MAX_FILE + 16:
            return fail("حداکثر حجم فایل ۲۰ مگابایت است")

    con = db()

    try:

        con.execute("BEGIN IMMEDIATE")

        writable(room)

        previous = one("""
            SELECT id,room FROM messages
            WHERE sender=? AND cid=?
        """, (g.uid, cid))

        if previous:

            con.rollback()

            if previous["room"] != rid:
                return fail("شناسه پیام تکراری است")

            return jsonify(id=previous["id"])

        if not validate_packets(rid, packets):

            con.rollback()

            return fail(
                "اعضای گفت‌وگو تغییر کرده‌اند؛ پیام را دوباره آماده کن",
                409
            )

        used = one("""
            SELECT COALESCE(SUM(size),0) AS n
            FROM messages WHERE sender=?
        """, (g.uid,))["n"]

        if used + size > USER_QUOTA:

            con.rollback()

            return fail("فضای حساب پر شده است")

        cur = con.execute("""
            INSERT INTO messages(
                room,sender,cid,created,size
            )
            VALUES(?,?,?,?,?)
        """, (rid, g.uid, cid, now(), size))

        mid = cur.lastrowid

        con.executemany("""
            INSERT INTO envelopes(mid,uid,packet)
            VALUES(?,?,?)
        """, [
            (mid, int(uid), json.dumps(packet))
            for uid, packet in packets.items()
        ])

        if content:

            con.execute("""
                INSERT INTO files(mid,content)
                VALUES(?,?)
            """, (mid, sqlite3.Binary(content)))

        con.commit()

        return jsonify(id=mid)

    except Exception:

        con.rollback()
        raise


@app.get("/api/messages/<int:rid>")
def get_messages(rid):

    access(rid)

    before = number(
        request.args.get("before")
    ) or 2**63 - 1

    rows = many("""
        SELECT m.id,m.sender,m.cid,m.created,
            m.edited,m.size,e.packet,
            u.display,u.username,
            u.public_key AS public
        FROM messages m
        JOIN envelopes e ON e.mid=m.id
        JOIN users u ON u.id=m.sender
        WHERE m.room=? AND e.uid=? AND m.id<?
        ORDER BY m.id DESC
        LIMIT 40
    """, (rid, g.uid, before))

    result = []

    for row in reversed(rows):

        item = dict(row)

        item["packet"] = json.loads(item["packet"])

        item["reactions"] = [
            dict(r)
            for r in many("""
                SELECT emoji,COUNT(*) AS count
                FROM reactions
                WHERE mid=?
                GROUP BY emoji
            """, (item["id"],))
        ]

        result.append(item)

    return jsonify(result)


@app.get("/api/file/<int:mid>")
def get_attachment(mid):

    row = one("""
        SELECT m.room,f.content
        FROM messages m
        JOIN files f ON f.mid=m.id
        JOIN envelopes e ON e.mid=m.id
        WHERE m.id=? AND e.uid=?
    """, (mid, g.uid))

    if not row:
        abort(404)

    access(row["room"])

    return Response(
        row["content"],
        mimetype="application/octet-stream",
        headers={
            "Content-Disposition":
                'attachment; filename="encrypted.bin"',
            "Content-Security-Policy":
                "default-src 'none'; sandbox"
        }
    )


@app.post("/api/read/<int:rid>")
def mark_read(rid):

    access(rid)

    mid = number(body().get("id"))

    if one("""
        SELECT m.id FROM messages m
        JOIN envelopes e ON e.mid=m.id
        WHERE m.room=? AND m.id=? AND e.uid=?
    """, (rid, mid, g.uid)):

        db().execute("""
            UPDATE members SET lastread=MAX(lastread,?)
            WHERE room=? AND uid=?
        """, (mid, rid, g.uid))

        db().commit()

    return jsonify(ok=True)


@app.post("/api/message/<int:mid>")
def message_action(mid):

    d = body()

    m = one("""
        SELECT m.* FROM messages m
        JOIN envelopes e ON e.mid=m.id
        WHERE m.id=? AND e.uid=?
    """, (mid, g.uid))

    if not m:
        abort(404)

    room = access(m["room"])

    owner = m["sender"] == g.uid

    action = d.get("action")

    if action == "delete":

        admin = (
            room["kind"] in ("group", "channel")
            and room["owner"] == g.uid
        )

        if not owner and not admin:
            abort(403)

        db().execute(
            "DELETE FROM messages WHERE id=?",
            (mid,)
        )

    elif action == "react":

        if room["kind"] == "private":

            if blocked(g.uid, other(room["id"])):
                abort(403)

        emoji = d.get("emoji")

        if emoji not in (
            "❤️", "👍", "😂", "🔥", "👏", "😢", "😍"
        ):
            return fail("واکنش نامعتبر است")

        current = one("""
            SELECT emoji FROM reactions
            WHERE mid=? AND uid=?
        """, (mid, g.uid))

        if current and current["emoji"] == emoji:

            db().execute("""
                DELETE FROM reactions
                WHERE mid=? AND uid=?
            """, (mid, g.uid))

        else:

            db().execute("""
                INSERT INTO reactions(mid,uid,emoji)
                VALUES(?,?,?)
                ON CONFLICT(mid,uid)
                DO UPDATE SET emoji=excluded.emoji
            """, (mid, g.uid, emoji))

    elif action == "edit":

        if not owner:
            abort(403)

        writable(room)

        packets = d.get("packets")

        existing = {
            str(row["uid"])
            for row in many(
                "SELECT uid FROM envelopes WHERE mid=?",
                (mid,)
            )
        }

        if (
            not isinstance(packets, dict)
            or set(packets) != existing
            or not all(
                valid_packet(p)
                for p in packets.values()
            )
        ):
            return fail("ویرایش این پیام امکان‌پذیر نیست")

        db().executemany("""
            UPDATE envelopes SET packet=?
            WHERE mid=? AND uid=?
        """, [
            (json.dumps(packet), mid, int(uid))
            for uid, packet in packets.items()
        ])

        db().execute(
            "UPDATE messages SET edited=1 WHERE id=?",
            (mid,)
        )

    else:

        return fail("عملیات نامعتبر است")

    db().commit()

    return jsonify(ok=True)

# ==========================================================
# VOICE AND VIDEO CALLS
# ==========================================================

@app.get("/api/ice")
def ice_servers():

    servers = [
        {"urls": "stun:stun.l.google.com:19302"}
    ]

    if TURN_URL and TURN_USER and TURN_PASS:

        servers.append({
            "urls": TURN_URL,
            "username": TURN_USER,
            "credential": TURN_PASS
        })

    return jsonify(iceServers=servers)


@app.post("/api/signal/<int:rid>")
def send_signal(rid):

    room = access(rid)

    if room["kind"] != "private":
        return fail("تماس فقط برای گفت‌وگوی خصوصی است")

    writable(room)

    if not allowed(("calls", g.uid), 40, 60):
        return fail("تعداد درخواست تماس زیاد است", 429)

    packet = body().get("packet")

    if not valid_packet(packet):
        return fail("اطلاعات تماس نامعتبر است")

    target = other(rid)

    db().execute(
        "DELETE FROM signals WHERE created<?",
        (now() - 90,)
    )

    db().execute("""
        INSERT INTO signals(
            room,sender,target,packet,created
        )
        VALUES(?,?,?,?,?)
    """, (
        rid,
        g.uid,
        target,
        json.dumps(packet),
        now()
    ))

    db().commit()

    return jsonify(ok=True)


@app.get("/api/signals")
def receive_signals():

    after = number(request.args.get("after"))

    rows = many("""
        SELECT s.id,s.room,s.sender,s.packet,
            u.display,u.username,
            u.public_key AS public
        FROM signals s
        JOIN users u ON u.id=s.sender
        JOIN members m ON m.room=s.room
        WHERE s.target=? AND m.uid=?
        AND s.id>? AND s.created>?
        ORDER BY s.id
        LIMIT 30
    """, (g.uid, g.uid, after, now() - 90))

    result = []

    for row in rows:

        if blocked(g.uid, row["sender"]):
            continue

        item = dict(row)

        item["packet"] = json.loads(item["packet"])

        result.append(item)

    return jsonify(result)

# ==========================================================
# OPTIONAL AI
# ==========================================================

@app.post("/api/ai")
def artificial_intelligence():

    if not AI_KEY:
        return fail("کلید هوش مصنوعی تنظیم نشده است", 503)

    if (
        not allowed(("ai", g.uid), 8, 3600)
        or not allowed(("ai-total", 0), 40, 3600)
    ):
        return fail("سهمیه فعلی هوش مصنوعی تمام شده است", 429)

    question = text(body().get("question"))

    if not 1 <= len(question) <= 3000:
        return fail("حداکثر ۳۰۰۰ کاراکتر")

    payload = {
        "model": AI_MODEL,
        "instructions": (
            "You are NOVA X assistant. "
            "Answer in Persian unless requested otherwise."
        ),
        "input": question,
        "max_output_tokens": 750,
        "store": False
    }

    req = urllib.request.Request(
        "https://api.openai.com/v1/responses",
        data=json.dumps(payload).encode("utf8"),
        headers={
            "Authorization": "Bearer " + AI_KEY,
            "Content-Type": "application/json"
        },
        method="POST"
    )

    try:

        with urllib.request.urlopen(
            req,
            timeout=55
        ) as response:

            result = json.loads(response.read())

        parts = []

        for item in result.get("output", []):

            for part in item.get("content", []):

                if part.get("type") == "output_text":
                    parts.append(part.get("text", ""))

        answer = "\n".join(parts).strip()

        if not answer:
            return fail("پاسخ متنی دریافت نشد", 502)

        return jsonify(answer=answer)

    except urllib.error.HTTPError:

        return fail(
            "کلید، اعتبار یا دسترسی سرویس هوش مصنوعی بررسی شود",
            502
        )

    except Exception:

        return fail("اتصال به هوش مصنوعی برقرار نشد", 502)

# ==========================================================
# PWA AND ICONS
# ==========================================================

def make_icon(size):

    def chunk(kind, content):

        return (
            struct.pack(">I", len(content))
            + kind
            + content
            + struct.pack(
                ">I",
                zlib.crc32(kind + content) & 0xffffffff
            )
        )

    raw = bytearray()

    for y in range(size):

        raw.append(0)

        for x in range(size):

            a = x / size
            b = y / size

            cross = (
                0.20 < a < 0.80
                and 0.20 < b < 0.80
                and min(
                    abs(a - b),
                    abs(a + b - 1)
                ) < 0.073
            )

            if cross:
                raw.extend((255, 255, 255))

            else:
                raw.extend((
                    int(35 + 90 * b),
                    int(130 - 65 * a),
                    237
                ))

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(
            b"IHDR",
            struct.pack(
                ">IIBBBBB",
                size, size, 8, 2, 0, 0, 0
            )
        )
        + chunk(
            b"IDAT",
            zlib.compress(bytes(raw), 9)
        )
        + chunk(b"IEND", b"")
    )


ICONS = {
    192: make_icon(192),
    512: make_icon(512)
}


@app.get("/icon/<int:size>.png")
def icon(size):

    if size not in ICONS:
        abort(404)

    return Response(
        ICONS[size],
        mimetype="image/png"
    )


@app.get("/crypto.js")
def crypto_script():

    if not CRYPTO_FILE.exists():
        abort(404)

    return Response(
        CRYPTO_FILE.read_bytes(),
        mimetype="application/javascript"
    )


@app.get("/manifest.webmanifest")
def manifest():

    return Response(
        json.dumps({
            "name": "NOVA X Messenger",
            "short_name": "NOVA X",
            "id": "/",
            "lang": "fa",
            "dir": "rtl",
            "start_url": "/",
            "scope": "/",
            "display": "standalone",
            "background_color": "#101827",
            "theme_color": "#5268ed",
            "icons": [
                {
                    "src": "/icon/192.png",
                    "sizes": "192x192",
                    "type": "image/png"
                },
                {
                    "src": "/icon/512.png",
                    "sizes": "512x512",
                    "type": "image/png"
                }
            ]
        }, ensure_ascii=False),
        content_type="application/manifest+json"
    )


@app.get("/sw.js")
def service_worker():

    return Response("""
    self.addEventListener('install',e=>{
      self.skipWaiting();
    });

    self.addEventListener('activate',e=>{
      e.waitUntil(self.clients.claim());
    });

    self.addEventListener('fetch',e=>{
      if(e.request.mode==='navigate'){
        e.respondWith(
          fetch(e.request).catch(()=>
            new Response(
              '<meta charset="utf-8">'+
              '<body dir="rtl" style="background:#101827;'+
              'color:white;text-align:center;'+
              'font-family:Tahoma;padding:50px">'+
              '<h1>NOVA X</h1>'+
              '<p>ارتباط با سرور برقرار نیست.</p>'+
              '<a style="color:#91bbff" href="/">'+
              'تلاش مجدد</a></body>',
              {headers:{
                'Content-Type':'text/html; charset=utf-8'
              }}
            )
          )
        );
      }
    });
    """, mimetype="application/javascript")

# ==========================================================
# COMPLETE WEB APPLICATION
# ==========================================================

PAGE = r"""
<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8">
<meta name="viewport"
 content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#5268ed">
<meta name="apple-mobile-web-app-capable" content="yes">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/icon/192.png">
<link rel="apple-touch-icon" href="/icon/192.png">
<title>NOVA X</title>

<style>
:root{
 --bg:#edf2fa;
 --panel:#ffffff;
 --text:#18263d;
 --muted:#77869d;
 --line:#e5ebf4;
 --accent:#5268ed;
 --soft:#eff3fa;
 --mine:#dcecff;
 --other:#ffffff;
 --danger:#e34465;
}
body.dark{
 --bg:#0c1525;
 --panel:#152338;
 --text:#e8f0ff;
 --muted:#98aac5;
 --line:#263a54;
 --soft:#20324c;
 --mine:#254e86;
 --other:#1c304b;
}
*{box-sizing:border-box}
html,body{
 margin:0;height:100%;
 background:var(--bg);
 color:var(--text);
 font-family:Tahoma,Arial,sans-serif;
}
body{overflow:hidden}
button,input,textarea{
 color:inherit;font:inherit;
}
button{
 border:0;
 border-radius:14px;
 background:transparent;
 padding:11px;
 cursor:pointer;
}
button:disabled{opacity:.45;cursor:default}
input,textarea{
 width:100%;
 padding:13px;
 background:var(--soft);
 border:1px solid transparent;
 border-radius:14px;
 outline:none;
}
input:focus,textarea:focus{
 border-color:var(--accent);
}
textarea{resize:none}
.primary{
 background:var(--accent);
 color:white;
 font-weight:bold;
}
.danger{color:var(--danger)}
.small{
 font-size:12px;
 color:var(--muted);
 line-height:1.9;
}
[hidden]{display:none!important}
#login{
 height:100dvh;
 display:flex;
 overflow:auto;
 padding:18px;
 background:
 radial-gradient(circle at 20% 20%,#7269ff,transparent 48%),
 linear-gradient(135deg,#101d46,#36278c,#0a85bf);
}
.card{
 width:min(420px,100%);
 margin:auto;
 background:var(--panel);
 padding:28px;
 border-radius:30px;
 box-shadow:0 25px 90px #0005;
 text-align:center;
}
.card input,.card button{margin-top:11px}
.logo{
 width:84px;
 height:84px;
 margin:auto;
 border-radius:25px;
 display:grid;
 place-items:center;
 background:linear-gradient(135deg,#2398ff,#8b4bec);
 color:white;
 font-size:55px;
 font-weight:900;
 box-shadow:0 10px 32px #5268ed66;
}
.brand{
 direction:ltr;
 font-weight:900;
 letter-spacing:2px;
}
#app{
 height:100dvh;
 display:flex;
 overflow:hidden;
}
#sidebar{
 width:350px;
 flex-shrink:0;
 display:flex;
 flex-direction:column;
 background:var(--panel);
 border-left:1px solid var(--line);
 position:relative;
}
.bar{
 min-height:65px;
 padding:10px 13px;
 display:flex;
 align-items:center;
 gap:7px;
 background:var(--panel);
 border-bottom:1px solid var(--line);
}
.flex{flex:1;min-width:0}
.ellipsis{
 white-space:nowrap;
 overflow:hidden;
 text-overflow:ellipsis;
}
.search{padding:10px}
.tabs{display:flex;padding:0 10px}
.tabs button{flex:1}
.active{
 color:var(--accent);
 border-bottom:2px solid var(--accent);
}
#rooms{
 overflow:auto;
 flex:1;
 padding:0 8px 90px;
}
.room{
 display:flex;
 align-items:center;
 width:100%;
 gap:11px;
 text-align:right;
 padding:13px 9px;
 border-radius:17px;
}
.room:hover,.selected{
 background:var(--soft);
}
.avatar{
 width:48px;
 height:48px;
 border-radius:50%;
 display:grid;
 place-items:center;
 flex-shrink:0;
 background:linear-gradient(135deg,#27a9ef,#8355ec);
 color:white;
 font-size:19px;
 font-weight:bold;
}
.badge{
 background:var(--accent);
 color:white;
 border-radius:30px;
 font-size:12px;
 padding:5px 9px;
}
#newChat{
 position:absolute;
 bottom:20px;
 left:20px;
 width:58px;
 height:58px;
 border-radius:50%;
 font-size:27px;
 box-shadow:0 8px 25px #5268ed66;
}
#connection{
 text-align:center;
 font-size:11px;
 padding:7px;
 color:var(--muted);
}
#chat{
 flex:1;
 min-width:0;
 display:flex;
 flex-direction:column;
 background:
 radial-gradient(circle at 20% 20%,#6688ff18,transparent 48%),
 var(--bg);
}
#welcome{
 text-align:center;
 margin:auto;
 padding:20px;
}
#conversation{
 display:flex;
 flex-direction:column;
 height:100%;
}
#messages{
 flex:1;
 overflow:auto;
 display:flex;
 flex-direction:column;
 gap:8px;
 padding:18px max(12px,5%);
}
.bubble{
 flex-shrink:0;
 align-self:flex-start;
 max-width:80%;
 min-width:95px;
 padding:10px 14px;
 background:var(--other);
 border-radius:19px 19px 5px 19px;
 overflow-wrap:anywhere;
 box-shadow:0 2px 4px #00000009;
}
.mine{
 align-self:flex-end;
 background:var(--mine);
 border-radius:19px 19px 19px 5px;
}
.sender{
 color:var(--accent);
 font-size:12px;
 font-weight:bold;
 margin-bottom:6px;
}
.msg{
 white-space:pre-wrap;
 font-size:14px;
 line-height:1.9;
}
.quote{
 padding:8px;
 border-radius:10px;
 border-right:3px solid var(--accent);
 background:#80808015;
 font-size:12px;
 margin-bottom:6px;
}
.meta{
 display:flex;
 align-items:center;
 justify-content:flex-end;
 gap:7px;
 font-size:11px;
 color:var(--muted);
}
.meta button{padding:4px 7px}
.media{
 display:block;
 max-width:100%;
 max-height:340px;
 border-radius:15px;
 margin:7px 0;
}
a{color:var(--accent)}
#composer{
 background:var(--panel);
 padding:10px;
 border-top:1px solid var(--line);
 padding-bottom:max(10px,env(safe-area-inset-bottom));
}
.inputRow{
 display:flex;
 align-items:flex-end;
 gap:5px;
}
#message{
 min-height:45px;
 max-height:150px;
}
#send{height:45px}
#fileBox,#replyBox{
 background:var(--soft);
 border-radius:12px;
 padding:9px;
 margin-bottom:7px;
}
dialog{
 width:min(440px,95%);
 max-height:87dvh;
 overflow:auto;
 background:var(--panel);
 color:var(--text);
 border:1px solid var(--line);
 border-radius:25px;
 padding:21px;
 box-shadow:0 20px 75px #0004;
}
dialog::backdrop{
 background:#06132c99;
 backdrop-filter:blur(5px);
}
dialog input,dialog textarea{
 margin:7px 0;
}
.option{
 display:block;
 width:100%;
 margin-top:7px;
 padding:14px;
 background:var(--soft);
 text-align:right;
}
.option.primary{background:var(--accent)}
#toast{
 position:fixed;
 z-index:9999;
 bottom:23px;
 left:50%;
 transform:translateX(-50%);
 background:#14243e;
 color:white;
 min-width:200px;
 max-width:92%;
 padding:14px 22px;
 border-radius:15px;
 text-align:center;
 box-shadow:0 8px 30px #0004;
}
#back{display:none}
#callScreen{
 position:fixed;
 inset:0;
 z-index:5000;
 display:flex;
 justify-content:center;
 align-items:center;
 background:linear-gradient(150deg,#101a30,#243268);
 color:white;
}
#remoteVideo{
 position:absolute;
 width:100%;
 height:100%;
 inset:0;
 object-fit:contain;
}
#localVideo{
 position:absolute;
 top:18px;
 left:18px;
 width:min(28%,220px);
 max-height:30%;
 border-radius:18px;
 background:black;
 border:2px solid #ffffff60;
}
.callInfo{
 position:absolute;
 top:15%;
 z-index:2;
 text-align:center;
 border-radius:20px;
 background:#0004;
 padding:13px 25px;
}
.callControls{
 position:absolute;
 bottom:max(32px,env(safe-area-inset-bottom));
 display:flex;
 gap:10px;
 z-index:3;
 flex-wrap:wrap;
 justify-content:center;
}
.callControls button{
 min-width:58px;
 height:58px;
 background:#ffffff30;
 color:white;
 border-radius:40px;
 font-size:18px;
}
#hangup{background:#ec3657}
#acceptCall{background:#1db875}
.fingerprint{
 direction:ltr;
 font-family:monospace;
 word-break:break-all;
 user-select:all;
 background:var(--soft);
 padding:12px;
 border-radius:12px;
}
@media(max-width:760px){
 #sidebar{width:100%}
 #chat{display:none}
 #app.open #sidebar{display:none}
 #app.open #chat{display:flex;width:100%}
 #back{display:block}
 .bar{padding:8px;gap:3px}
 .bar button{padding:8px}
 .bubble{max-width:89%}
 .inputRow button{padding:9px}
 input,textarea{font-size:16px}
 #composer{padding:8px}
}
</style>
</head>

<body>

<section id="login">
<div class="card">

 <div class="logo">X</div>

 <h1 class="brand">NOVA X</h1>

 <p class="small">پیام‌رسان شخصی و رمزگذاری‌شده</p>

 <div id="gateSection" hidden>

  <h3>🔐 ورود به شبکه خصوصی</h3>

  <p class="small">
   کد دسترسی نمایش‌داده‌شده روی کامپیوتر سرور را وارد کن.
  </p>

  <input id="gateCode"
   type="password"
   autocomplete="off"
   dir="ltr"
   placeholder="Internet access code">

  <button id="gateButton" class="primary" style="width:100%">
   ورود به شبکه
  </button>

 </div>

 <form id="authForm">

  <input id="display"
   maxlength="40"
   placeholder="نام نمایشی برای ثبت‌نام">

  <input id="username"
   dir="ltr"
   autocomplete="username"
   placeholder="نام کاربری انگلیسی">

  <input id="password"
   type="password"
   autocomplete="current-password"
   placeholder="رمز ورود؛ حداقل ۴ کاراکتر">

  <input id="vaultPassword"
   type="password"
   autocomplete="off"
   placeholder="رمز صندوق (اختیاری؛ خالی بگذار)">

  <p class="small">
   رمز صندوق باید با رمز ورود متفاوت باشد.
   آن را فراموش نکن؛ امکان بازیابی آن وجود ندارد.
  </p>

  <button class="primary" id="loginButton"
   style="width:100%">
   ورود به حساب
  </button>

  <button type="button" id="registerButton"
   style="width:100%;background:var(--soft)">
   ساخت حساب جدید
  </button>

 </form>

 <p id="authError" class="danger"></p>

 <div class="small">NOVA X • Internet Universal</div>

</div>
</section>

<main id="app" hidden>

<aside id="sidebar">

 <div class="bar">
  <button id="settings">☰</button>
  <strong class="brand flex">NOVA X</strong>
  <button id="aiButton">🤖</button>
  <button id="theme">◐</button>
 </div>

 <div class="search">
  <input id="roomSearch" placeholder="جست‌وجوی گفت‌وگوها">
 </div>
 <div style="padding:0 10px 8px"><button id="friendsBig" class="primary" style="width:100%">👥 دوستان — همه‌ی افراد برنامه</button></div>

 <div class="tabs">
  <button id="normal" class="active">گفت‌وگوها</button>
  <button id="archive">بایگانی</button>
  <button id="friends">دوستان</button>
 </div>

 <div id="connection">در حال اتصال...</div>

 <div id="rooms"></div>

 <button id="newChat" class="primary">✎</button>

</aside>

<section id="chat">

 <div id="welcome">
  <div class="logo">X</div>
  <h1 class="brand">NOVA X</h1>
  <p>یک گفت‌وگو انتخاب کن</p>
  <p class="small">🔐 رمزگذاری روی دستگاه شما</p>
 </div>

 <div id="conversation" hidden>

  <div class="bar">

   <button id="back">➜</button>

   <div class="avatar" id="chatAvatar"></div>

   <div class="flex">
    <div id="chatTitle" class="ellipsis"></div>
    <div id="chatStatus" class="small"></div>
   </div>

   <button id="audioCall">📞</button>
   <button id="videoCall">📹</button>
   <button id="roomMenu">⋮</button>

  </div>

  <div id="messageSearchBox" class="search" hidden>
   <input id="messageSearch"
    placeholder="جست‌وجو در پیام‌های بارگذاری‌شده">
  </div>

  <div id="messages"></div>

  <section id="composer">

   <div id="replyBox" hidden></div>
   <div id="fileBox" hidden></div>

   <div class="inputRow">

    <button id="attach">📎</button>
    <input id="file" type="file" hidden>

    <textarea id="message"
     rows="1"
     maxlength="4096"
     placeholder="پیام بنویس..."></textarea>

    <button id="voice">🎙️</button>
    <button id="send" class="primary">ارسال</button>

   </div>

  </section>

 </div>

</section>

</main>

<section id="callScreen" hidden>

 <video id="remoteVideo" autoplay playsinline></video>

 <video id="localVideo" autoplay muted playsinline></video>

 <div class="callInfo">
  <h2 id="callName"></h2>
  <p id="callStatus">در حال اتصال...</p>
 </div>

 <div class="callControls">
  <button id="acceptCall" hidden>پاسخ</button>
  <button id="muteCall">🎙️</button>
  <button id="cameraCall">📹</button>
  <button id="hangup">📵</button>
 </div>

</section>

<dialog id="modal"></dialog>

<div id="toast" hidden></div>

<script src="/crypto.js"></script>

<script>
"use strict";

const $=id=>document.getElementById(id);

const encoder=new TextEncoder();
const decoder=new TextDecoder();

const gateRequired=__NOVA_GATE__;

let me=null;
let keys=null;
let rooms=[];
let current=null;
let messages=[];
let archiveMode=false;
let friendsMode=false;
let selectedFile=null;
let reply=null;
let pending=null;
let sending=false;
let refreshing=false;
let recorder=null;
let before=0;
let signature="";
let revision=0;
let readSent=0;
let toastTimer;
let installEvent=null;
let mediaURLs=[];
let activeCall=null;
let lastSignal=0;
let signalBusy=false;
let loadingNumber=0;

const modal=$("modal");

$("gateSection").hidden=!gateRequired;
$("authForm").hidden=gateRequired;

function el(tag,value,cls){
 const e=document.createElement(tag);
 if(value!==undefined)e.textContent=value;
 if(cls)e.className=cls;
 return e;
}

function notify(message){
 $("toast").textContent=message;
 $("toast").hidden=false;

 clearTimeout(toastTimer);

 toastTimer=setTimeout(()=>{
  $("toast").hidden=true;
 },4000);
}

function btn(label,fn,cls="option"){
 const b=el("button",label,cls);
 b.type="button";

 b.onclick=async()=>{
  try{
   await fn();
  }catch(e){
   notify(e.message);
  }
 };

 return b;
}

function dialog(title){
 modal.replaceChildren();

 const head=el("div",undefined,"bar");

 head.append(el("strong",title,"flex"));

 head.append(btn("✕",()=>modal.close(),""));

 modal.append(head);

 if(!modal.open)modal.showModal();

 return modal;
}

function field(placeholder,value="",type="text"){
 const x=el("input");
 x.placeholder=placeholder;
 x.type=type;
 x.value=value;
 return x;
}

async function api(path,data){
 const options={
  method:data===undefined?"GET":"POST",
  credentials:"same-origin",
  cache:"no-store",
  headers:{"X-Nova":"1"}
 };

 if(data!==undefined){
  if(data instanceof FormData){
   options.body=data;
  }else{
   options.headers["Content-Type"]="application/json";
   options.body=JSON.stringify(data);
  }
 }

 const response=await fetch("/api/"+path,options);

 const result=await response.json().catch(()=>({}));

 if(!response.ok){
  if(response.status===401&&me){
   location.reload();
  }

  const error=new Error(
   result.error||"ارتباط با سرور برقرار نشد"
  );

  error.status=response.status;

  throw error;
 }

 return result;
}

$("gateButton").onclick=async()=>{
 try{
  $("gateButton").disabled=true;

  await api("gate",{
   code:$("gateCode").value.trim()
  });
  try{localStorage.setItem("novaGate",$("gateCode").value.trim());}catch(e){}

  $("gateCode").value="";
  $("authError").textContent="";

  $("gateSection").hidden=true;
  $("authForm").hidden=false;

 }catch(e){
  $("authError").textContent=e.message;

 }finally{
  $("gateButton").disabled=false;
 }
};

$("gateCode").onkeydown=e=>{
 if(e.key==="Enter")$("gateButton").click();
};

// ==========================================================
// CLIENT SIDE ENCRYPTION
// ==========================================================

function cryptoCheck(){
 if(!window.isSecureContext||!window.crypto?.subtle){
  throw new Error(
   "برای ورود باید از HTTPS یا localhost استفاده کنی"
  );
 }

 if(!window.nacl){
  throw new Error("کتابخانه رمزگذاری دریافت نشده است");
 }
}

function b64(bytes){
 let result="";

 for(let i=0;i<bytes.length;i+=8192){
  result+=String.fromCharCode(
   ...bytes.subarray(i,i+8192)
  );
 }

 return btoa(result);
}

function un64(value){
 return Uint8Array.from(
  atob(value),
  c=>c.charCodeAt(0)
 );
}

function randomID(){
 return Array.from(
  nacl.randomBytes(16),
  n=>n.toString(16).padStart(2,"0")
 ).join("");
}

async function vaultKey(password,salt){
 const material=await crypto.subtle.importKey(
  "raw",
  encoder.encode(password),
  "PBKDF2",
  false,
  ["deriveKey"]
 );

 return crypto.subtle.deriveKey(
  {
   name:"PBKDF2",
   hash:"SHA-256",
   iterations:600000,
   salt
  },
  material,
  {name:"AES-GCM",length:256},
  false,
  ["encrypt","decrypt"]
 );
}

async function createVault(secret,password){
 const salt=nacl.randomBytes(16);
 const iv=nacl.randomBytes(12);

 const key=await vaultKey(password,salt);

 const encrypted=await crypto.subtle.encrypt(
  {name:"AES-GCM",iv},
  key,
  secret
 );

 return {
  salt:b64(salt),
  iv:b64(iv),
  cipher:b64(new Uint8Array(encrypted))
 };
}

async function unlockVault(vault,password){
 try{
  const key=await vaultKey(
   password,
   un64(vault.salt)
  );

  const secret=await crypto.subtle.decrypt(
   {
    name:"AES-GCM",
    iv:un64(vault.iv)
   },
   key,
   un64(vault.cipher)
  );

  return nacl.box.keyPair.fromSecretKey(
   new Uint8Array(secret)
  );

 }catch(e){
  throw new Error("رمز صندوق پیام‌ها اشتباه است");
 }
}

async function fingerprint(publicKey){
 const digest=await crypto.subtle.digest(
  "SHA-256",
  un64(publicKey)
 );

 return Array.from(
  new Uint8Array(digest),
  x=>x.toString(16).padStart(2,"0")
 ).join("").match(/.{1,4}/g).join(" ");
}

function checkContact(person){
 if(person.id===me.id){
  if(person.public!==me.public){
   throw new Error("کلید حساب شما تغییر کرده است");
  }

  return;
 }

 const name="novaPin:"+me.id+":"+person.id;

 const saved=localStorage.getItem(name);

 if(saved&&saved!==person.public){
  throw new Error(
   "هشدار امنیتی: کلید مخاطب تغییر کرده است"
  );
 }

 if(!saved){
  localStorage.setItem(name,person.public);
 }
}

function encryptFor(person,payload){
 checkContact(person);

 const nonce=nacl.randomBytes(nacl.box.nonceLength);

 const data=encoder.encode(
  JSON.stringify(payload)
 );

 const cipher=nacl.box(
  data,
  nonce,
  un64(person.public),
  keys.secretKey
 );

 return {
  n:b64(nonce),
  c:b64(cipher)
 };
}

function decryptFrom(person,packet){
 checkContact(person);

 const plain=nacl.box.open(
  un64(packet.c),
  un64(packet.n),
  un64(person.public),
  keys.secretKey
 );

 if(!plain){
  throw new Error("رمزگشایی ناموفق بود");
 }

 return JSON.parse(
  decoder.decode(plain)
 );
}

async function makePackets(rid,cid,payload){
 const people=await api("members/"+rid);

 const result={};

 for(const person of people){
  result[person.id]=encryptFor(person,{
   version:1,
   type:"message",
   room:rid,
   sender:me.id,
   recipient:person.id,
   cid,
   payload
  });
 }

 return result;
}

// ==========================================================
// LOGIN AND REGISTER
// ==========================================================

async function authenticate(register){
 $("authError").textContent="";
 $("loginButton").disabled=true;
 $("registerButton").disabled=true;

 let loggedIn=false;

 try{
  cryptoCheck();

  const password=$("password").value;
  const vaultPassword=$("vaultPassword").value;

  if(password.length<4){
   throw new Error("رمز ورود حداقل ۴ کاراکتر باشد");
  }
  const vaultPass=vaultPassword.length>=4?vaultPassword:password+"-nova-vault";

  const data={
   register,
   username:$("username").value,
   display:$("display").value,
   password
  };

  let generated;

  if(register){
   generated=nacl.box.keyPair();

   data.public=b64(generated.publicKey);

   data.vault=await createVault(
    generated.secretKey,
    vaultPass
   );
  }

  await api("auth",data);

  loggedIn=true;

  const user=await api("me");

  const pair=generated||await unlockVault(
   user.vault,
   vaultPass
  );

  if(b64(pair.publicKey)!==user.public){
   throw new Error("کلید حساب قابل تأیید نیست");
  }

  me=user;
  keys=pair;
  try{localStorage.setItem("novaLogin",JSON.stringify({username:$("username").value,password,vaultPass}));}catch(e){}

  $("password").value="";
  $("vaultPassword").value="";

  $("login").hidden=true;
  $("app").hidden=false;

  await refresh();
  await pollSignals();

 }catch(e){
  $("authError").textContent=e.message;

  if(loggedIn&&!me){
   await api("logout",{}).catch(()=>{});

   if(gateRequired){
    $("gateSection").hidden=false;
    $("authForm").hidden=true;
   }
  }

 }finally{
  $("loginButton").disabled=false;
  $("registerButton").disabled=false;
 }
}

$("authForm").onsubmit=e=>{
 e.preventDefault();
 authenticate(false);
};

$("registerButton").onclick=()=>{
 authenticate(true);
};


// AUTO LOGIN
(async()=>{
 try{
  const gate=localStorage.getItem("novaGate");
  if(gateRequired&&gate){
   await api("gate",{code:gate});
   $("gateSection").hidden=true;
   $("authForm").hidden=false;
  }
  const saved=JSON.parse(localStorage.getItem("novaLogin")||"null");
  if(saved&&saved.username){
   $("username").value=saved.username;
   $("password").value=saved.password;
   $("vaultPassword").value=saved.vaultPass||"";
   await authenticate(false);
  }
 }catch(e){}
})();

// ==========================================================
// THEME
// ==========================================================

function setTheme(dark){
 document.body.classList.toggle("dark",dark);

 localStorage.setItem(
  "novaTheme",
  dark?"dark":"light"
 );
}

setTheme(
 localStorage.getItem("novaTheme")==="dark"
);

$("theme").onclick=()=>{
 setTheme(
  !document.body.classList.contains("dark")
 );
};

// ==========================================================
// ROOM LIST
// ==========================================================


let friendsMode=false;
let friendsList=[];

async function loadFriends(){
 try{
  friendsList=await api("users?q=");
 }catch(e){
  friendsList=[];
 }
 if(friendsMode)renderFriends();
}

function renderFriends(){
 const box=$("rooms");
 box.replaceChildren();
 const q=$("roomSearch").value.trim().toLowerCase().replace(/^@/,"");
 const visible=friendsList.filter(u=>
  !q||u.display.toLowerCase().includes(q)||u.username.toLowerCase().includes(q)
 );
 if(!visible.length){
  box.append(el("p",friendsList.length?"کسی پیدا نشد":"هنوز کاربر دیگری ثبت‌نام نکرده","small"));
 }
 for(const u of visible){
  const row=el("button",undefined,"room");
  row.append(el("div",u.display.slice(0,1),"avatar"));
  const center=el("div",undefined,"flex");
  center.append(el("div",u.display,"ellipsis"));
  center.append(el("div","@"+u.username+(u.bio?" • "+u.bio:""),"small ellipsis"));
  row.append(center);
  row.onclick=async()=>{
   try{
    checkContact(u);
    const result=await api("create",{kind:"private",user:u.id});
    rooms=await api("rooms");
    const room=rooms.find(r=>r.id===result.id);
    switchTab(false);
    if(room)await openRoom(room);
   }catch(e){notify(e.message);}
  };
  box.append(row);
 }
}

function showFriends(){
 friendsMode=true;
 $("normal").classList.remove("active");
 $("archive").classList.remove("active");
 $("friends").classList.add("active");
 $("roomSearch").placeholder="جست‌وجوی دوستان";
 loadFriends();
 renderFriends();
}

function renderRooms(){
 if(friendsMode){renderFriends();return;}
 const box=$("rooms");

 box.replaceChildren();

 const q=$("roomSearch").value.trim().toLowerCase();

 const visible=rooms.filter(r=>
  Boolean(r.archived)===archiveMode&&
  (
   r.title.toLowerCase().includes(q)||
   (r.username||"").includes(q)
  )
 );

 if(!visible.length){
  box.append(el("p","گفت‌وگویی پیدا نشد","small"));
 }

 for(const r of visible){
  const row=el(
   "button",
   undefined,
   "room"+(current?.id===r.id?" selected":"")
  );

  const icon=
   r.kind==="saved"?"🔖":
   r.kind==="group"?"👥":
   r.kind==="channel"?"📢":
   r.title.slice(0,1);

  row.append(el("div",icon,"avatar"));

  const center=el("div",undefined,"flex");

  center.append(el(
   "div",
   (r.pinned?"📌 ":"")+r.title,
   "ellipsis"
  ));

  center.append(el(
   "div",
   r.blocked?"ارتباط مسدود است":
   r.online?"🟢 آنلاین":
   r.latest?"🔐 پیام رمزگذاری‌شده":
   "شروع گفت‌وگو",
   "small ellipsis"
  ));

  row.append(center);

  if(r.unread){
   row.append(el("span",r.unread,"badge"));
  }

  row.onclick=()=>openRoom(r);

  box.append(row);
 }
}

$("roomSearch").oninput=renderRooms;

function switchTab(value){
 friendsMode=false;
 $("friends").classList.remove("active");
 $("roomSearch").placeholder="جست‌وجوی گفت‌وگوها";
 archiveMode=value;

 $("normal").classList.toggle("active",!value);
 $("archive").classList.toggle("active",value);

 renderRooms();
}

$("normal").onclick=()=>switchTab(false);
$("archive").onclick=()=>switchTab(true);
$("friends").onclick=showFriends;
$("friendsBig").onclick=showFriends;

function releaseMedia(){
 for(const url of mediaURLs){
  URL.revokeObjectURL(url);
 }

 mediaURLs=[];
}

function resetComposer(){
 selectedFile=null;
 reply=null;
 pending=null;

 $("file").value="";
 $("fileBox").hidden=true;
 $("replyBox").hidden=true;
}

function updateHeader(){
 if(!current)return;

 $("chatTitle").textContent=current.title;

 $("chatAvatar").textContent=
  current.title.slice(0,1);

 $("chatStatus").textContent=
  current.blocked?"ارتباط مسدود است":
  current.kind==="private"?
  (current.online?"🟢 آنلاین":"🔐 خصوصی"):
  current.kind==="saved"?"فضای شخصی":
  current.count+" عضو";

 const canCall=
  current.kind==="private"&&!current.blocked;

 $("audioCall").hidden=!canCall;
 $("videoCall").hidden=!canCall;

 $("composer").hidden=
  current.blocked||
  (
   current.kind==="channel"&&
   current.owner!==me.id
  );
}

async function openRoom(room){
 if(sending)return;

 if(recorder?.state==="recording"){
  notify("ابتدا ضبط صدا را متوقف کن");
  return;
 }

 revision++;

 releaseMedia();

 current=room;
 messages=[];
 before=0;
 signature="";
 readSent=0;

 resetComposer();

 $("message").value="";
 $("messageSearch").value="";
 $("messageSearchBox").hidden=true;

 $("messages").replaceChildren();

 $("app").classList.add("open");
 $("welcome").hidden=true;
 $("conversation").hidden=false;

 updateHeader();
 renderRooms();

 try{
  await loadMessages(true);

 }catch(e){
  notify(e.message);
 }
}

$("back").onclick=()=>{
 if(sending||recorder?.state==="recording")return;

 revision++;

 releaseMedia();

 current=null;

 $("app").classList.remove("open");

 $("conversation").hidden=true;
 $("welcome").hidden=false;

 resetComposer();

 renderRooms();
};

async function refresh(){
 if(refreshing||!me||document.hidden)return;

 refreshing=true;

 try{
  rooms=await api("rooms");

  renderRooms();

  if(current){
   const updated=rooms.find(r=>r.id===current.id);

   if(updated){
    current=updated;

    updateHeader();

    await loadMessages();
   }
  }

  $("connection").textContent="🟢 متصل";

 }catch(e){
  $("connection").textContent="🔴 ارتباط برقرار نیست";

 }finally{
  refreshing=false;
 }
}

setInterval(refresh,3000);

window.addEventListener("online",refresh);

window.addEventListener("offline",()=>{
 $("connection").textContent="🔴 آفلاین";
});

document.addEventListener("visibilitychange",()=>{
 if(!document.hidden){
  refresh();
  pollSignals();
 }
});

// ==========================================================
// NEW CHAT
// ==========================================================

async function afterCreate(id){
 modal.close();

 rooms=await api("rooms");

 const room=rooms.find(r=>r.id===id);

 if(room){
  switchTab(Boolean(room.archived));
  await openRoom(room);
 }
}

$("newChat").onclick=()=>{
 const d=dialog("گفت‌وگوی جدید");

 const search=field("نام کاربری یا نام شخص");

 const list=el("div");

 d.append(search,list);

 let timer;

 search.oninput=()=>{
  clearTimeout(timer);

  timer=setTimeout(async()=>{
   try{
    const q=search.value.trim();



    const people=await api(
     "users?q="+encodeURIComponent(q)
    );

    if(search.value.trim()!==q)return;

    list.replaceChildren();

    for(const person of people){
     list.append(btn(
      person.display+"  @"+person.username,
      async()=>{
       checkContact(person);

       const result=await api("create",{
        kind:"private",
        user:person.id
       });

       await afterCreate(result.id);
      }
     ));
    }

    if(!people.length){
     list.append(el("p","کاربری پیدا نشد","small"));
    }

   }catch(e){
    notify(e.message);
   }
  },350);
 };

 d.append(btn("👥 ایجاد گروه",()=>{
  createGroup("group");
 }));

 d.append(btn("📢 ایجاد کانال",()=>{
  createGroup("channel");
 }));

 search.dispatchEvent(new Event("input"));
 search.focus();
};

function createGroup(kind){
 const d=dialog(
  kind==="group"?"ساخت گروه":"ساخت کانال"
 );

 const title=field("نام");

 const members=field("نام کاربری اعضا با ویرگول");

 d.append(title,members);

 d.append(el(
  "p",
  "مثال: ali123, sara456",
  "small"
 ));

 d.append(btn(
  "ساخت",
  async()=>{
   const room=await api("create",{
    kind,
    title:title.value,
    members:members.value
   });

   await afterCreate(room.id);
  },
  "option primary"
 ));
}

// ==========================================================
// ATTACHMENTS AND VOICE
// ==========================================================

function showFile(){
 const box=$("fileBox");

 box.replaceChildren();

 if(!selectedFile){
  box.hidden=true;
  return;
 }

 box.hidden=false;

 box.append(el("span","📎 "+selectedFile.name));

 box.append(btn("✕",()=>{
  if(sending)return;

  selectedFile=null;
  pending=null;
  $("file").value="";
  showFile();
 },""));
}

$("attach").onclick=()=>$("file").click();

$("file").onchange=()=>{
 const file=$("file").files[0];

 if(!file)return;

 if(file.size>20*1024*1024||!file.size){
  notify("حداکثر حجم فایل ۲۰ مگابایت است");
  $("file").value="";
  return;
 }

 selectedFile=file;
 pending=null;

 showFile();
};

$("voice").onclick=async()=>{
 if(recorder?.state==="recording"){
  recorder.stop();
  return;
 }

 if(
  !navigator.mediaDevices?.getUserMedia||
  !window.MediaRecorder
 ){
  notify("مرورگر یا اتصال امن برای ضبط صدا لازم است");
  return;
 }

 let stream;

 try{
  const rid=current.id;

  stream=await navigator.mediaDevices.getUserMedia({
   audio:true
  });

  if(current?.id!==rid){
   stream.getTracks().forEach(t=>t.stop());
   return;
  }

  const rec=new MediaRecorder(stream);

  recorder=rec;

  const chunks=[];

  rec.ondataavailable=e=>{
   if(e.data.size)chunks.push(e.data);
  };

  rec.onstop=()=>{
   stream.getTracks().forEach(t=>t.stop());

   $("voice").textContent="🎙️";

   if(current?.id!==rid)return;

   const type=rec.mimeType||"audio/webm";

   const ext=
    type.includes("mp4")?"mp4":
    type.includes("ogg")?"ogg":"webm";

   selectedFile=new File(
    chunks,
    "voice-"+Date.now()+"."+ext,
    {type}
   );

   pending=null;

   showFile();
  };

  rec.start();

  $("voice").textContent="⏹️";

  notify("ضبط شروع شد؛ برای پایان دوباره لمس کن");

  setTimeout(()=>{
   if(rec.state==="recording")rec.stop();
  },120000);

 }catch(e){
  if(stream){
   stream.getTracks().forEach(t=>t.stop());
  }

  notify("دسترسی به میکروفون برقرار نشد");
 }
};

// ==========================================================
// SEND MESSAGES
// ==========================================================

$("message").oninput=()=>{
 pending=null;

 const t=$("message");

 t.style.height="auto";

 t.style.height=Math.min(t.scrollHeight,150)+"px";
};

function showReply(m){
 reply={
  id:m.id,
  name:m.display,
  text:(
   m.content.text||
   m.content.file?.name||
   ""
  ).slice(0,100)
 };

 pending=null;

 const box=$("replyBox");

 box.hidden=false;
 box.replaceChildren();

 box.append(el(
  "span",
  "پاسخ به "+reply.name+": "+reply.text
 ));

 box.append(btn("✕",()=>{
  if(sending)return;

  reply=null;
  pending=null;
  box.hidden=true;
 },""));
}

async function send(){
 if(!current||sending)return;

 if(recorder?.state==="recording"){
  notify("ابتدا ضبط را متوقف کن");
  return;
 }

 const value=$("message").value.trim();

 if(!value&&!selectedFile)return;

 const rid=current.id;

 sending=true;

 const controls=[
  "send","message","attach","voice"
 ];

 controls.forEach(id=>$(id).disabled=true);

 try{
  if(!pending){
   const cid=randomID();

   const payload={
    text:value,
    reply,
    file:null
   };

   let encryptedFile=null;

   if(selectedFile){
    if(
     !selectedFile.size||
     selectedFile.size>20*1024*1024
    ){
     throw new Error("حجم فایل نامعتبر است");
    }

    const raw=new Uint8Array(
     await selectedFile.arrayBuffer()
    );

    const fileKey=nacl.randomBytes(
     nacl.secretbox.keyLength
    );

    const nonce=nacl.randomBytes(
     nacl.secretbox.nonceLength
    );

    const encrypted=nacl.secretbox(
     raw,
     nonce,
     fileKey
    );

    payload.file={
     name:selectedFile.name.slice(0,160),
     mime:selectedFile.type||"application/octet-stream",
     key:b64(fileKey),
     nonce:b64(nonce)
    };

    encryptedFile=new Blob(
     [encrypted],
     {type:"application/octet-stream"}
    );
   }

   const packets=await makePackets(
    rid,
    cid,
    payload
   );

   pending={
    cid,
    packets,
    encryptedFile
   };
  }

  const form=new FormData();

  form.append("cid",pending.cid);

  form.append(
   "packets",
   JSON.stringify(pending.packets)
  );

  if(pending.encryptedFile){
   form.append(
    "file",
    pending.encryptedFile,
    "encrypted.bin"
   );
  }

  await api("send/"+rid,form);

  $("message").value="";
  $("message").style.height="auto";

  resetComposer();

  before=0;
  signature="";

  $("messageSearch").value="";

  await loadMessages(true);

  await refresh();

 }catch(e){
  if(e.status===409)pending=null;

  notify(e.message);

 }finally{
  sending=false;

  controls.forEach(id=>$(id).disabled=false);
 }
}

$("send").onclick=send;

$("message").onkeydown=e=>{
 if(
  e.key==="Enter"&&
  !e.shiftKey&&
  !e.isComposing
 ){
  e.preventDefault();
  send();
 }
};

// ==========================================================
// DECRYPT AND DISPLAY MESSAGES
// ==========================================================

function decodeMessage(m,rid){
 try{
  const result=decryptFrom({
   id:m.sender,
   public:m.public
  },m.packet);

  if(
   result.type!=="message"||
   result.room!==rid||
   result.sender!==m.sender||
   result.recipient!==me.id||
   result.cid!==m.cid||
   !result.payload||
   typeof result.payload.text!=="string"
  ){
   throw new Error("اطلاعات پیام قابل تأیید نیست");
  }

  m.content=result.payload;
  m.valid=true;

 }catch(e){
  m.content={
   text:"⚠️ "+e.message,
   reply:null,
   file:null
  };

  m.valid=false;
 }

 return m;
}

async function openAttachment(m,container){
 const info=m.content.file;

 const response=await fetch(
  "/api/file/"+m.id,
  {
   credentials:"same-origin",
   cache:"no-store"
  }
 );

 if(!response.ok){
  throw new Error("فایل دریافت نشد");
 }

 const encrypted=new Uint8Array(
  await response.arrayBuffer()
 );

 const raw=nacl.secretbox.open(
  encrypted,
  un64(info.nonce),
  un64(info.key)
 );

 if(!raw){
  throw new Error("رمزگشایی فایل ناموفق بود");
 }

 if(!container.isConnected)return;

 const allowed=[
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
  "audio/mpeg",
  "audio/ogg",
  "audio/webm",
  "audio/mp4",
  "audio/wav",
  "video/mp4",
  "video/webm"
 ];

 const type=String(info.mime).split(";")[0];

 const safe=allowed.includes(type)
  ?type:"application/octet-stream";

 const url=URL.createObjectURL(
  new Blob([raw],{type:safe})
 );

 mediaURLs.push(url);

 container.replaceChildren();

 let media;

 if(safe.startsWith("image/")){
  media=el("img");
  media.alt=String(info.name);
 }

 if(safe.startsWith("audio/")){
  media=el("audio");
  media.controls=true;
 }

 if(safe.startsWith("video/")){
  media=el("video");
  media.controls=true;
  media.playsInline=true;
 }

 if(media){
  media.src=url;
  media.className="media";
  container.append(media);
 }

 const link=el("a","📥 دانلود "+info.name);

 link.href=url;

 link.download=String(info.name)
  .replace(/[\/\\]/g,"_");

 container.append(link);
}

function renderMessage(m){
 const mine=m.sender===me.id;

 const bubble=el(
  "div",
  undefined,
  "bubble"+(mine?" mine":"")
 );

 if(!mine){
  bubble.append(el("div",m.display,"sender"));
 }

 if(m.content.reply){
  bubble.append(el(
   "div",
   String(m.content.reply.name||"")+
   ": "+
   String(m.content.reply.text||"").slice(0,110),
   "quote"
  ));
 }

 if(m.content.file&&m.valid){
  const container=el("div");

  container.append(btn(
   "📎 "+m.content.file.name,
   ()=>openAttachment(m,container),
   ""
  ));

  bubble.append(container);
 }

 if(m.content.text){
  const t=el("div",m.content.text,"msg");

  t.dir="auto";

  bubble.append(t);
 }

 if(m.reactions.length){
  const reactions=el("div");

  for(const r of m.reactions){
   reactions.append(btn(
    r.emoji+" "+r.count,
    ()=>messageAction(
     m,
     "react",
     {emoji:r.emoji}
    ),
    ""
   ));
  }

  bubble.append(reactions);
 }

 const meta=el("div",undefined,"meta");

 meta.append(el(
  "span",
  (m.edited?"ویرایش‌شده • ":"")+
  new Date(m.created*1000).toLocaleTimeString(
   "fa-IR",
   {
    hour:"2-digit",
    minute:"2-digit"
   }
  )
 ));

 if(m.valid){
  meta.append(el("span","🔐"));
 }

 if(mine){
  meta.append(el(
   "span",
   current.kind==="private"&&
   current.otherread>=m.id?"✓✓":"✓"
  ));
 }

 meta.append(btn(
  "•••",
  ()=>messageMenu(m),
  ""
 ));

 bubble.append(meta);

 return bubble;
}

function drawMessages(force=false){
 const box=$("messages");

 const q=$("messageSearch").value.trim().toLowerCase();

 const nearBottom=
  box.scrollHeight-box.scrollTop-box.clientHeight<150;

 const oldPosition=box.scrollTop;

 releaseMedia();

 box.replaceChildren();

 if(messages.length===40){
  box.append(btn(
   "نمایش پیام‌های قدیمی‌تر",
   async()=>{
    before=messages[0].id;
    signature="";
    await loadMessages(true);
   },
   "small"
  ));
 }

 if(before){
  box.append(btn(
   "بازگشت به جدیدترین پیام‌ها",
   async()=>{
    before=0;
    signature="";
    await loadMessages(true);
   },
   "small"
  ));
 }

 const visible=messages.filter(m=>
  !q||
  m.content.text.toLowerCase().includes(q)||
  String(
   m.content.file?.name||""
  ).toLowerCase().includes(q)
 );

 if(!visible.length){
  box.append(el("p","پیامی پیدا نشد","small"));
 }

 for(const m of visible){
  box.append(renderMessage(m));
 }

 if(force||nearBottom){
  box.scrollTop=box.scrollHeight;

 }else{
  box.scrollTop=oldPosition;
 }
}

async function loadMessages(force=false){
 if(!current)return;

 const rid=current.id;
 const rev=revision;
 const page=before;
 const load=++loadingNumber;

 const result=await api(
  "messages/"+rid+"?before="+page
 );

 if(
  !current||
  current.id!==rid||
  revision!==rev||
  before!==page||
  load!==loadingNumber
 ){
  return;
 }

 const next=JSON.stringify([
  result,
  current.otherread,
  page
 ]);

 if(signature!==next||force){
  messages=result.map(m=>decodeMessage(m,rid));

  signature=next;

  drawMessages(force);
 }

 const box=$("messages");

 if(
  result.length&&
  !page&&
  !$("messageSearch").value&&
  !document.hidden&&
  box.scrollHeight-box.scrollTop-box.clientHeight<160
 ){
  const last=result[result.length-1].id;

  if(last>readSent&&last>current.lastread){
   await api("read/"+rid,{id:last});

   if(current?.id===rid){
    readSent=last;
   }
  }
 }
}

$("messageSearch").oninput=()=>{
 drawMessages(true);
};

async function messageAction(m,action,extra={}){
 await api("message/"+m.id,{
  action,
  ...extra
 });

 signature="";

 await loadMessages();
}

function messageMenu(m){
 const d=dialog("گزینه‌های پیام");

 const reactions=el("div");

 for(const emoji of [
  "❤️","👍","😂","🔥","👏","😢","😍"
 ]){
  reactions.append(btn(
   emoji,
   async()=>{
    modal.close();

    await messageAction(
     m,
     "react",
     {emoji}
    );
   },
   ""
  ));
 }

 d.append(reactions);

 if(m.valid){
  d.append(btn("↩ پاسخ",()=>{
   modal.close();
   showReply(m);
  }));

  if(m.content.text){
   d.append(btn("📋 کپی متن",async()=>{
    await navigator.clipboard.writeText(
     m.content.text
    );

    modal.close();

    notify("کپی شد");
   }));
  }
 }

 if(m.valid&&m.sender===me.id){
  d.append(btn("✏️ ویرایش",async()=>{
   const value=prompt(
    "متن جدید",
    m.content.text
   );

   if(!value?.trim())return;

   if(value.length>4096){
    throw new Error("متن بیش از حد طولانی است");
   }

   const payload={
    ...m.content,
    text:value.trim()
   };

   const packets=await makePackets(
    current.id,
    m.cid,
    payload
   );

   await messageAction(
    m,
    "edit",
    {packets}
   );

   modal.close();
  }));
 }

 if(
  m.sender===me.id||
  (
   current.owner===me.id&&
   ["group","channel"].includes(current.kind)
  )
 ){
  d.append(btn(
   "🗑 حذف برای همه",
   async()=>{
    if(confirm("پیام حذف شود؟")){
     await messageAction(m,"delete");
     modal.close();
    }
   },
   "option danger"
  ));
 }
}

// ==========================================================
// CHAT OPTIONS
// ==========================================================

$("roomMenu").onclick=()=>{
 if(!current)return;

 const room=current;

 const d=dialog(room.title);

 d.append(btn("🔍 جست‌وجوی پیام",()=>{
  modal.close();

  $("messageSearchBox").hidden=
   !$("messageSearchBox").hidden;

  $("messageSearch").value="";

  drawMessages(true);
 }));

 d.append(btn("🔐 کلیدهای امنیتی اعضا",async()=>{
  const people=await api(
   "members/"+room.id
  );

  const box=dialog("تأیید کلیدهای امنیتی");

  box.append(el(
   "p",
   "اثر انگشت را از راه ارتباطی مستقل با مخاطب مقایسه کن.",
   "small"
  ));

  for(const p of people){
   checkContact(p);

   box.append(el(
    "p",
    p.display+" @"+p.username
   ));

   box.append(el(
    "div",
    await fingerprint(p.public),
    "fingerprint"
   ));
  }
 }));

 for(const [key,title] of [
  [
   "pinned",
   room.pinned?"برداشتن سنجاق":"📌 سنجاق"
  ],
  [
   "archived",
   room.archived?"خروج از بایگانی":"📦 بایگانی"
  ]
 ]){
  d.append(btn(title,async()=>{
   await api(
    "preference/"+room.id,
    {key,value:!room[key]}
   );

   modal.close();

   await refresh();
  }));
 }

 if(
  room.owner===me.id&&
  ["group","channel"].includes(room.kind)
 ){
  d.append(btn("➕ اضافه کردن عضو",async()=>{
   const name=prompt("نام کاربری عضو جدید");

   if(name){
    await api("member/"+room.id,{
     username:name
    });

    modal.close();

    notify("عضو اضافه شد؛ فقط پیام‌های جدید را می‌بیند");

    await refresh();
   }
  }));
 }

 if(room.kind==="private"){
  d.append(btn(
   room.blocked_by_me?
   "رفع مسدودسازی":"🚫 مسدود کردن",
   async()=>{
    await api("block",{
     user:room.target,
     blocked:!room.blocked_by_me
    });

    modal.close();

    if(activeCall?.rid===room.id){
     await endCall(false);
    }

    await refresh();
   }
  ));
 }
};

// ==========================================================
// AI
// ==========================================================

$("aiButton").onclick=()=>{
 const d=dialog("🤖 NOVA AI");

 d.append(el(
  "p",
  "متنی که اینجا وارد می‌کنی برای پردازش به سرور و سرویس هوش مصنوعی ارسال می‌شود. اطلاعات محرمانه وارد نکن.",
  "small"
 ));

 if(!me.ai){
  d.append(el(
   "p",
   "کلید API هوش مصنوعی روی سرور تنظیم نشده است.",
   "danger"
  ));

  return;
 }

 const question=el("textarea");

 question.rows=5;
 question.maxLength=3000;

 question.placeholder=
  "سؤال، ترجمه یا درخواست خود را بنویس...";

 const answer=el("div",undefined,"msg");

 const button=btn(
  "ارسال به هوش مصنوعی",
  async()=>{
   if(!question.value.trim())return;

   button.disabled=true;

   answer.textContent="در حال دریافت پاسخ...";

   try{
    const result=await api("ai",{
     question:question.value
    });

    answer.textContent=result.answer;

   }catch(e){
    answer.textContent=e.message;

   }finally{
    button.disabled=false;
   }
  },
  "option primary"
 );

 d.append(question,button,answer);
};

// ==========================================================
// WEBRTC CALLS
// ==========================================================

async function getPeer(rid){
 const people=await api("members/"+rid);

 const peer=people.find(p=>p.id!==me.id);

 if(!peer||people.length!==2){
  throw new Error("مخاطب تماس پیدا نشد");
 }

 checkContact(peer);

 return peer;
}

async function signal(call,kind,extra={}){
 const packet=encryptFor(call.peer,{
  type:"call",
  kind,
  room:call.rid,
  sender:me.id,
  recipient:call.peer.id,
  callID:call.id,
  created:Date.now(),
  ...extra
 });

 await api("signal/"+call.rid,{packet});
}

function showCall(call,incoming){
 if(modal.open)modal.close();

 $("callScreen").hidden=false;

 $("callName").textContent=call.peer.display;

 $("callStatus").textContent=incoming?
  (call.video?"تماس تصویری ورودی":"تماس صوتی ورودی"):
  "در حال برقراری تماس...";

 $("acceptCall").hidden=!incoming;
 $("muteCall").hidden=incoming;

 $("cameraCall").hidden=
  incoming||!call.video;

 $("localVideo").hidden=!call.video;

 $("remoteVideo").style.opacity=
  call.video?"1":"0";
}

function waitICE(pc){
 return new Promise(resolve=>{
  if(pc.iceGatheringState==="complete"){
   resolve();
   return;
  }

  let done=false;

  const finish=()=>{
   if(done)return;

   done=true;

   pc.removeEventListener(
    "icegatheringstatechange",
    listener
   );

   resolve();
  };

  const listener=()=>{
   if(pc.iceGatheringState==="complete"){
    finish();
   }
  };

  pc.addEventListener(
   "icegatheringstatechange",
   listener
  );

  setTimeout(finish,12000);
 });
}

async function prepareCall(call){
 if(
  !window.RTCPeerConnection||
  !navigator.mediaDevices?.getUserMedia
 ){
  throw new Error(
   "تماس نیازمند HTTPS و مرورگر پشتیبانی‌شده است"
  );
 }

 const configuration=await api("ice");

 const stream=await navigator.mediaDevices.getUserMedia({
  audio:true,
  video:call.video?
   {
    facingMode:"user",
    width:{ideal:640},
    height:{ideal:480}
   }:false
 });

 if(activeCall!==call){
  stream.getTracks().forEach(t=>t.stop());

  throw new Error("تماس پایان یافت");
 }

 call.stream=stream;

 $("localVideo").srcObject=stream;

 const pc=new RTCPeerConnection(configuration);

 call.pc=pc;

 for(const track of stream.getTracks()){
  pc.addTrack(track,stream);
 }

 pc.ontrack=e=>{
  if(activeCall!==call)return;

  if(e.streams[0]){
   $("remoteVideo").srcObject=e.streams[0];

  }else{
   if(!$("remoteVideo").srcObject){
    $("remoteVideo").srcObject=new MediaStream();
   }

   $("remoteVideo").srcObject.addTrack(e.track);
  }

  $("remoteVideo").play().catch(()=>{
   $("callStatus").textContent=
    "برای پخش صدا صفحه تماس را لمس کن";
  });
 };

 pc.onconnectionstatechange=()=>{
  if(activeCall!==call)return;

  const state=pc.connectionState;

  if(state==="connected"){
   clearTimeout(call.timeout);

   $("callStatus").textContent="🟢 تماس برقرار شد";
  }

  if(state==="disconnected"){
   $("callStatus").textContent="ارتباط ضعیف شده است...";
  }

  if(state==="failed"){
   notify("تماس برقرار نشد؛ ممکن است TURN لازم باشد");

   endCall(true);
  }
 };

 return pc;
}

$("callScreen").onclick=()=>{
 $("remoteVideo").play().catch(()=>{});
};

async function startCall(video){
 if(
  activeCall||
  !current||
  current.kind!=="private"||
  current.blocked
 ){
  return;
 }

 const rid=current.id;

 let call;

 try{
  const peer=await getPeer(rid);

  if(activeCall||current?.id!==rid)return;

  call={
   id:randomID(),
   rid,
   peer,
   video
  };

  activeCall=call;

  showCall(call,false);

  const pc=await prepareCall(call);

  const offer=await pc.createOffer();

  await pc.setLocalDescription(offer);

  await waitICE(pc);

  if(activeCall!==call)return;

  await signal(call,"offer",{
   video,
   description:{
    type:pc.localDescription.type,
    sdp:pc.localDescription.sdp
   }
  });

  if(activeCall!==call)return;

  $("callStatus").textContent="در حال زنگ خوردن...";

  call.timeout=setTimeout(()=>{
   if(activeCall===call){
    notify("تماس بدون پاسخ ماند");
    endCall(true);
   }
  },60000);

 }catch(e){
  notify(e.message);

  if(call&&activeCall===call){
   await endCall(false);
  }
 }
}

async function acceptCall(){
 const call=activeCall;

 if(!call||!call.offer||call.accepting)return;

 call.accepting=true;

 try{
  clearTimeout(call.timeout);

  showCall(call,false);

  const pc=await prepareCall(call);

  await pc.setRemoteDescription(call.offer);

  const answer=await pc.createAnswer();

  await pc.setLocalDescription(answer);

  await waitICE(pc);

  if(activeCall!==call)return;

  await signal(call,"answer",{
   description:{
    type:pc.localDescription.type,
    sdp:pc.localDescription.sdp
   }
  });

  if(activeCall!==call)return;

  $("callStatus").textContent="در حال اتصال...";

  call.timeout=setTimeout(()=>{
   if(
    activeCall===call&&
    pc.connectionState!=="connected"
   ){
    endCall(true);
   }
  },45000);

 }catch(e){
  notify(e.message);

  if(activeCall===call){
   await endCall(true);
  }
 }
}

async function endCall(inform=true){
 const call=activeCall;

 if(!call)return;

 activeCall=null;

 clearTimeout(call.timeout);

 if(call.pc){
  call.pc.ontrack=null;
  call.pc.onconnectionstatechange=null;
  call.pc.close();
 }

 if(call.stream){
  call.stream.getTracks().forEach(t=>t.stop());
 }

 $("localVideo").srcObject=null;
 $("remoteVideo").srcObject=null;

 $("callScreen").hidden=true;

 $("muteCall").textContent="🎙️";
 $("cameraCall").textContent="📹";

 if(inform){
  await signal(call,"end").catch(()=>{});
 }
}

async function handleSignal(item){
 const peer={
  id:item.sender,
  display:item.display,
  username:item.username,
  public:item.public
 };

 const data=decryptFrom(peer,item.packet);

 if(
  data.type!=="call"||
  data.room!==item.room||
  data.sender!==item.sender||
  data.recipient!==me.id||
  typeof data.callID!=="string"||
  typeof data.created!=="number"||
  Math.abs(Date.now()-data.created)>90000
 ){
  return;
 }

 if(data.kind==="offer"){
  if(data.description?.type!=="offer")return;

  const call={
   id:data.callID,
   rid:item.room,
   peer,
   video:data.video===true,
   offer:data.description
  };

  if(activeCall){
   if(activeCall.id!==call.id){
    await signal(call,"busy").catch(()=>{});
   }

   return;
  }

  activeCall=call;

  showCall(call,true);

  call.timeout=setTimeout(()=>{
   if(activeCall===call){
    endCall(true);
   }
  },50000);

  return;
 }

 const call=activeCall;

 if(
  !call||
  call.id!==data.callID||
  call.rid!==item.room||
  call.peer.id!==item.sender
 ){
  return;
 }

 if(data.kind==="answer"){
  if(
   call.pc&&
   call.pc.signalingState==="have-local-offer"&&
   data.description?.type==="answer"
  ){
   await call.pc.setRemoteDescription(
    data.description
   );

   $("callStatus").textContent="در حال اتصال...";
  }
 }

 if(data.kind==="busy"){
  notify("مخاطب مشغول تماس دیگری است");

  await endCall(false);
 }

 if(data.kind==="end"){
  notify("تماس پایان یافت");

  await endCall(false);
 }
}

async function pollSignals(){
 if(
  !me||
  !keys||
  signalBusy||
  (document.hidden&&!activeCall)
 ){
  return;
 }

 signalBusy=true;

 try{
  const items=await api(
   "signals?after="+lastSignal
  );

  for(const item of items){
   lastSignal=Math.max(lastSignal,item.id);

   try{
    await handleSignal(item);

   }catch(e){
    notify(e.message);
   }
  }

 }catch(e){
  // Retry temporary connection errors.

 }finally{
  signalBusy=false;
 }
}

setInterval(pollSignals,2000);

$("audioCall").onclick=()=>startCall(false);
$("videoCall").onclick=()=>startCall(true);
$("acceptCall").onclick=acceptCall;
$("hangup").onclick=()=>endCall(true);

$("muteCall").onclick=()=>{
 const stream=activeCall?.stream;

 if(!stream)return;

 for(const track of stream.getAudioTracks()){
  track.enabled=!track.enabled;

  $("muteCall").textContent=
   track.enabled?"🎙️":"🔇";
 }
};

$("cameraCall").onclick=()=>{
 const stream=activeCall?.stream;

 if(!stream)return;

 for(const track of stream.getVideoTracks()){
  track.enabled=!track.enabled;

  $("cameraCall").textContent=
   track.enabled?"📹":"🚫";
 }
};

// ==========================================================
// SETTINGS
// ==========================================================

$("settings").onclick=async()=>{
 try{
  me=await api("me");

  const d=dialog("تنظیمات NOVA X");

  d.append(el("h3",me.display));

  d.append(el("p","@"+me.username,"small"));

  if(me.bio){
   d.append(el("p",me.bio));
  }

  d.append(el(
   "p",
   "فضای مصرفی: "+
   (me.used/1048576).toFixed(2)+
   " از ۵۰۰ مگابایت",
   "small"
  ));

  d.append(btn("👤 ویرایش پروفایل",()=>{
   const box=dialog("ویرایش پروفایل");

   const name=field("نام نمایشی",me.display);

   const bio=field("درباره من",me.bio);

   box.append(name,bio);

   box.append(btn(
    "ذخیره",
    async()=>{
     await api("profile",{
      display:name.value,
      bio:bio.value
     });

     me=await api("me");

     modal.close();

     notify("پروفایل ذخیره شد");

     await refresh();
    },
    "option primary"
   ));
  }));

  d.append(btn("🔖 پیام‌های ذخیره‌شده",async()=>{
   const saved=rooms.find(r=>r.kind==="saved");

   if(saved){
    modal.close();

    await openRoom(saved);
   }
  }));

  d.append(btn("🔐 اثر انگشت کلید من",async()=>{
   const box=dialog("کلید امنیتی من");

   box.append(el(
    "p",
    "اثر انگشت را از یک راه ارتباطی مستقل برای مخاطب ارسال کن.",
    "small"
   ));

   box.append(el(
    "div",
    await fingerprint(me.public),
    "fingerprint"
   ));
  }));

  d.append(btn("🌙 تغییر حالت شب و روز",()=>{
   setTheme(
    !document.body.classList.contains("dark")
   );
  }));

  d.append(btn("🎨 رنگ برنامه",()=>{
   const box=dialog("انتخاب رنگ");

   for(const color of [
    "#5268ed",
    "#168ac9",
    "#7960e8",
    "#099d80",
    "#db497c",
    "#d87821"
   ]){
    const b=btn("انتخاب",()=>{
     document.documentElement.style.setProperty(
      "--accent",
      color
     );

     localStorage.setItem("novaAccent",color);

     modal.close();
    });

    b.style.background=color;
    b.style.color="white";

    box.append(b);
   }
  }));

  d.append(btn("🔑 تغییر رمز ورود",()=>{
   const box=dialog("تغییر رمز ورود");

   const old=field("رمز فعلی","","password");
   const next=field("رمز جدید","","password");

   box.append(old,next);

   box.append(el(
    "p",
    "این گزینه رمز صندوق پیام‌ها را تغییر نمی‌دهد.",
    "small"
   ));

   box.append(btn(
    "تغییر رمز و خروج از همه دستگاه‌ها",
    async()=>{
     await api("password",{
      old:old.value,
      new:next.value
     });

     await endCall(false);

     keys.secretKey.fill(0);

     location.reload();
    },
    "option primary"
   ));
  }));

  d.append(btn("📱 خروج از سایر دستگاه‌ها",async()=>{
   if(confirm("سایر دستگاه‌ها خارج شوند؟")){
    await api("terminate",{});

    notify("نشست‌های دیگر بسته شدند");
   }
  }));

  d.append(btn("📥 نصب برنامه",async()=>{
   if(installEvent){
    await installEvent.prompt();

    installEvent=null;

   }else{
    alert(
     "در اندروید از منوی مرورگر Install app یا Add to Home Screen را انتخاب کن. در آیفون از Safari و Share استفاده کن."
    );
   }
  }));

  d.append(btn(
   "🚪 خروج از حساب",
   async()=>{
    if(!confirm("از حساب خارج می‌شوی؟"))return;

    await endCall(true);

    await api("logout",{});
    try{localStorage.removeItem("novaLogin");}catch(e){}

    releaseMedia();

    if(keys){
     keys.secretKey.fill(0);
    }

    location.reload();
   },
   "option danger"
  ));

 }catch(e){
  notify(e.message);
 }
};

const accent=localStorage.getItem("novaAccent");

if(accent&&/^#[0-9a-f]{6}$/i.test(accent)){
 document.documentElement.style.setProperty(
  "--accent",
  accent
 );
}

// ==========================================================
// INSTALLABLE PWA
// ==========================================================

window.addEventListener("beforeinstallprompt",e=>{
 e.preventDefault();

 installEvent=e;
});

if("serviceWorker" in navigator&&window.isSecureContext){
 navigator.serviceWorker.register(
  "/sw.js"
 ).catch(()=>{});
}

try{
 cryptoCheck();

}catch(e){
 $("authError").textContent=e.message;
}

</script>

</body>
</html>
"""


@app.get("/")
def home():

    page = PAGE.replace(
        "__NOVA_GATE__",
        "true" if not gate_ok() else "false"
    )

    response = Response(
        page,
        content_type="text/html; charset=utf-8"
    )

    response.headers["Cache-Control"] = "no-store"

    return response

# ==========================================================
# BACKUPS
# ==========================================================

def make_backup():

    stamp = datetime.now().strftime(
        "%Y-%m-%d_%H-%M-%S"
    )

    output = BACKUPS / f"NovaX_{stamp}.zip"

    with tempfile.TemporaryDirectory() as tmp:

        snapshot = Path(tmp) / "nova_universal.db"

        source = connect()
        destination = sqlite3.connect(snapshot)

        try:

            source.backup(destination)

            destination.execute(
                "DELETE FROM sessions"
            )

            destination.execute(
                "DELETE FROM signals"
            )

            destination.commit()

            destination.execute("VACUUM")

        finally:

            destination.close()
            source.close()

        with zipfile.ZipFile(
            output,
            "w",
            compression=zipfile.ZIP_DEFLATED
        ) as archive:

            archive.write(
                snapshot,
                "nova_universal.db"
            )

    print()
    print("Backup created:")
    print(output)
    print()
    print("Protect this file carefully.")
    print("Account metadata is not encrypted.")
    print("Vault passwords are required to read messages.")


def check_database():

    con = connect()

    try:

        print()
        print("Database integrity:")

        integrity = con.execute(
            "PRAGMA integrity_check"
        ).fetchall()

        for row in integrity:
            print(row[0])

        violations = con.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

        missing_files = con.execute("""
            SELECT COUNT(*)
            FROM messages m
            LEFT JOIN files f ON f.mid=m.id
            WHERE m.size>0
            AND (
                f.mid IS NULL
                OR LENGTH(f.content)<>m.size
            )
        """).fetchone()[0]

        missing_packets = con.execute("""
            SELECT COUNT(*)
            FROM messages m
            WHERE NOT EXISTS(
                SELECT 1 FROM envelopes e
                WHERE e.mid=m.id
            )
        """).fetchone()[0]

        users = con.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0]

        messages = con.execute(
            "SELECT COUNT(*) FROM messages"
        ).fetchone()[0]

        print("Foreign key errors:", len(violations))
        print("Missing encrypted files:", missing_files)
        print("Messages without packets:", missing_packets)
        print("Registered users:", users)
        print("Messages:", messages)
        print()

        healthy = (
            len(integrity) == 1
            and integrity[0][0] == "ok"
            and not violations
            and not missing_files
            and not missing_packets
        )

        print(
            "DATABASE CHECK:",
            "PASSED" if healthy else "FAILED"
        )

        return healthy

    finally:

        con.close()

# ==========================================================
# INTERNET TUNNEL
# ==========================================================

TUNNEL = None
TUNNEL_LOG = queue.Queue(maxsize=500)


def find_cloudflared():

    executable = shutil.which("cloudflared")

    if executable:
        return executable

    candidates = []

    if os.name == "nt":

        candidates.extend([

            Path(
                os.getenv(
                    "ProgramFiles",
                    r"C:\Program Files"
                )
            ) / "cloudflared" / "cloudflared.exe",

            Path(
                os.getenv(
                    "ProgramFiles(x86)",
                    r"C:\Program Files (x86)"
                )
            ) / "cloudflared" / "cloudflared.exe",

            Path(
                os.getenv(
                    "LOCALAPPDATA",
                    str(Path.home())
                )
            ) / "Microsoft" / "WinGet" / "Links"
            / "cloudflared.exe"

        ])

    else:

        candidates.extend([
            Path("/usr/bin/cloudflared"),
            Path("/usr/local/bin/cloudflared"),
            Path("/opt/homebrew/bin/cloudflared")
        ])

    for candidate in candidates:

        if candidate.is_file():
            return str(candidate)

    return None


def stop_tunnel():

    global TUNNEL

    process = TUNNEL
    TUNNEL = None

    if not process:
        return

    try:

        if process.poll() is None:

            process.terminate()

            try:
                process.wait(timeout=8)

            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=4)

    except Exception:
        pass


atexit.register(stop_tunnel)


def read_tunnel_logs(process):

    try:

        for line in process.stdout:

            try:

                TUNNEL_LOG.put_nowait(
                    line.strip()
                )

            except queue.Full:
                pass

    finally:

        try:
            TUNNEL_LOG.put_nowait(None)

        except queue.Full:
            pass


def start_tunnel(port):

    global TUNNEL

    executable = find_cloudflared()

    if not executable:

        print()
        print("Cloudflared is not installed.")
        print()

        if os.name == "nt":
            print(
                "winget install --id "
                "Cloudflare.cloudflared -e"
            )

        print()
        print(
            "https://developers.cloudflare.com/"
            "cloudflare-one/connections/"
            "connect-networks/downloads/"
        )

        return None

    print()
    print("Starting Cloudflare Quick Tunnel...")
    print("Requesting temporary internet address...")

    process = subprocess.Popen(
        [
            executable,
            "tunnel",
            "--no-autoupdate",
            "--url",
            f"http://127.0.0.1:{port}"
        ],

        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,

        text=True,
        encoding="utf8",
        errors="replace",
        bufsize=1
    )

    TUNNEL = process

    threading.Thread(
        target=read_tunnel_logs,
        args=(process,),
        daemon=True
    ).start()

    pattern = re.compile(
        r"https://(?!api\.)[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)+\.trycloudflare\.com\b"
    )

    deadline = time.monotonic() + 90

    recent = deque(maxlen=12)

    while time.monotonic() < deadline:

        try:

            line = TUNNEL_LOG.get(timeout=1)

        except queue.Empty:

            if process.poll() is not None:
                break

            continue

        if line is None:
            break

        recent.append(line)

        match = pattern.search(line)

        if match:
            return match.group(0)

    print()
    print("Could not obtain an HTTPS address.")

    for line in recent:
        print(line)

    stop_tunnel()

    return None


def verify_internet(url):

    for attempt in range(6):

        try:

            req = urllib.request.Request(
                url + "/",
                headers={
                    "User-Agent": "NovaX-HealthCheck/1.0"
                }
            )

            with urllib.request.urlopen(
                req,
                timeout=7
            ) as response:

                page = response.read(
                    200000
                ).decode("utf8", errors="replace")

                if (
                    response.status == 200
                    and "NOVA X" in page
                    and "gateSection" in page
                ):

                    print()
                    print("HTTPS page is reachable from this computer.")
                    print()

                    if os.getenv(
                        "NOVA_BROWSER",
                        "1"
                    ) == "1":

                        webbrowser.open(url)

                    return

        except Exception:
            pass

        time.sleep(4)

    print()
    print("External HTTPS verification did not succeed.")
    print("Try opening the address manually.")
    print()

# ==========================================================
# SERVER STARTUP
# ==========================================================

def run():

    print()
    print("=" * 62)
    print("                   N O V A   X")
    print("                 INTERNET UNIVERSAL")
    print("=" * 62)
    print()

    print("Python:", sys.version.split()[0])
    print("Database:", DATABASE)
    print("Backups:", BACKUPS)
    print("Internet mode:", INTERNET)
    print("AI configured:", bool(AI_KEY))
    print(
        "TURN configured:",
        bool(TURN_URL and TURN_USER and TURN_PASS)
    )
    print()

    if INTERNET and not HOSTED and not find_cloudflared():

        print("ERROR: Cloudflared was not found.")
        print()

        if os.name == "nt":

            print("Install it with:")
            print()
            print(
                "winget install --id "
                "Cloudflare.cloudflared -e"
            )

        print()
        print("Then restart NOVA X.")

        return 1

    try:

        download_crypto()

    except Exception as exc:

        print()
        print("Encryption library download failed:")
        print(str(exc))
        print("Check your internet connection.")

        return 1

    try:

        server = create_server(
            app,

            host="0.0.0.0" if HOSTED else "127.0.0.1",

            port=PORT,

            threads=16,

            connection_limit=150,

            max_request_body_size=24 * 1024 * 1024
        )

    except OSError as exc:

        print()
        print("Could not start local server.")
        print(str(exc))
        print("The selected port may already be in use.")

        return 1

    errors = queue.Queue()

    def serve_worker():

        try:
            server.run()

        except Exception as exc:
            errors.put(str(exc))

    worker = threading.Thread(
        target=serve_worker,
        daemon=True
    )

    worker.start()

    local_url = f"http://localhost:{PORT}"

    try:

        if HOSTED:
            print("HOSTED MODE - port", PORT)
        elif INTERNET:

            url = start_tunnel(PORT)

            if not url:
                return 1

            print()
            print("=" * 62)
            print("           NOVA X - INTERNET ADDRESS")
            print("=" * 62)
            print()
            print("HTTPS ADDRESS:")
            print()
            print(url)
            print()
            print("PRIVATE ACCESS CODE:")
            print()
            print(ACCESS_CODE)
            print()
            print("=" * 62)
            print()
            print("Use this HTTPS address on your phones.")
            print("Share the access code only with trusted users.")
            print("Do not share a screenshot of this window.")
            print("The internet address is temporary.")
            print("Keep this computer and this window running.")
            print()
            print("Press CTRL+C to stop NOVA X.")
            print()

            threading.Thread(
                target=verify_internet,
                args=(url,),
                daemon=True
            ).start()

        else:

            print()
            print("LOCAL ADDRESS:")
            print()
            print(local_url)
            print()
            print("For internet mode run:")
            print("python NovaX.py --internet")
            print()
            print("Press CTRL+C to stop.")
            print()

            if os.getenv("NOVA_BROWSER", "1") == "1":

                timer = threading.Timer(
                    1.5,
                    lambda: webbrowser.open(local_url)
                )

                timer.daemon = True
                timer.start()

        while True:

            if not worker.is_alive():

                print("Local messenger server stopped.")

                if not errors.empty():
                    print(errors.get())

                return 1

            if INTERNET and not HOSTED:

                if TUNNEL is None or TUNNEL.poll() is not None:

                    print()
                    print("Internet tunnel disconnected.")
                    print("Restart NOVA X for a new address.")

                    return 1

                try:

                    line = TUNNEL_LOG.get(timeout=1)

                    if line and (
                        " ERR " in line
                        or " ERROR " in line
                    ):
                        print(line)

                except queue.Empty:
                    pass

            else:

                time.sleep(1)

    except KeyboardInterrupt:

        print()
        print("Stopping NOVA X...")

        return 0

    finally:

        stop_tunnel()

        try:
            server.close()

        except Exception:
            pass


# ==========================================================
# ENTRY POINT
# ==========================================================

if __name__ == "__main__":

    if "--backup" in sys.argv:

        make_backup()

        raise SystemExit(0)

    if "--check" in sys.argv:

        healthy = check_database()

        raise SystemExit(0 if healthy else 1)

    if "--help" in sys.argv:

        print()
        print("NOVA X COMMANDS")
        print()
        print("Local mode:")
        print("python NovaX.py")
        print()
        print("Internet mode:")
        print("python NovaX.py --internet")
        print()
        print("Database check:")
        print("python NovaX.py --check")
        print()
        print("Create backup:")
        print("python NovaX.py --backup")
        print()

        raise SystemExit(0)

    raise SystemExit(run())

# ==========================================================
# END OF NOVA X - INTERNET UNIVERSAL
# ==========================================================