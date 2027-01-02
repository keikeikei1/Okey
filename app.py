import os, json, time, hmac, hashlib, secrets as pysecrets, sqlite3, ipaddress, socket, re, base64, threading, tempfile, struct, io
from collections import OrderedDict
from urllib.parse import quote as urlquote, quote_plus, unquote
import shlex
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from flask import Flask, request, jsonify, Response, redirect, make_response, abort, g
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import httpx
os.umask(0o077)  # DB, -wal/-shm and snapshots must not be world-readable

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "okey.db")
_OLD_DB = os.path.join(DATA_DIR, "kksecret.db")
if not os.path.exists(DB_PATH) and os.path.exists(_OLD_DB):
    DB_PATH = _OLD_DB
MASTER_KEY_FILE = os.environ.get("MASTER_KEY_FILE", "/run/secrets/master.key")
UPSTREAM_PROXY = os.environ.get("UPSTREAM_PROXY", "")
NTFY_URL = os.environ.get("NTFY_URL", "").rstrip("/")  # empty = notifications off
NTFY_TOPIC = os.environ.get("NTFY_TOPIC", "okey")
PUBLIC_URL = os.environ.get("PUBLIC_URL", "").rstrip("/")  # ntfy Click target; empty = no Click header
PUBLIC_HTTPS_URL = os.environ.get("OKEY_PUBLIC_HTTPS_URL", "").rstrip("/")  # optional public HTTPS entry for /api/help only; decoupled from PUBLIC_URL
TRUSTED_PROXIES = frozenset(x.strip() for x in os.environ.get("OKEY_TRUSTED_PROXIES", "").split(",") if x.strip())  # measured cloudflared origin peer; override via env, empty = trust none
HELP_ADDRESS = os.environ.get("OKEY_HELP_ADDRESS", "")  # shown in /api/help; empty = placeholder
APP_VERSION = os.environ.get("APP_VERSION", "1.0.0").strip() or "1.0.0"  # current version (update reminder + /api/help)
UPDATE_CHECK_URL = os.environ.get("UPDATE_CHECK_URL", "")  # empty (default) = disabled, NO outbound request
UPDATE_CHECK_INTERVAL_SECONDS = 86400  # >=24h between remote checks (unauthenticated API rate-limited per IP)
TOKEN_DEFAULT_DAYS = 90  # new tokens default to 90 days (explicit null = never, PATCH can change)
PENDING_TTL_SECONDS = 7 * 86400  # pending applications auto-expire after 7 days
NTFY_AUTH = os.environ.get("NTFY_AUTH", "")  # "user:password", from env only
MAX_BODY = int(os.environ.get("MAX_BODY_BYTES", str(10*1024*1024)))
# Backup import gets its own, much larger cap: the audit log grows with
# every proxy call, so a long-lived instance's export passes the general
# 10MB body limit (413 on re-import) while proxy bodies stay capped.
MAX_IMPORT = int(os.environ.get("MAX_IMPORT_BYTES", str(256*1024*1024)))
MAX_PROXY_RESPONSE_BYTES = int(os.environ.get("MAX_PROXY_RESPONSE_BYTES", str(32*1024*1024)))
MAX_PROXY_DURATION_SECONDS = float(os.environ.get("MAX_PROXY_DURATION_SECONDS", "120"))
if MAX_PROXY_RESPONSE_BYTES <= 0 or MAX_PROXY_DURATION_SECONDS <= 0:
    raise RuntimeError("proxy response byte and duration limits must be positive")
SESSION_TTL = 3*3600
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)
# Argon2 uses ~64MiB per hash/verify: cap concurrency so a login flood
# cannot OOM a small host (30 parallel verifies ~= 1.95GB RSS).
_ARGON_SEM = threading.BoundedSemaphore(int(os.environ.get("ARGON_CONCURRENCY", "3")))
def argon_hash(pw):
    with _ARGON_SEM: return ph.hash(pw)
def argon_verify(pw_hash, pw):
    with _ARGON_SEM: return ph.verify(pw_hash, pw)
DUMMY_HASH = ph.hash("dummy-password-for-timing")
MAX_PW_LEN = 256
SESSION_COOKIE = "okey_session"
CSRF_COOKIE = "okey_csrf"
def _client_ip():
    # Effective client IP for rate-limit keys, security alerts and audit
    # last_ip. The immediate peer (request.remote_addr) decides trust: only
    # when it is allowlisted via OKEY_TRUSTED_PROXIES may the CF-Connecting-IP
    # header (set by Cloudflare at the edge) be believed, and only if it
    # parses as a valid IP; anything else falls back to the peer itself.
    # X-Forwarded-For is never trusted. Direct LAN/tailnet behaviour is
    # unchanged (peer not allowlisted -> peer address).
    peer = request.remote_addr or ""
    if peer in TRUSTED_PROXIES:
        cf = (request.headers.get("CF-Connecting-IP", "") or "").strip()
        if cf:
            try:
                ipaddress.ip_address(cf)
                return cf
            except ValueError:
                pass
    return peer
def _cookie_secure():
    # Fail closed by default: Docker port publishing rewrites the peer
    # address, so a forwarded proto is trusted only when the immediate
    # peer is explicitly allowlisted via OKEY_TRUSTED_PROXIES.
    if (request.remote_addr or "") not in TRUSTED_PROXIES:
        return False
    proto = (request.headers.get("X-Forwarded-Proto", "") or "").split(",")[0].strip().lower()
    return proto == "https"
def _utf8_ok(s):
    """Reject lone surrogates / non-UTF8 text that later crashes SQLite/UTF-8 binding."""
    try:
        s.encode("utf-8")
        return True
    except UnicodeEncodeError:
        return False
# Cap secret values: real API keys are far below this, and an unbounded
# value makes response redaction (searching every chunk for the value
# and its encodings) a CPU amplifier against the host.
MAX_SECRET_VALUE = int(os.environ.get("MAX_SECRET_VALUE_BYTES", str(16*1024)))
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_BODY

_MAINTENANCE = threading.Event()  # set during backup import restore
# In-flight request tracking for the maintenance gate: refusing NEW
# requests is not enough, a write that already passed the gate (e.g. a
# password change paused in Argon2 verify) could still commit during
# the restore and be silently rolled back. Import therefore sets the
# flag and then waits for the in-flight count to drain to zero before
# touching the DB; check-and-increment and set-and-wait share one
# condition so no request can slip between them.
_MAINT_COND = threading.Condition()
_INFLIGHT = 0
DRAIN_TIMEOUT = float(os.environ.get("MAINTENANCE_DRAIN_TIMEOUT", "60"))
_MAINT_EXEMPT = ("/healthz", "/", "/api/import")
@app.before_request
def _import_body_limit():
    global _INFLIGHT
    if request.path == "/api/import":
        request.max_content_length = MAX_IMPORT
        return
    if request.path in _MAINT_EXEMPT:
        return
    with _MAINT_COND:
        if _MAINTENANCE.is_set():
            # Import overwrites secrets/tokens/audit: a concurrent
            # password change / revoke / proxy call would be silently
            # rolled back by the restore, so refuse everything else
            # until it finishes.
            return err("maintenance in progress", 503)
        _INFLIGHT += 1
        g._inflight = True
@app.before_request
def _reject_oversized_ids():
    # Flask's <int:...> converter accepts arbitrary precision ints; SQLite binding
    # raises OverflowError above 2**63-1, turning these routes into 500s.
    for _v in (request.view_args or {}).values():
        if isinstance(_v, int) and not (0 <= _v <= 2**63 - 1):
            return err("not found", 404)
@app.teardown_request
def _inflight_done(exc=None):
    global _INFLIGHT
    if getattr(g, "_inflight", False):
        g._inflight = False
        with _MAINT_COND:
            _INFLIGHT -= 1
            _MAINT_COND.notify_all()
def _maintenance_begin():
    # Set the gate, then drain requests already inside it. Returns
    # False (gate cleared again) if they do not finish in time: the
    # import must not proceed over a live write.
    with _MAINT_COND:
        _MAINTENANCE.set()
        if _MAINT_COND.wait_for(lambda: _INFLIGHT == 0, DRAIN_TIMEOUT):
            return True
        _MAINTENANCE.clear()
        _MAINT_COND.notify_all()
        return False
def _maintenance_end():
    with _MAINT_COND:
        _MAINTENANCE.clear()
        _MAINT_COND.notify_all()

def parse_master_key(raw):
    # Raw 32-byte keys may start/end with whitespace bytes: never strip them.
    # Only a 64-char hex file (optionally + trailing newline = 65) is decoded.
    if len(raw) in (64, 65):
        try: return bytes.fromhex(raw.decode().strip())
        except Exception: pass
    if len(raw) != 32: raise RuntimeError("master key must be 32 bytes")
    return raw

def _db_has_secrets():
    if not os.path.exists(DB_PATH): return False
    try:
        c = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True)
        try: return c.execute("SELECT COUNT(*) FROM secrets").fetchone()[0] > 0
        finally: c.close()
    except sqlite3.OperationalError as e:
        if "no such table" in str(e): return False  # fresh DB, no secrets yet
        raise RuntimeError(f"cannot read database to check for secrets: {e}")
    except Exception as e:
        raise RuntimeError(f"cannot read database to check for secrets: {e}")

def master_key():
    os.makedirs(os.path.dirname(MASTER_KEY_FILE) or ".", exist_ok=True)
    if os.path.exists(MASTER_KEY_FILE):
        mode = os.stat(MASTER_KEY_FILE).st_mode & 0o777
        if mode != 0o600:
            raise RuntimeError(f"master key file permissions {oct(mode)}, expected 0o600; refusing to start")
        return parse_master_key(open(MASTER_KEY_FILE, "rb").read())
    if _db_has_secrets():
        raise RuntimeError("master key file missing but database contains secrets; "
                           "refusing to generate a new key (restore secrets/master.key)")
    k = os.urandom(32)
    fd = os.open(MASTER_KEY_FILE, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
    os.write(fd, k); os.close(fd)
    return k

MK = master_key()
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
def _derive_keys(mk):
    enc = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"kksecret-enc-v1").derive(mk)
    mac = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"okey-backup-mac-v1").derive(mk)
    return enc, AESGCM(enc), hashlib.sha256(b"kksecret-session" + mk).digest(), mac
ENC_KEY, AES, SIGN_KEY, MAC_KEY = _derive_keys(MK)
_MK_LOCK = threading.Lock()
_SETUP_LOCK = threading.Lock()  # serialize first-run setup (key adoption + admin insert)

def parse_supplied_master_key(v):
    # Optional old master key pasted at first-run setup (64-char hex, as
    # shown once by the previous instance). Returns bytes, or None if the
    # field was left empty; raises ValueError on a malformed/weak key.
    if v is None: return None
    if not isinstance(v, str): raise ValueError("invalid master key")
    s = v.strip()
    if not s: return None
    if not re.fullmatch(r"[0-9a-fA-F]{64}", s): raise ValueError("invalid master key")
    k = bytes.fromhex(s)
    if len(set(k)) == 1: raise ValueError("invalid master key")  # all-same-byte = not a real key
    return k

def parse_supplied_master_key_file(raw):
    # Uploaded .key file at first-run setup: either the raw 32-byte key
    # (as stored in secrets/master.key, not openable as text on a phone)
    # or a text file holding the 64-char hex form. Returns bytes; raises
    # ValueError on anything else / weak all-same-byte keys.
    if not isinstance(raw, (bytes, bytearray)): raise ValueError("invalid master key")
    raw = bytes(raw)
    if len(raw) == 32:
        if len(set(raw)) == 1: raise ValueError("invalid master key")
        return raw
    try: text = raw.decode("utf-8-sig").strip()
    except Exception: raise ValueError("invalid master key")
    k = parse_supplied_master_key(text)
    if k is None: raise ValueError("invalid master key")
    return k

def adopt_master_key(new_mk):
    # Replace the auto-generated key with the supplied old one: atomically
    # rewrite the key file (0600) and re-derive subkeys in-process, so new
    # secrets/sessions use it immediately without a restart.
    global MK, ENC_KEY, AES, SIGN_KEY, MAC_KEY
    with _MK_LOCK:
        d = os.path.dirname(MASTER_KEY_FILE) or "."
        os.makedirs(d, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".master.key.")
        try:
            os.fchmod(fd, 0o600); os.write(fd, new_mk); os.fsync(fd); os.close(fd)
            os.replace(tmp, MASTER_KEY_FILE); os.chmod(MASTER_KEY_FILE, 0o600)
        except Exception:
            try: os.close(fd)
            except Exception: pass
            try: os.unlink(tmp)
            except Exception: pass
            raise
        MK = new_mk
        ENC_KEY, AES, SIGN_KEY, MAC_KEY = _derive_keys(new_mk)

def db():
    os.makedirs(DATA_DIR, exist_ok=True)
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA busy_timeout=5000")
    return c

def _cols(c, table):
    return {r[1] for r in c.execute(f"PRAGMA table_info({table})")}

def init_db():
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL, session_version INTEGER NOT NULL DEFAULT 0,
      role TEXT NOT NULL DEFAULT 'admin', created INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
      allow_fetch INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS secrets(id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
      key_name TEXT NOT NULL, ciphertext BLOB NOT NULL, nonce BLOB NOT NULL,
      allowed_domains TEXT NOT NULL DEFAULT '', inject_type TEXT NOT NULL DEFAULT 'bearer',
      inject_name TEXT NOT NULL DEFAULT 'Authorization', created INTEGER NOT NULL, updated INTEGER NOT NULL,
      allow_fetch INTEGER NOT NULL DEFAULT 0, last_used INTEGER, aad_scope TEXT NOT NULL DEFAULT '',
      aad_key TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS tokens(id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
      secret_id INTEGER REFERENCES secrets(id) ON DELETE CASCADE,
      token_hash TEXT UNIQUE NOT NULL, name TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
      created_by TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active',
      expires_at INTEGER, last_used INTEGER, last_ip TEXT NOT NULL DEFAULT '',
      calls INTEGER NOT NULL DEFAULT 0, ok_calls INTEGER NOT NULL DEFAULT 0,
      fail_calls INTEGER NOT NULL DEFAULT 0, allowed_methods TEXT NOT NULL DEFAULT '',
      allowed_paths TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL,
      action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL DEFAULT '', hash TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS apply_keys(id INTEGER PRIMARY KEY, username TEXT NOT NULL,
      key_hash TEXT UNIQUE NOT NULL, name TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL,
      created_by TEXT NOT NULL DEFAULT '', revoked INTEGER NOT NULL DEFAULT 0, expires_at INTEGER,
      last_used INTEGER, last_ip TEXT NOT NULL DEFAULT '', calls INTEGER NOT NULL DEFAULT 0,
      allowed_secrets TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS totp_secrets(username TEXT PRIMARY KEY, secret_nonce BLOB NOT NULL,
      secret_ct BLOB NOT NULL, enabled INTEGER NOT NULL DEFAULT 0, last_used_step INTEGER NOT NULL DEFAULT -1,
      created INTEGER NOT NULL DEFAULT 0, enabled_at INTEGER);
    CREATE TABLE IF NOT EXISTS totp_recovery(username TEXT NOT NULL, code_hash TEXT NOT NULL,
      used INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS totp_pending(username TEXT PRIMARY KEY, secret_nonce BLOB NOT NULL,
      secret_ct BLOB NOT NULL, created INTEGER NOT NULL DEFAULT 0);
    """)
    # --- migration from project-grouped schema (idempotent) ---
    sc = _cols(c, "secrets")
    for col, ddl in [("allow_fetch","INTEGER NOT NULL DEFAULT 0"),("last_used","INTEGER"),
                     ("aad_scope","TEXT NOT NULL DEFAULT ''"),("aad_key","TEXT NOT NULL DEFAULT ''")]:
        if col not in sc:
            c.execute(f"ALTER TABLE secrets ADD COLUMN {col} {ddl}")
    tc = _cols(c, "tokens")
    if "secret_id" not in tc:
        c.execute("ALTER TABLE tokens ADD COLUMN secret_id INTEGER REFERENCES secrets(id) ON DELETE CASCADE")
    if "created_by" not in tc:
        c.execute("ALTER TABLE tokens ADD COLUMN created_by TEXT NOT NULL DEFAULT ''")
    if "status" not in tc:  # active | pending (sub-account, awaiting approval) | rejected
        c.execute("ALTER TABLE tokens ADD COLUMN status TEXT NOT NULL DEFAULT 'active'")
    for col, ddl in [("expires_at","INTEGER"),("last_used","INTEGER"),
                     ("last_ip","TEXT NOT NULL DEFAULT ''"),("calls","INTEGER NOT NULL DEFAULT 0"),
                     ("allowed_methods","TEXT NOT NULL DEFAULT ''"),("allowed_paths","TEXT NOT NULL DEFAULT ''")]:
        if col not in tc:
            c.execute(f"ALTER TABLE tokens ADD COLUMN {col} {ddl}")
    if "ok_calls" not in tc:
        c.execute("ALTER TABLE tokens ADD COLUMN ok_calls INTEGER NOT NULL DEFAULT 0")
        if "calls" in tc:
            c.execute("UPDATE tokens SET ok_calls=calls WHERE ok_calls=0")
    if "fail_calls" not in tc:
        c.execute("ALTER TABLE tokens ADD COLUMN fail_calls INTEGER NOT NULL DEFAULT 0")
    uc = _cols(c, "users")
    if "role" not in uc:  # existing user(s) become admin (main account)
        c.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'")
    if "created" not in uc:
        c.execute("ALTER TABLE users ADD COLUMN created INTEGER NOT NULL DEFAULT 0")
    # relax legacy NOT NULL project_id (flat model has no project)
    def _notnull(table, col):
        return any(r[1]==col and r[3] for r in c.execute(f"PRAGMA table_info({table})"))
    if _notnull("secrets","project_id") or _notnull("tokens","project_id"):
        c.execute("PRAGMA foreign_keys=OFF")
        c.executescript("""
        CREATE TABLE secrets_new(id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
          key_name TEXT NOT NULL, ciphertext BLOB NOT NULL, nonce BLOB NOT NULL,
          allowed_domains TEXT NOT NULL DEFAULT '', inject_type TEXT NOT NULL DEFAULT 'bearer',
          inject_name TEXT NOT NULL DEFAULT 'Authorization', created INTEGER NOT NULL, updated INTEGER NOT NULL,
          allow_fetch INTEGER NOT NULL DEFAULT 0, last_used INTEGER, aad_scope TEXT NOT NULL DEFAULT '',
          aad_key TEXT NOT NULL DEFAULT '');
        INSERT INTO secrets_new(id,project_id,key_name,ciphertext,nonce,allowed_domains,
          inject_type,inject_name,created,updated,allow_fetch,last_used,aad_scope,aad_key)
          SELECT id,project_id,key_name,ciphertext,nonce,allowed_domains,
          inject_type,inject_name,created,updated,allow_fetch,last_used,aad_scope,aad_key FROM secrets;
        DROP TABLE secrets; ALTER TABLE secrets_new RENAME TO secrets;
        CREATE TABLE tokens_new(id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
          secret_id INTEGER REFERENCES secrets(id) ON DELETE CASCADE,
          token_hash TEXT UNIQUE NOT NULL, name TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
          created_by TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active',
          expires_at INTEGER, last_used INTEGER, last_ip TEXT NOT NULL DEFAULT '',
          calls INTEGER NOT NULL DEFAULT 0, ok_calls INTEGER NOT NULL DEFAULT 0,
          fail_calls INTEGER NOT NULL DEFAULT 0, allowed_methods TEXT NOT NULL DEFAULT '',
          allowed_paths TEXT NOT NULL DEFAULT '');
        INSERT INTO tokens_new SELECT id,project_id,secret_id,token_hash,name,created,revoked,created_by,status,
          expires_at,last_used,last_ip,calls,ok_calls,fail_calls,allowed_methods,allowed_paths FROM tokens;
        DROP TABLE tokens; ALTER TABLE tokens_new RENAME TO tokens;
        """)
        c.execute("PRAGMA foreign_keys=ON")
    # last4 was derived from secret plaintext: never keep it, wipe legacy values
    if "last4" in _cols(c, "secrets"):
        c.execute("UPDATE secrets SET last4='' WHERE last4 <> ''")
    # preserve AAD of pre-existing rows (was project name + key name) and
    # carry the project's fetch switch onto its secrets
    c.execute("""UPDATE secrets SET
      aad_scope=CASE WHEN aad_scope<>'' THEN aad_scope
        ELSE COALESCE((SELECT name FROM projects WHERE projects.id=secrets.project_id),'') END,
      aad_key=key_name,
      allow_fetch=CASE WHEN project_id IS NOT NULL
        THEN COALESCE((SELECT allow_fetch FROM projects WHERE projects.id=secrets.project_id),allow_fetch)
        ELSE allow_fetch END
      WHERE aad_key=''""")
    # flatten duplicate key names across old projects: keep first, suffix rest
    seen = {}
    for r in c.execute("SELECT id,key_name FROM secrets ORDER BY id").fetchall():
        if r["key_name"] in seen:
            base = r["key_name"]; n = 2
            while f"{base}_{n}" in seen: n += 1
            new = f"{base}_{n}"; seen[new] = r["id"]
            c.execute("UPDATE secrets SET key_name=? WHERE id=?", (new, r["id"]))
        else:
            seen[r["key_name"]] = r["id"]
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_secrets_key_name ON secrets(key_name)")
    # No default admin: on first run the UI shows a create-admin page and
    # whoever registers first becomes the admin (LAN/tailnet-only service).
    c.commit(); c.close()

def has_admin():
    c = db(); row = c.execute("SELECT 1 FROM users WHERE role='admin' LIMIT 1").fetchone(); c.close()
    return row is not None
def has_any_user():
    c = db(); row = c.execute("SELECT 1 FROM users LIMIT 1").fetchone(); c.close()
    return row is not None

def user_role(username):
    if not username: return None
    c = db(); r = c.execute("SELECT role FROM users WHERE username=?", (username,)).fetchone(); c.close()
    return r[0] if r else None

def _audit_hash(prev, ts, actor, action, detail):
    # Length-prefix every UTF-8 field and domain-separate the encoding so
    # embedded delimiters cannot make distinct audit events hash identically.
    h = hashlib.sha256(b"okey-audit-v2\x00")
    for value in (str(prev), str(ts), str(actor), str(action), str(detail)):
        b = value.encode("utf-8")
        h.update(len(b).to_bytes(8, "big")); h.update(b)
    return h.hexdigest()

def _legacy_audit_hash(prev, ts, actor, action, detail):
    # Accept existing chains during backup validation; all new rows use v2.
    return hashlib.sha256(f"{prev}|{ts}|{actor}|{action}|{detail}".encode()).hexdigest()

def audit(actor, action, detail="", conn=None):
    # Hash-chained append-only audit; returns False on failure.
    # With conn=, the audit row is written inside the caller's transaction
    # (caller must hold BEGIN IMMEDIATE) and NOT committed here: a sensitive
    # mutation and its audit record then commit or roll back together, so
    # an audit failure can never leave an unaudited change behind.
    # Without conn, standalone transaction; proxy/fetch/export fail closed.
    own = conn is None
    c = conn
    try:
        if own:
            c = db(); c.execute("BEGIN IMMEDIATE")
        prev = c.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = prev[0] if prev else "GENESIS"
        ts = int(time.time()); detail = str(detail)[:500]
        h = _audit_hash(prev, ts, actor, action, detail)
        c.execute("INSERT INTO audit(ts,actor,action,detail,prev_hash,hash) VALUES(?,?,?,?,?,?)",
                  (ts, actor, action, detail, prev, h))
        if own: c.commit()
        return True
    except Exception:
        if own and c is not None:
            # Roll back + close: a leaked connection keeps the write lock and
            # every later audit stalls on busy_timeout, cascading 503s.
            try: c.rollback()
            except Exception: pass
        return False
    finally:
        if own and c is not None: c.close()

def _audit_or_rollback(c, actor, action, detail=""):
    # Inside a BEGIN IMMEDIATE mutation transaction: True -> caller commits;
    # False -> transaction already rolled back + closed, caller returns 503.
    if audit(actor, action, detail, conn=c):
        return True
    try: c.rollback()
    except Exception: pass
    c.close()
    return False

def _parse_expires_in_days(d):
    # Returns (expires_at, error). Omitted/"" -> default 90 days;
    # explicit null -> never expires (admin can also PATCH later);
    # int 1..3650 -> that many days. Existing tokens are untouched.
    if "expires_in_days" not in d or d.get("expires_in_days") == "":
        return int(time.time()) + TOKEN_DEFAULT_DAYS * 86400, None
    raw = d.get("expires_in_days")
    if raw is None:
        return None, None
    if isinstance(raw, bool) or not isinstance(raw, int) or not (1 <= raw <= 3650):
        return None, "invalid token"
    return int(time.time()) + raw * 86400, None

def _expire_stale_pending():
    # Pending applications older than 7 days auto-expire (rejected+revoked)
    # with one audit row each, in a single transaction. Called on the read
    # paths that surface pending tokens and before approve/reject, so a
    # stale application can neither linger nor be approved. Failures are
    # swallowed: the sweep must never break the caller's request.
    try:
        cutoff = int(time.time()) - PENDING_TTL_SECONDS
        c = db()
        try:
            c.execute("BEGIN IMMEDIATE")
            rows = c.execute("""SELECT t.id,t.created_by,s.key_name FROM tokens t
              LEFT JOIN secrets s ON s.id=t.secret_id
              WHERE t.status='pending' AND t.revoked=0 AND t.created<=?""",
              (cutoff,)).fetchall()
            for r in rows:
                c.execute("UPDATE tokens SET status='rejected',revoked=1 WHERE id=? AND status='pending'",
                          (r["id"],))
                if not audit("system", "token_pending_expired",
                             f"#{r['id']} {r['key_name'] or ''} by {r['created_by']} (pending >7d)",
                             conn=c):
                    c.rollback(); return
            c.commit()
        finally:
            c.close()
    except Exception:
        pass

def _hdr_ascii(v):
    # HTTP header values are latin-1/ASCII; emoji/Chinese in Title raised
    # UnicodeEncodeError inside httpx and every notification silently failed.
    return str(v).encode("ascii", "replace").decode("ascii")

def _notify_send(message, title="Okey approval", tags="approval"):
    # ntfy push to the admin; any failure is swallowed (never blocks the op)
    if not NTFY_URL: return
    try:
        headers = {"Title": _hdr_ascii(title), "Priority": "4", "Tags": _hdr_ascii(tags)}
        if PUBLIC_URL: headers["Click"] = PUBLIC_URL + "/"
        if NTFY_AUTH:
            headers["Authorization"] = "Basic " + base64.b64encode(NTFY_AUTH.encode()).decode()
        httpx.post(f"{NTFY_URL}/{NTFY_TOPIC}", content=message.encode(),
                   headers=headers, timeout=5.0)
    except Exception:
        pass

_ALERT_LAST = {}
_ALERT_LOCK = threading.Lock()
def _notify_alert(key, title, message, cooldown=3600):
    if not NTFY_URL: return
    now = time.time()
    with _ALERT_LOCK:
        if now - _ALERT_LAST.get(key, 0) < cooldown: return
        _ALERT_LAST[key] = now
        if len(_ALERT_LAST) > 1000:
            for k in list(_ALERT_LAST)[:200]: _ALERT_LAST.pop(k, None)
    threading.Thread(target=_notify_send, args=(message, title, "warning"), daemon=True).start()

_SEC_EVENTS = OrderedDict()
def _note_security_event(key, limit, window, message):
    """Count recent failure events per key; notify once per cooldown at threshold."""
    if not NTFY_URL: return
    now = time.time()
    with _ALERT_LOCK:
        lst = [t for t in _SEC_EVENTS.get(key, []) if now - t < window]
        lst.append(now)
        _SEC_EVENTS[key] = lst; _SEC_EVENTS.move_to_end(key)
        while len(_SEC_EVENTS) > 1000:
            _SEC_EVENTS.popitem(last=False)
        hit = len(lst) >= limit
    if hit:
        _notify_alert("sec:" + key, "Okey security alert", message)

_NOTIFY_LAST = {}
def notify_token_created(username, key_name, note=""):
    if not NTFY_URL: return
    now = time.time()
    if now - _NOTIFY_LAST.get(username, 0) < 60: return
    _NOTIFY_LAST[username] = now
    try:
        from zoneinfo import ZoneInfo
        from datetime import datetime
        ts = datetime.now(ZoneInfo("Asia/Shanghai")).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
    msg = f"待审批：分账号 {username} 为密钥 {key_name} 申请了令牌，请到 Okey 界面批准（{ts}）"
    if note: msg += f" 备注：{note}"
    threading.Thread(target=_notify_send, args=(msg,), daemon=True).start()

def encrypt(project, key_name, value):
    nonce = os.urandom(12)
    aad = f"{project}\x00{key_name}".encode()
    return nonce, AES.encrypt(nonce, value.encode(), aad)

def _row_aad(row, project=""):
    # aad_scope/aad_key preserve pre-flattening AAD; new rows use scope=''.
    # Legacy project rows may have empty aad_key (pre-migration backup):
    # their AAD scope is the project name.
    try: scope = row['aad_scope']
    except Exception: scope = project
    try: akey = row['aad_key']
    except Exception: akey = ""
    if not akey:
        akey = row['key_name']
        if not scope and project: scope = project
    return f"{scope}\x00{akey}".encode()

def decrypt(project, row):
    return AES.decrypt(row['nonce'], row['ciphertext'], _row_aad(row, project)).decode()

def _mk_compatible(new_mk):
    # Guard for setup-time key import: if the DB already holds secrets,
    # only adopt a supplied key that can decrypt ALL of them (restored
    # backup), never one that would orphan some secrets. Fail closed if
    # the DB cannot be read.
    if new_mk == MK: return True
    c = db()
    try:
        rows = c.execute("""SELECT s.*, p.name AS _project_name FROM secrets s
          LEFT JOIN projects p ON p.id=s.project_id ORDER BY s.id""").fetchall()
    except Exception:
        return False
    finally: c.close()
    if not rows: return True
    _, new_aes, _, _ = _derive_keys(new_mk)
    for row in rows:
        try: new_aes.decrypt(row['nonce'], row['ciphertext'],
                             _row_aad(row, row['_project_name'] or ""))
        except Exception: return False
    return True

# rate limit: key -> list timestamps. OrderedDict = LRU order for eviction.
# Hard cap + lock: random keys (e.g. forged tokens/usernames) can never grow
# RL unbounded, and waitress threads cannot corrupt it mid-iteration.
RL = OrderedDict()
RL_MAX_KEYS = 10000
RL_LOCK = threading.RLock()
def _rl_ts(entry):
    # Entries are floats (plain hits) or (timestamp, reservation_id).
    return entry[0] if isinstance(entry, tuple) else entry
def _rl_trim(now):
    # Caller must hold RL_LOCK. Only scan for expired keys when the oldest
    # (least-recently-used) key is expired; under a fresh-key flood the
    # oldest is fresh, so eviction stays O(1) instead of O(n) per request.
    while len(RL) > RL_MAX_KEYS:
        _k, oldest = next(iter(RL.items()))
        if not oldest or now - _rl_ts(oldest[-1]) >= 300:
            for k in [k for k, v in RL.items() if not v or now - _rl_ts(v[-1]) >= 300]:
                del RL[k]
        else:
            RL.popitem(last=False)
def _rl_put(key, lst, now):
    RL[key] = lst; RL.move_to_end(key); _rl_trim(now)
def rate_ok(key, limit, window=60):
    with RL_LOCK:
        now = time.time()
        lst = [t for t in RL.get(key, []) if now-_rl_ts(t) < window]
        if len(lst) >= limit:
            if lst:
                _oldest = min(_rl_ts(t) for t in lst)
                try: g._retry_after = max(1, int(window - (now - _oldest) + 0.999999))
                except RuntimeError: pass
                _rl_put(key, lst, now)
            elif key in RL: del RL[key]
            return False
        lst.append(now); _rl_put(key, lst, now); return True

def rate_peek(key, limit, window=300):
    with RL_LOCK:
        now = time.time(); _rl_trim(now)
        if key not in RL: return True  # never create a key just by peeking
        lst = [t for t in RL[key] if now-_rl_ts(t) < window]
        if lst: _rl_put(key, lst, now)
        else: del RL[key]
        return len(lst) < limit
def rate_record(key, window=300):
    with RL_LOCK:
        now = time.time()
        _rl_put(key, [t for t in RL.get(key, []) if now-_rl_ts(t) < window] + [now], now)
def rate_reserve(pairs, window=300):
    # Atomically check all (key, limit) buckets and record one hit in each,
    # so concurrent failures cannot overshoot via peek->record races.
    # Returns a unique reservation id (truthy) or False. Pair with
    # rate_unrecord(key, reservation) when the attempt turns out legitimate:
    # the id makes the rollback remove exactly this request's hit, never a
    # concurrent request's failure record that landed after it.
    with RL_LOCK:
        now = time.time(); _rl_trim(now)
        filtered = {}
        for key, limit in pairs:
            lst = [t for t in RL.get(key, []) if now-_rl_ts(t) < window]
            filtered[key] = lst
            if len(lst) >= limit:
                _rem = max(1, int(window - (now - min(_rl_ts(t) for t in lst)) + 0.999999)) if lst else 1
                try:
                    if _rem > getattr(g, "_retry_after", 0): g._retry_after = _rem
                except RuntimeError: pass
                for k, v in filtered.items():
                    if v: _rl_put(k, v, now)
                    elif k in RL: del RL[k]
                return False
        reservation = pysecrets.token_hex(8)
        for key, _limit in pairs:
            _rl_put(key, filtered[key] + [(now, reservation)], now)
        return reservation
def rate_unrecord(key, reservation=None):
    with RL_LOCK:
        lst = RL.get(key)
        if not lst: return
        if reservation is None:
            lst.pop()  # legacy callers only; internal paths pass the id
        else:
            for i in range(len(lst) - 1, -1, -1):
                if isinstance(lst[i], tuple) and lst[i][1] == reservation:
                    del lst[i]; break
            else:
                return  # already expired/evicted; nothing of ours to remove
        if lst: RL.move_to_end(key)
        else: del RL[key]

# Username: must start alphanumeric, end alphanumeric/underscore. Rejects
# ".", "..", "-x", "x.", "x-" (browser path normalization made ".." undeletable).
USERNAME_RE = r"[A-Za-z0-9](?:[A-Za-z0-9_.\-]{0,62}[A-Za-z0-9_])?"
def valid_username(name):
    return bool(re.fullmatch(USERNAME_RE, name))
def sign_session(username, ver=None):
    if ver is None:
        c=db(); r=c.execute("SELECT session_version FROM users WHERE username=?",(username,)).fetchone(); c.close()
        ver = r[0] if r else 0
    exp = str(int(time.time()) + SESSION_TTL)
    payload = f"{username}.{ver}.{exp}"
    sig = hmac.new(SIGN_KEY, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"

def current_user():
    v = request.cookies.get(SESSION_COOKIE, "")
    parts = v.rsplit(".", 3)
    if len(parts) != 4: return None
    username, ver, exp, sig = parts
    payload = f"{username}.{ver}.{exp}"
    good = hmac.new(SIGN_KEY, payload.encode(), hashlib.sha256).hexdigest()
    try:
        sig_ok = hmac.compare_digest(sig, good)
    except (TypeError, UnicodeError):
        return None  # non-ASCII cookie value is never a valid hex signature
    if not sig_ok: return None
    try: expires = int(exp)
    except (TypeError, ValueError, OverflowError): return None
    if expires < time.time(): return None
    c=db(); r=c.execute("SELECT session_version FROM users WHERE username=?",(username,)).fetchone(); c.close()
    if not r or str(r[0]) != ver: return None
    return username

def require_user():
    u = current_user()
    if not u: abort(401)
    if request.method in ("POST","PUT","PATCH","DELETE"):
        csrf = request.headers.get("X-CSRF-Token","")
        cookie = request.cookies.get(CSRF_COOKIE,"")
        if not cookie: abort(403)
        try:
            csrf_ok = hmac.compare_digest(csrf.encode("utf-8"), cookie.encode("utf-8"))
        except (AttributeError, UnicodeError):
            abort(403)
        if not csrf_ok: abort(403)
    return u

def require_admin():
    u = require_user()
    if user_role(u) != "admin": abort(403)
    return u

def err(msg, code=400):
    resp = make_response(jsonify({"error": msg}), code)
    if code == 429:
        _ra = getattr(g, "_retry_after", None)
        if _ra: resp.headers["Retry-After"] = str(int(_ra))
    return resp

@app.errorhandler(413)
def too_large(e): return err("body too large", 413)
@app.errorhandler(401)
def unauth(e): return err("unauthorized", 401)
@app.errorhandler(403)
def forb(e): return err("forbidden", 403)
@app.errorhandler(404)
def nf(e): return err("not found", 404)
@app.errorhandler(429)
def too_many(e): return err("too many attempts", 429)

@app.after_request
def sec_headers(resp):
    resp.headers["X-Content-Type-Options"]="nosniff"
    resp.headers["X-Frame-Options"]="DENY"
    resp.headers["Referrer-Policy"]="no-referrer"
    resp.headers["Content-Security-Policy"]="default-src 'self'; frame-ancestors 'none'; img-src 'self' data:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'"
    resp.headers["Cache-Control"]="no-store"
    return resp

@app.after_request
def _token_outcome(resp):
    # Count each authenticated /v1 call once as success (<400) or failure.
    tid = getattr(g, "_tok_tid", None)
    if not tid: return resp
    col = "ok_calls" if resp.status_code < 400 else "fail_calls"
    c = None
    try:
        c = db(); c.execute(f"UPDATE tokens SET {col}={col}+1 WHERE id=?", (tid,)); c.commit()
    except Exception:
        pass
    finally:
        if c is not None:
            try: c.close()
            except Exception: pass
    return resp

@app.route("/healthz")
def healthz(): return jsonify({"ok": True})


# --- Admin two-factor (TOTP + recovery codes) ---
# Only admins are challenged. The TOTP secret lives in its own table (never
# a users column: backup import rebuilds users from a fixed 5-column list
# and would silently swallow a new column, disabling 2FA without a trace).
# The secret is AES-GCM encrypted with the master key (AAD scope "totp"),
# so it travels with the normal backup/signing machinery. The half-state
# cookie issued after a correct password is NOT a session: current_user()
# only reads SESSION_COOKIE, and this cookie carries its own HMAC domain,
# a short TTL, the session_version at password time and a random nonce.
TOTP_COOKIE = "okey_2fa_pending"
TOTP_PENDING_TTL = 300
_TOTP_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

def _totp_b32(secret_bytes):
    return base64.b32encode(secret_bytes).decode().rstrip("=")

def _totp_code(secret_bytes, counter):
    digest = hmac.new(secret_bytes, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    val = struct.unpack(">I", digest[off:off+4])[0] & 0x7FFFFFFF
    return f"{val % 1000000:06d}"

def _totp_match(secret_bytes, code, now=None):
    # window=1: accept the current step and its immediate neighbours;
    # returns the matched step or None. Caller enforces anti-replay.
    if now is None: now = time.time()
    step = int(now // 30)
    for cand in (step - 1, step, step + 1):
        if cand >= 0 and hmac.compare_digest(_totp_code(secret_bytes, cand), code):
            return cand
    return None

def _totp_row(username):
    c = db()
    try:
        return c.execute("SELECT * FROM totp_secrets WHERE username=?", (username,)).fetchone()
    finally:
        c.close()

def _totp_decrypt(row):
    fake = {"nonce": row["secret_nonce"], "ciphertext": row["secret_ct"],
            "aad_scope": "totp", "aad_key": row["username"]}
    raw = decrypt("totp", fake)
    return base64.b32decode(raw + "=" * (-len(raw) % 8))

def _totp_pending_row(username):
    c = db()
    try:
        return c.execute("SELECT * FROM totp_pending WHERE username=?", (username,)).fetchone()
    finally:
        c.close()

def _totp_enabled(username):
    row = _totp_row(username)
    return bool(row and row["enabled"])

def _sign_pending(username, ver):
    # JSON payload (base64url) so usernames containing dots or other
    # separators can never be mis-split; signature covers the encoded body.
    body = {"u": username, "v": int(ver), "e": int(time.time()) + TOTP_PENDING_TTL,
            "n": pysecrets.token_urlsafe(12)}
    raw = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    enc = base64.urlsafe_b64encode(raw).decode().rstrip("=")
    sig = hmac.new(SIGN_KEY, ("2fa." + enc).encode(), hashlib.sha256).hexdigest()
    return f"2fa.{enc}.{sig}"

def _pending_user():
    v = request.cookies.get(TOTP_COOKIE, "")
    # token: 2fa.<base64url-json>.<sig>; verify signature first, then
    # decode. Dotted usernames are safe: no '.'-splitting of the payload.
    try:
        tag, enc, sig = v.split(".", 2)
    except ValueError:
        return None
    if tag != "2fa" or not enc: return None
    good = hmac.new(SIGN_KEY, ("2fa." + enc).encode(), hashlib.sha256).hexdigest()
    try:
        if not hmac.compare_digest(sig, good): return None
    except (TypeError, UnicodeError):
        return None
    try:
        body = json.loads(base64.urlsafe_b64decode(enc + "=" * (-len(enc) % 8)).decode("utf-8"))
        username = body["u"]; ver = int(body["v"]); exp = int(body["e"])
    except Exception:
        return None
    if not isinstance(username, str) or not username: return None
    if exp < time.time(): return None
    c = db(); r = c.execute("SELECT session_version FROM users WHERE username=?", (username,)).fetchone(); c.close()
    if not r or r[0] != ver: return None
    return username

def _new_recovery_codes():
    return ["".join(pysecrets.choice(_TOTP_ALPHABET) for _ in range(10)) for _ in range(10)]

def _store_recovery_codes(c, username, codes):
    c.execute("DELETE FROM totp_recovery WHERE username=?", (username,))
    now = int(time.time())
    for code in codes:
        c.execute("INSERT INTO totp_recovery(username,code_hash,created) VALUES(?,?,?)",
                  (username, argon_hash(code), now))

def auth_response(username, extra=None, ver=None):
    body = {"ok": True, "user": username}
    if extra: body.update(extra)
    resp = make_response(jsonify(body))
    resp.set_cookie(SESSION_COOKIE, sign_session(username, ver), httponly=True, samesite="Strict", max_age=SESSION_TTL, path="/", secure=_cookie_secure())
    resp.set_cookie(CSRF_COOKIE, pysecrets.token_urlsafe(24), httponly=False, samesite="Strict", max_age=SESSION_TTL, path="/", secure=_cookie_secure())
    return resp

@app.route("/api/setup", methods=["POST"])
def setup():
    # First-run only: whoever registers first becomes the admin.
    # Once any user exists this endpoint is closed for good.
    if not rate_ok("setup:"+_client_ip(), 10, 300): return err("too many attempts", 429)
    # JSON (paste hex) or multipart form (upload .key file) both accepted.
    if request.files or request.form:
        d = {k: request.form.get(k) for k in ("username", "password", "confirm_password", "master_key")}
    else:
        d = request.get_json(silent=True) or {}
    if not isinstance(d, dict) or not isinstance(d.get("username"), str) or not isinstance(d.get("password"), str):
        return err("invalid username or password")
    if d.get("confirm_password") is not None and not isinstance(d.get("confirm_password"), str):
        return err("invalid username or password")
    username = d["username"].strip()
    password = d["password"]
    if not valid_username(username): return err("invalid username")
    if not _utf8_ok(password): return err("invalid password")
    if len(password) < 8: return err("password too short")
    if len(password) > MAX_PW_LEN: return err("password too long")
    if d.get("confirm_password") is not None and d["confirm_password"] != password:
        return err("passwords do not match")
    # Optional: paste the old instance's master key (64-char hex) so a
    # restored backup DB decrypts under it. Empty = keep auto-generated.
    try: supplied_mk = parse_supplied_master_key(d.get("master_key"))
    except ValueError: return err("invalid master key")
    _mkf = request.files.get("master_key_file") if request.files else None
    if _mkf is not None and _mkf.filename:
        raw = _mkf.read(1025)
        if len(raw) > 1024: return err("invalid master key")
        try: file_mk = parse_supplied_master_key_file(raw)
        except ValueError: return err("invalid master key")
        if supplied_mk is not None and supplied_mk != file_mk:
            return err("master key file and pasted key differ")
        supplied_mk = file_mk
    # Serialize the whole claim: check-empty -> adopt supplied key -> insert
    # admin -> show key. Without this, a concurrent setup carrying its own
    # old key could swap master.key after the winner registered (winner
    # then 403s the loser, but the key file is already replaced).
    with _SETUP_LOCK:
        if has_any_user(): return err("setup already completed", 403)
        if supplied_mk is not None and supplied_mk != MK:
            if not _mk_compatible(supplied_mk):
                return err("master key does not decrypt existing secrets")
            try: adopt_master_key(supplied_mk)
            except Exception: return err("cannot store master key", 500)
        pw_hash = argon_hash(password)
        c = db()
        try:
            c.execute("BEGIN IMMEDIATE")
            if c.execute("SELECT 1 FROM users LIMIT 1").fetchone():
                c.rollback(); return err("setup already completed", 403)
            c.execute("INSERT INTO users(username,pw_hash,session_version,role,created) VALUES(?,?,?,?,?)",
                      (username, pw_hash, pysecrets.randbelow(2**31), 'admin', int(time.time())))
            # Setup is all-or-nothing: admin creation and its audit rows share
            # one transaction. Audit failure rolls back the account so the
            # first-run page can be retried (no silent admin without audit,
            # and no master key handed out on a failed response).
            actions = ["admin_create"] + (
                ["master_key_imported"] if supplied_mk is not None else ["master_key_shown"])
            for action in actions:
                if not _audit_or_rollback(c, username, action):
                    return err("audit unavailable", 503)
            c.commit()
        finally:
            try: c.close()
            except Exception: pass
        if supplied_mk is not None:
            # User supplied the old key themselves: never echo it back.
            return auth_response(username)
        # Show the master key exactly once, in this setup response only, so
        # the admin can store it separately for backup decryption. No
        # endpoint ever returns it again; the audit records that it was
        # shown, never the value.
        return auth_response(username, {"master_key": MK.hex()})

@app.route("/api/login", methods=["POST"])
def login():
    d = request.get_json(silent=True) or {}
    _cip = _client_ip()
    ip_key = "login-ip:" + _cip
    if not isinstance(d, dict) or not isinstance(d.get("username"), str) or not isinstance(d.get("password"), str):
        # malformed bodies/non-str fields must not bypass the IP login limit
        if not rate_ok(ip_key, 30, 300): return err("too many attempts", 429)
        return err("invalid credentials", 401)
    username = d["username"].strip()
    if not _utf8_ok(username) or not _utf8_ok(d["password"]):
        if not rate_ok(ip_key, 30, 300): return err("too many attempts", 429)
        audit(username[:64] if _utf8_ok(username) else "unknown", "login_failed")
        _note_security_event("login:" + _cip, 5, 300,
                             f"IP {_cip} 5 分钟内登录失败 ≥5 次")
        return err("invalid credentials", 401)
    acct_key = "login:" + _cip + ":" + username[:64]
    # Reserve atomically before verifying; success un-records, so only
    # failures count but concurrent failures cannot overshoot the limit.
    reservation = rate_reserve([(acct_key, 10), (ip_key, 30)], 300)
    if not reservation:
        return err("too many attempts", 429)
    if len(d["password"]) > MAX_PW_LEN:
        audit(username[:64] or "unknown", "login_failed")
        _note_security_event("login:" + _cip, 5, 300,
                             f"IP {_cip} 5 分钟内登录失败 ≥5 次（最后账号：{username[:32]}）")
        return err("invalid credentials", 401)
    c = db(); row = c.execute("SELECT pw_hash,session_version FROM users WHERE username=?", (username,)).fetchone(); c.close()
    try:
        argon_verify(row["pw_hash"] if row else DUMMY_HASH, d["password"])
        if not row: raise VerifyMismatchError()
    except Exception:
        audit(username[:64] or "unknown", "login_failed")
        _note_security_event("login:" + _cip, 5, 300,
                             f"IP {_cip} 5 分钟内登录失败 ≥5 次（最后账号：{username[:32]}）")
        return err("invalid credentials", 401)
    rate_unrecord(acct_key, reservation); rate_unrecord(ip_key, reservation)
    if not audit(username, "login"):
        return err("audit unavailable", 503)
    # Admins with 2FA enabled get only a short-lived half-state cookie
    # here; the real session is issued by /api/login/2fa after the second
    # factor. Everyone else (subs, admins without 2FA) logs in as before.
    if user_role(username) == "admin" and _totp_enabled(username):
        resp = make_response(jsonify({"ok": True, "need_2fa": True, "user": username}))
        resp.set_cookie(TOTP_COOKIE, _sign_pending(username, row["session_version"]),
                        httponly=True, samesite="Strict", max_age=TOTP_PENDING_TTL, path="/", secure=_cookie_secure())
        return resp
    # Sign with the version captured before verify: if the password was
    # changed (version bumped) while verifying, this session is born
    # invalid instead of silently surviving the revocation.
    return auth_response(username, ver=row["session_version"])

@app.route("/api/logout", methods=["POST"])
def logout():
    u = require_user()
    c = db()
    try:
        c.execute("BEGIN IMMEDIATE")
        c.execute("UPDATE users SET session_version=session_version+1 WHERE username=?", (u,))
        if not _audit_or_rollback(c, u, "logout"):
            return err("audit unavailable", 503)
        c.commit()
    finally:
        try: c.close()
        except Exception: pass
    resp = make_response(jsonify({"ok": True}))
    resp.delete_cookie(SESSION_COOKIE, secure=_cookie_secure()); resp.delete_cookie(CSRF_COOKIE, secure=_cookie_secure())
    return resp


def _parse_version(s):
    # Strict vX.Y.Z only (at most one leading v/V): "1.2", "vv1.2.3",
    # "1.2.3.4" and non-numeric input are rejected, never coerced.
    if not isinstance(s, str): return None
    t = s.strip()
    if t[:1] in ("v", "V"): t = t[1:]
    parts = t.split(".")
    if len(parts) != 3: return None
    if any(re.fullmatch(r"[0-9]+", p) is None for p in parts): return None
    return tuple(int(p) for p in parts)

_update_cache = {"checked_at": 0, "checked_mono": None, "latest": None}
_UPDATE_STATE_FILE = os.path.join(DATA_DIR, "update-check.json")
def _load_update_state():
    # Persist checked_at across restarts (0600) so a restart does not reset
    # the >=24h outbound window. Corrupt/missing state simply means "due".
    try:
        with open(_UPDATE_STATE_FILE, encoding="utf-8") as f:
            d = json.load(f)
        ts = int(d.get("checked_at") or 0)
        if ts > 0:
            _update_cache["checked_at"] = ts
    except Exception:
        pass
def _save_update_state():
    try:
        fd = os.open(_UPDATE_STATE_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"checked_at": int(_update_cache["checked_at"])}, f)
    except Exception:
        pass
_load_update_state()
_update_lock = threading.Lock()

def _fetch_latest_version():
    # Single-flight: _update_lock is held for the WHOLE check (cache
    # re-check, timestamp reservation and the outbound request), so
    # concurrent callers wait and then read the same cached result --
    # at most one outbound request per UPDATE_CHECK_INTERVAL_SECONDS.
    # The timestamp is reserved BEFORE the request, so failures also
    # count as this window's one check (silent, no retry storm).
    # Cache is in-memory only: a restart forgets it (accepted; this
    # endpoint is admin-only and read-only). Failures never raise.
    url = (UPDATE_CHECK_URL or "").strip()
    if not url: return None, 0
    with _update_lock:
        now_mono = time.monotonic()
        previous = _update_cache["checked_mono"]
        if previous is not None and now_mono - previous < UPDATE_CHECK_INTERVAL_SECONDS:
            return _update_cache["latest"], _update_cache["checked_at"]
        now = time.time()
        if previous is None and _update_cache["checked_at"] and now - _update_cache["checked_at"] < UPDATE_CHECK_INTERVAL_SECONDS:
            # Restored from disk after a restart: still inside the 24h
            # window, so re-arm the in-memory mono marker without any
            # outbound request (latest version re-checks next window).
            _update_cache["checked_mono"] = now_mono
            return _update_cache["latest"], _update_cache["checked_at"]
        _update_cache["checked_at"] = now
        _update_cache["checked_mono"] = now_mono  # reserve the window before outbound I/O
        _save_update_state()
        latest = None
        try:
            resp = httpx.get(url, timeout=3.0, proxy=UPSTREAM_PROXY or None, trust_env=False,
                             follow_redirects=False,
                             headers={"Accept": "application/vnd.github+json", "User-Agent": "Okey-update-check"})
            if resp.status_code == 200:
                data = resp.json()
                val = None
                if isinstance(data, dict): val = data.get("tag_name") or data.get("version") or data.get("latest")
                elif isinstance(data, str): val = data
                pv = _parse_version(val) if val else None
                if pv: latest = ".".join(str(x) for x in pv)
        except Exception:
            pass
        _update_cache["latest"] = latest
        return latest, now

@app.route("/api/update-check")
def update_check():
    # Admin-only, read-only, notify-only (never downloads or upgrades anything).
    u = current_user()
    if not u: return err("unauthorized", 401)
    if user_role(u) != "admin": return err("forbidden", 403)
    enabled = bool((UPDATE_CHECK_URL or "").strip())
    latest, checked_at = _fetch_latest_version() if enabled else (None, 0)
    cur = _parse_version(APP_VERSION); lat = _parse_version(latest) if latest else None
    return jsonify({"current": APP_VERSION, "latest": latest,
                    "update_available": bool(cur and lat and lat > cur),
                    "enabled": enabled, "checked_at": int(checked_at) if checked_at else None})

@app.route("/api/me")
def me():
    u = current_user()
    return jsonify({"user": u, "role": user_role(u), "needs_setup": not has_any_user(), "totp_enabled": bool(u and user_role(u) == "admin" and _totp_enabled(u))})

@app.route("/api/login/2fa", methods=["POST"])
def login_2fa():
    # Second factor. Rate-limited like login (acct+ip buckets, 300s window);
    # failures are audited and feed the login security alert.
    username = _pending_user()
    if not username: return err("invalid credentials", 401)
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict) or not isinstance(d.get("code"), str):
        return err("invalid code", 401)
    code = d["code"].strip().replace("-", "").replace(" ", "").upper()
    _cip = _client_ip()
    acct_key = "login2fa:" + _cip + ":" + username[:64]
    ip_key = "login2fa-ip:" + _cip
    reservation = rate_reserve([(acct_key, 10), (ip_key, 30)], 300)
    if not reservation: return err("too many attempts", 429)
    row = _totp_row(username)
    ok = False
    if row and row["enabled"]:
        # recovery code? (10 chars from the unambiguous alphabet)
        if len(code) == 10 and code.isalnum():
            c = db()
            try:
                hashes = c.execute("SELECT code_hash FROM totp_recovery WHERE username=? AND used=0",
                                   (username,)).fetchall()
            finally:
                c.close()
            for hrow in hashes:
                try:
                    argon_verify(hrow["code_hash"], code)
                except Exception:
                    continue
                c = db()
                try:
                    c.execute("BEGIN IMMEDIATE")
                    cur = c.execute("UPDATE totp_recovery SET used=1 WHERE username=? AND code_hash=? AND used=0",
                                    (username, hrow["code_hash"]))
                    if cur.rowcount != 1:
                        c.rollback()
                    else:
                        if not _audit_or_rollback(c, username, "login_2fa_recovery"):
                            c.rollback()
                        else:
                            c.commit(); ok = True
                finally:
                    c.close()
                break
        if not ok:
            secret = _totp_decrypt(row)
            step = _totp_match(secret, code) if re.fullmatch(r"[0-9]{6}", code) else None
            if step is not None and step > row["last_used_step"]:
                c = db()
                try:
                    c.execute("BEGIN IMMEDIATE")
                    cur = c.execute("UPDATE totp_secrets SET last_used_step=? WHERE username=? AND last_used_step<?",
                                    (step, username, step))
                    if cur.rowcount != 1:
                        c.rollback()
                    elif not _audit_or_rollback(c, username, "login_2fa_totp"):
                        c.rollback()
                    else:
                        c.commit(); ok = True
                finally:
                    c.close()
    if not ok:
        audit(username[:64], "login_2fa_failed")
        _note_security_event("login2fa:" + _cip, 5, 300,
                             f"IP {_cip} 两步验证失败 ≥5 次（账号：{username[:32]}）")
        return err("invalid code", 401)
    rate_unrecord(acct_key, reservation); rate_unrecord(ip_key, reservation)
    resp = auth_response(username)
    resp.delete_cookie(TOTP_COOKIE, path="/", secure=_cookie_secure())
    return resp

def _consume_totp_factor(c, u, trow, step, code, rec_h=None):
    # Atomically consume ONE second factor inside the caller's write
    # transaction (BEGIN IMMEDIATE already held). Returns True only when
    # exactly one consumption landed: a TOTP step advances via
    # WHERE last_used_step<step, or a recovery-code hash flips used=1.
    # Any race (same code/step consumed concurrently) yields rowcount 0
    # and the caller must roll back without side effects.
    if step is not None:
        cur = c.execute("UPDATE totp_secrets SET last_used_step=? WHERE username=? AND last_used_step<?",
                        (step, u, step))
        return cur.rowcount == 1
    if rec_h is not None:
        cur = c.execute("UPDATE totp_recovery SET used=1 WHERE username=? AND code_hash=? AND used=0",
                        (u, rec_h))
        return cur.rowcount == 1
    return False
def _match_recovery_hash(c, u, code):
    # Argon2-verify a recovery code against the unused hashes; return the
    # matching code_hash or None. Read-only; consumption happens in-txn.
    try:
        hashes = [r[0] for r in c.execute(
            "SELECT code_hash FROM totp_recovery WHERE username=? AND used=0", (u,)).fetchall()]
    except Exception:
        return None
    for h in hashes:
        try:
            argon_verify(h, code)
            return h
        except Exception:
            continue
    return None
def _verify_admin_password(u, pw):
    if not isinstance(pw, str) or len(pw) > MAX_PW_LEN: return False
    c = db(); row = c.execute("SELECT pw_hash FROM users WHERE username=?", (u,)).fetchone(); c.close()
    if not row: return False
    try:
        argon_verify(row["pw_hash"], pw); return True
    except Exception:
        return False
@app.route("/api/2fa/status", methods=["GET"])
def totp_status():
    u = require_admin()
    row = _totp_row(u)
    enabled = bool(row and row["enabled"])
    left = 0
    if enabled:
        c = db()
        try:
            left = c.execute("SELECT COUNT(*) FROM totp_recovery WHERE username=? AND used=0", (u,)).fetchone()[0]
        finally:
            c.close()
    return jsonify({"enabled": enabled, "recovery_left": left})

@app.route("/api/2fa/setup", methods=["POST"])
def totp_setup():
    # Begin (or restart) enrollment: stores a fresh secret un-enabled;
    # /api/2fa/enable flips it on after one correct code. Any existing
    # enabled secret is replaced only at enable time, never here, so a
    # stray setup call cannot lock the admin out.
    u = require_admin()
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict) or not _verify_admin_password(u, d.get("password")):
        return err("invalid credentials", 401)
    _existing = _totp_row(u)
    _setup_step = None; _setup_rec_h = None
    if _existing and _existing["enabled"]:
        _code = str(d.get("code") or "").strip().replace("-", "").replace(" ", "").upper()
        _ok = False
        if re.fullmatch(r"[0-9]{6}", _code):
            _st = _totp_match(_totp_decrypt(_existing), _code)
            if _st is not None and _st > _existing["last_used_step"]:
                _setup_step = _st; _ok = True
        if not _ok and len(_code) == 10 and _code.isalnum():
            _c = db()
            try:
                _setup_rec_h = _match_recovery_hash(_c, u, _code)
            finally:
                _c.close()
            _ok = _setup_rec_h is not None
        if not _ok:
            return err("invalid code", 401)
    secret = os.urandom(20)
    b32 = _totp_b32(secret)
    nonce, ct = encrypt("totp", u, b32)
    c = db()
    try:
        c.execute("BEGIN IMMEDIATE")
        # Pending enrollment lives apart from the live secret: starting a
        # re-bind must not disable an already-enabled 2FA. The live row is
        # replaced only in /api/2fa/enable after a correct code.
        # Re-bind proof consumes the old factor atomically in this same
        # write txn (single use): a replayed code/step fails here and the
        # whole setup rolls back. The live enabled row is NOT replaced
        # here (enable does that), only its consumption marker advances.
        if _existing and _existing["enabled"]:
            if not _consume_totp_factor(c, u, _existing, _setup_step, _code, _setup_rec_h):
                c.rollback(); return err("invalid code", 401)
        c.execute("""INSERT INTO totp_pending(username,secret_nonce,secret_ct,created)
                     VALUES(?,?,?,?)
                     ON CONFLICT(username) DO UPDATE SET secret_nonce=excluded.secret_nonce,
                       secret_ct=excluded.secret_ct, created=excluded.created""",
                  (u, nonce, ct, int(time.time())))
        if not _audit_or_rollback(c, u, "totp_setup_begin"):
            c.rollback(); return err("audit unavailable", 503)
        c.commit()
    finally:
        c.close()
    otpauth = f"otpauth://totp/Okey:{u}?secret={b32}&issuer=Okey&algorithm=SHA1&digits=6&period=30"
    qr = ""
    try:
        # SVG factory needs no Pillow (PNG factory does; container has none)
        import qrcode as _qr
        from qrcode.image.svg import SvgPathImage as _Svg
        buf = io.BytesIO()
        _qr.make(otpauth, image_factory=_Svg).save(buf)
        qr = "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()
    except Exception:
        qr = ""  # manual entry still works; QR is a convenience only
    return jsonify({"secret": b32, "otpauth": otpauth, "qr": qr})

@app.route("/api/2fa/enable", methods=["POST"])
def totp_enable():
    u = require_admin()
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict) or not isinstance(d.get("code"), str):
        return err("invalid code", 401)
    if not _verify_admin_password(u, d.get("password")):
        return err("invalid credentials", 401)
    code = d["code"].strip().replace(" ", "")
    pend = _totp_pending_row(u)
    row = _totp_row(u)
    # Prefer the pending enrollment; fall back to a legacy un-enabled live
    # row (pre-pending-table enrollments) so an in-flight setup still works.
    src = pend if pend else (row if row and not row["enabled"] else None)
    if not src: return err("setup not started", 400)
    step = _totp_match(_totp_decrypt(src), code) if re.fullmatch(r"[0-9]{6}", code) else None
    if step is None: return err("invalid code", 401)
    codes = _new_recovery_codes()
    c = db()
    try:
        c.execute("BEGIN IMMEDIATE")
        if pend:
            cur = c.execute("""INSERT INTO totp_secrets(username,secret_nonce,secret_ct,enabled,last_used_step,created,enabled_at)
                               VALUES(?,?,?,?,?,?,?)
                               ON CONFLICT(username) DO UPDATE SET secret_nonce=excluded.secret_nonce,
                                 secret_ct=excluded.secret_ct, enabled=1,
                                 last_used_step=excluded.last_used_step,
                                 enabled_at=excluded.enabled_at
                               WHERE EXISTS (SELECT 1 FROM totp_pending
                                             WHERE username=? AND secret_nonce=? AND secret_ct=?)""",
                            (u, pend["secret_nonce"], pend["secret_ct"], 1, step,
                             int(time.time()), int(time.time()),
                             u, pend["secret_nonce"], pend["secret_ct"]))
            if cur.rowcount != 1:
                c.rollback(); return err("invalid code", 401)
            c.execute("DELETE FROM totp_pending WHERE username=?", (u,))
        else:
            cur = c.execute("""UPDATE totp_secrets SET enabled=1, enabled_at=?, last_used_step=?
                               WHERE username=? AND secret_nonce=? AND secret_ct=?""",
                            (int(time.time()), step, u, row["secret_nonce"], row["secret_ct"]))
            if cur.rowcount != 1:
                c.rollback(); return err("invalid code", 401)
        # enabling invalidates every pre-existing session cookie
        c.execute("UPDATE users SET session_version=session_version+1 WHERE username=?", (u,))
        _store_recovery_codes(c, u, codes)
        if not _audit_or_rollback(c, u, "totp_enabled"):
            c.rollback(); return err("audit unavailable", 503)
        c.commit()
    finally:
        c.close()
    resp = make_response(jsonify({"ok": True, "recovery_codes": codes}))
    # the enrolling browser gets a fresh session under the new version
    resp.set_cookie(SESSION_COOKIE, sign_session(u), httponly=True, samesite="Strict",
                    max_age=SESSION_TTL, path="/", secure=_cookie_secure())
    resp.set_cookie(CSRF_COOKIE, pysecrets.token_urlsafe(24), httponly=False,
                    samesite="Strict", max_age=SESSION_TTL, path="/", secure=_cookie_secure())
    return resp

@app.route("/api/2fa/disable", methods=["POST"])
def totp_disable():
    # Unbind / regenerate recovery codes: password + a fresh TOTP code.
    u = require_admin()
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict) or not isinstance(d.get("password"), str)             or not isinstance(d.get("code"), str):
        return err("invalid request", 400)
    if len(d["password"]) > MAX_PW_LEN: return err("invalid request", 400)
    rl_key = "totpdisable:" + _client_ip() + ":" + u
    reservation = rate_reserve([(rl_key, 10)], 300)
    if not reservation: return err("too many attempts", 429)
    c = db(); row = c.execute("SELECT pw_hash FROM users WHERE username=?", (u,)).fetchone(); c.close()
    try:
        argon_verify(row["pw_hash"], d["password"])
    except Exception:
        audit(u, "totp_disable_failed")
        return err("invalid credentials", 401)
    trow = _totp_row(u)
    if not trow or not trow["enabled"]: return err("2fa not enabled", 400)
    code = d["code"].strip().replace("-", "").replace(" ", "").upper()
    step = _totp_match(_totp_decrypt(trow), code) if re.fullmatch(r"[0-9]{6}", code) else None
    _rec_h = None
    if step is None and len(code) == 10 and code.isalnum():
        _c = db()
        try:
            _rec_h = _match_recovery_hash(_c, u, code)
        finally:
            _c.close()
    if (step is None and _rec_h is None) or (step is not None and step <= trow["last_used_step"]):
        audit(u, "totp_disable_failed")
        return err("invalid code", 401)
    regenerate = bool(d.get("regenerate"))
    # Consume FIRST inside the write txn, generate only on success: if a
    # concurrent request consumed the same factor, rowcount is 0, we roll
    # back and no new recovery codes are ever issued for a replay.
    codes = []
    c = db()
    try:
        c.execute("BEGIN IMMEDIATE")
        if not _consume_totp_factor(c, u, trow, step, code, _rec_h):
            c.rollback(); audit(u, "totp_disable_failed"); return err("invalid code", 401)
        if regenerate:
            codes = _new_recovery_codes()
            _store_recovery_codes(c, u, codes)
            action = "totp_recovery_regenerated"
        else:
            cur = c.execute("DELETE FROM totp_secrets WHERE username=?", (u,))
            if cur.rowcount != 1:
                c.rollback(); return err("2fa not enabled", 400)
            c.execute("DELETE FROM totp_recovery WHERE username=?", (u,))
            c.execute("DELETE FROM totp_pending WHERE username=?", (u,))
            action = "totp_disabled"
        c.execute("UPDATE users SET session_version=session_version+1 WHERE username=?", (u,))
        if not _audit_or_rollback(c, u, action):
            c.rollback(); return err("audit unavailable", 503)
        c.commit()
    finally:
        c.close()
    rate_unrecord(rl_key, reservation)
    resp = make_response(jsonify({"ok": True, "recovery_codes": codes}))
    resp.set_cookie(SESSION_COOKIE, sign_session(u), httponly=True, samesite="Strict",
                    max_age=SESSION_TTL, path="/", secure=_cookie_secure())
    resp.set_cookie(CSRF_COOKIE, pysecrets.token_urlsafe(24), httponly=False,
                    samesite="Strict", max_age=SESSION_TTL, path="/", secure=_cookie_secure())
    return resp

@app.route("/api/password", methods=["POST"])
def change_pw():
    u = require_user()
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict) or not isinstance(d.get("old_password"), str) or not isinstance(d.get("new_password"), str):
        return err("invalid password")
    if len(d["new_password"]) < 8: return err("password too short")
    if len(d["new_password"]) > MAX_PW_LEN or len(d["old_password"]) > MAX_PW_LEN: return err("password too long")
    if not _utf8_ok(d["new_password"]) or not _utf8_ok(d["old_password"]): return err("invalid password")
    # failed old-password guesses are rate-limited per user+IP and audited
    rl_key = "pwchange:" + _client_ip() + ":" + u
    reservation = rate_reserve([(rl_key, 10)], 300)
    if not reservation: return err("too many attempts", 429)
    c = db(); row = c.execute("SELECT pw_hash,session_version FROM users WHERE username=?", (u,)).fetchone()
    if not row:  # account deleted between session check and here
        c.close(); return err("unauthorized", 401)
    try: argon_verify(row["pw_hash"], d["old_password"])
    except Exception:
        c.close(); audit(u, "password_change_failed")
        return err("wrong old password", 400)
    new_hash = argon_hash(d["new_password"])  # hash before taking the write lock
    c.execute("BEGIN IMMEDIATE")
    # Conditional on the hash+version we verified against: a concurrent
    # password change (e.g. revoking a leaked password) must not be
    # overwritten by this in-flight request verified against the old one.
    cur = c.execute("UPDATE users SET pw_hash=?, session_version=session_version+1 "
                    "WHERE username=? AND pw_hash=? AND session_version=?",
                    (new_hash, u, row["pw_hash"], row["session_version"]))
    if cur.rowcount != 1:  # deleted or changed mid-change: do not reissue
        c.rollback(); c.close(); return err("unauthorized", 401)
    if not _audit_or_rollback(c, u, "password_change"):
        return err("audit unavailable", 503)
    c.commit(); c.close(); rate_unrecord(rl_key, reservation)
    # reissue this browser's session under the new version; other sessions die
    return auth_response(u)

def normalize_domains(raw):
    out = []
    for pat in [x.strip().lower().rstrip(".") for x in (raw or "").split(",") if x.strip()]:
        host = pat[2:] if pat.startswith("*.") else pat
        if "://" in pat or "/" in pat or ":" in pat or " " in pat or "_" in host:
            return None, "invalid allowed_domains"
        if pat.startswith("*.") and host.count(".") < 1:
            return None, "wildcard too broad"
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", host):
            return None, "invalid allowed_domains"
        if pat not in out: out.append(pat)
    return ",".join(out), None

_FORBIDDEN_INJECT_HEADERS = {"host","cookie","content-length","connection",
  "transfer-encoding","proxy-authorization","te","trailer","upgrade"}
def normalize_inject(inject_type, raw_name):
    """Validate/normalize inject_name for the inject type.
    Returns (name, error). Bearer always uses Authorization."""
    name = (raw_name or "").strip()
    if inject_type == "bearer":
        return "Authorization", None
    if inject_type == "header":
        name = name or "X-API-Key"
        if not re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", name):
            return None, "invalid inject_name"
        if name.lower() in _FORBIDDEN_INJECT_HEADERS:
            return None, "inject_name not allowed"
        return name, None
    # query parameter name
    name = name or "api_key"
    if not re.fullmatch(r"[A-Za-z0-9_.\-~]+", name):
        return None, "invalid inject_name"
    return name, None

_TOKEN_METHODS = {"GET","POST","PUT","PATCH","DELETE","HEAD"}
def normalize_token_methods(raw):
    if raw is None: return "", None
    if not isinstance(raw, str): return None, "invalid token"
    parts = [x.strip().upper() for x in raw.split(",") if x.strip()]
    if any(p not in _TOKEN_METHODS for p in parts): return None, "invalid token"
    return ",".join(dict.fromkeys(parts)), None
_PATH_PCT_RE = re.compile(r"%([0-9A-Fa-f]{2})")
def _token_path_prefix_ok(p):
    # Single path口径 shared by save-side (normalize_token_paths) and request-side
    # (_restricted_path_ok): a prefix that can be saved must be usable, and a
    # prefix that is rejected at save time must be rejected at request time.
    # Percent-encoding is rejected outright (any valid %XX, any case, incl.
    # double-encoding forms such as %252e, plus bare/incomplete %), so no
    # decoded '.', '/', '\\' or control char can ever sneak past upstream
    # normalization; bare '%' is rejected too because a literal percent in a
    # path must be sent as %25, which is itself rejected here by design.
    if not p or len(p) > 200 or not p.startswith("/"):
        return False
    if ".." in p or "\\" in p or "..;" in p:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in p):
        return False
    if "%" in p:
        return False
    if not re.fullmatch(r"/[A-Za-z0-9._~!$&'()*+,;=:@{}/-]*", p):
        return False
    return True
def normalize_token_paths(raw):
    if raw is None: return "", None
    if not isinstance(raw, str): return None, "invalid token"
    out = []
    for p in [x.strip() for x in raw.split(",") if x.strip()]:
        if not _token_path_prefix_ok(p):
            return None, "invalid token"
        if p not in out: out.append(p)
    joined = ",".join(out)
    if len(joined) > 512: return None, "invalid token"
    return joined, None
def _path_allowed(path, raw):
    for p in (raw or "").split(","):
        p = p.strip()
        if not p: continue
        if p.endswith("/"):
            if path.startswith(p): return True
        elif path == p or path.startswith(p + "/"): return True
    return False
def _restricted_path_ok(raw_path, url, allowed):
    raw_path = raw_path or "/"
    # Request side uses the SAME口径 as save side: any '%' (valid %XX any case,
    # double-encoded, bare or incomplete) is rejected, so an encoded '.', '/',
    # '\\' or control char can never be decoded/normalized by upstream into a
    # different path than the one checked here.
    if "%" in raw_path:
        return False
    if "\\" in raw_path or "..;" in raw_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        return False  # WHATWG/servlet normalizers treat \ as / and drop ;params after ..
    # Every stored prefix must itself satisfy the save口径; legacy rows saved
    # under the old loose口径 (containing '%' etc.) fail closed here.
    for _p in (allowed or "").split(","):
        _p = _p.strip()
        if _p and not _token_path_prefix_ok(_p):
            return False
    try:
        norm = httpx.URL(url).path or "/"
    except Exception:
        return False
    if "%" in norm or "\\" in norm:
        return False
    return _path_allowed(norm, allowed)

@app.route("/api/secrets", methods=["GET","POST"])
def secrets_list():
    u = require_user(); c = db()
    if request.method == "POST":
        if user_role(u) != "admin": c.close(); abort(403)
        d = request.get_json(silent=True) or {}
        if not isinstance(d, dict) or any(d.get(f) is not None and not isinstance(d.get(f), str)
              for f in ("key_name","value","allowed_domains","inject_type","inject_name")):
            c.close(); return err("invalid secret")
        key = (d.get("key_name") or "").strip(); val = d.get("value") or ""
        if not _utf8_ok(key): c.close(); return err("invalid key name")
        if not _utf8_ok(val): c.close(); return err("invalid secret")
        if len(val.encode()) > MAX_SECRET_VALUE:
            c.close(); return err("secret value too long")
        if not key: c.close(); return err("key and value required")
        if len(key) > 128 or (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key)
              and not c.execute("SELECT 1 FROM secrets WHERE key_name=?", (key,)).fetchone()):
            c.close(); return err("invalid key name")
        domains, derr = normalize_domains(d.get("allowed_domains") or "")
        if derr: c.close(); return err(derr)
        if d.get("inject_type","bearer") not in ("bearer","header","query"): c.close(); return err("invalid inject_type")
        inject_name, ierr = normalize_inject(d.get("inject_type","bearer"), d.get("inject_name"))
        if ierr: c.close(); return err(ierr)
        if not val:
            # edit without re-entering the value: keep ciphertext, update meta only
            c.execute("BEGIN IMMEDIATE")
            cur = c.execute("UPDATE secrets SET allowed_domains=?,inject_type=?,inject_name=?,updated=? WHERE key_name=?",
              (domains, d.get("inject_type","bearer"),
               inject_name, int(time.time()), key))
            if cur.rowcount == 0: c.rollback(); c.close(); return err("key and value required")
            if not _audit_or_rollback(c, u, "secret_upsert", key):
                return err("audit unavailable", 503)
            c.commit(); c.close()
            return jsonify({"ok": True})
        nonce, ct = encrypt("", key, val)
        now = int(time.time())
        c.execute("BEGIN IMMEDIATE")
        if "last4" in _cols(c, "secrets"):
            c.execute("""INSERT INTO secrets(project_id,key_name,ciphertext,nonce,last4,allowed_domains,inject_type,inject_name,created,updated,aad_scope,aad_key)
              VALUES(NULL,?,?,?,?,?,?,?,?,?,'',?) ON CONFLICT(key_name) DO UPDATE SET ciphertext=excluded.ciphertext,
              nonce=excluded.nonce,last4='',allowed_domains=excluded.allowed_domains,
              inject_type=excluded.inject_type,inject_name=excluded.inject_name,updated=excluded.updated,
              aad_scope='',aad_key=excluded.aad_key""",
              (key,ct,nonce,'',domains,d.get("inject_type","bearer"),
               inject_name,now,now,key))
        else:
            c.execute("""INSERT INTO secrets(project_id,key_name,ciphertext,nonce,allowed_domains,inject_type,inject_name,created,updated,aad_scope,aad_key)
              VALUES(NULL,?,?,?,?,?,?,?,?,'',?) ON CONFLICT(key_name) DO UPDATE SET ciphertext=excluded.ciphertext,
              nonce=excluded.nonce,allowed_domains=excluded.allowed_domains,
              inject_type=excluded.inject_type,inject_name=excluded.inject_name,updated=excluded.updated,
              aad_scope='',aad_key=excluded.aad_key""",
              (key,ct,nonce,domains,d.get("inject_type","bearer"),
               inject_name,now,now,key))
        if not _audit_or_rollback(c, u, "secret_upsert", key):
            return err("audit unavailable", 503)
        c.commit(); c.close()
        return jsonify({"ok": True})
    admin = user_role(u) == "admin"
    c.close(); _expire_stale_pending(); c = db()
    rows = c.execute("SELECT id,key_name,allowed_domains,inject_type,inject_name,created,updated,allow_fetch,last_used FROM secrets ORDER BY key_name").fetchall()
    toks = c.execute("SELECT id,secret_id,name,created,revoked,created_by,status,expires_at,last_used,last_ip,calls,ok_calls,fail_calls,allowed_methods,allowed_paths FROM tokens WHERE secret_id IS NOT NULL ORDER BY id DESC").fetchall()
    c.close()
    by_secret = {}
    for t in toks:
        if not admin and t["created_by"] != u: continue  # sub-accounts see only own tokens
        by_secret.setdefault(t["secret_id"], []).append(dict(t))
    out = []
    for r in rows:
        d = dict(r)
        d["tokens"] = by_secret.get(r["id"], []); out.append(d)
    return jsonify(out)

@app.route("/api/secrets/<int:sid>", methods=["PUT","DELETE"])
def secret_one(sid):
    u = require_admin(); c = db()
    row = c.execute("SELECT key_name FROM secrets WHERE id=?",(sid,)).fetchone()
    if not row: c.close(); return err("not found",404)
    if request.method == "DELETE":
        c.execute("BEGIN IMMEDIATE")
        c.execute("DELETE FROM tokens WHERE secret_id=?",(sid,))
        c.execute("DELETE FROM secrets WHERE id=?",(sid,))
        if not _audit_or_rollback(c, u, "secret_delete", row["key_name"]):
            return err("audit unavailable", 503)
        c.commit(); c.close()
        return jsonify({"ok": True})
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict): c.close(); return err("invalid request")
    if "allow_fetch" in d and not isinstance(d["allow_fetch"], bool):
        c.close(); return err("allow_fetch must be boolean")  # "false" string must not enable fetch
    c.execute("BEGIN IMMEDIATE")
    if "allow_fetch" in d:
        c.execute("UPDATE secrets SET allow_fetch=? WHERE id=?", (1 if d["allow_fetch"] else 0, sid))
    if not _audit_or_rollback(c, u, "secret_update", row["key_name"]):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    return jsonify({"ok": True})

@app.route("/api/secrets/<int:sid>/tokens", methods=["POST"])
def secret_tokens(sid):
    u = require_user(); c = db()
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict) or any(d.get(f) is not None and not isinstance(d.get(f), str) for f in ("name","note")):
        c.close(); return err("invalid token")
    sub = user_role(u) != "admin"
    if not rate_ok("tokcreate:"+u, 10 if sub else 60, 300): c.close(); return err("too many token requests", 429)
    note = (d.get("name") or d.get("note") or "").strip()[:64]
    if not _utf8_ok(note): c.close(); return err("invalid token")
    expires_at, _ee = _parse_expires_in_days(d)
    if _ee:
        c.close(); return err(_ee)
    allowed_methods, _me = normalize_token_methods(d.get("allowed_methods"))
    allowed_paths, _pe = normalize_token_paths(d.get("allowed_paths"))
    if _me or _pe: c.close(); return err("invalid token")
    if sub:  # auto-label who the token belongs to; pending until admin approves
        note = f"{u}: {note}"[:64] if note else u
    tok = "kks_" + pysecrets.token_urlsafe(32)
    c.execute("BEGIN IMMEDIATE")
    user = c.execute("SELECT role FROM users WHERE username=?", (u,)).fetchone()
    if not user:
        c.rollback(); c.close(); abort(401)
    row = c.execute("SELECT key_name,allowed_domains FROM secrets WHERE id=?",(sid,)).fetchone()
    if not row: c.rollback(); c.close(); return err("not found",404)
    sub = user["role"] != "admin"
    status = "pending" if sub else "active"
    cur = c.execute("INSERT INTO tokens(project_id,secret_id,token_hash,name,created,created_by,status,expires_at,allowed_methods,allowed_paths) VALUES(NULL,?,?,?,?,?,?,?,?,?)",
              (sid, hashlib.sha256(tok.encode()).hexdigest(), note, int(time.time()), u, status, expires_at, allowed_methods, allowed_paths))
    tid_new = cur.lastrowid
    if not _audit_or_rollback(c, u, "token_create",
                              f"{row['key_name']} ({note})" if note else row["key_name"]):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    if sub: notify_token_created(u, row["key_name"], note)
    return jsonify({"token": tok, "token_id": tid_new, "key_name": row["key_name"],
                    "allowed_domains": row["allowed_domains"], "status": status,
                    "expires_at": expires_at, "allowed_methods": allowed_methods,
                    "allowed_paths": allowed_paths})

@app.route("/api/tokens/<int:tid>/purge", methods=["DELETE"])
def token_purge(tid):
    u = require_user(); c = db()
    row = c.execute("SELECT created_by,revoked,status,expires_at,name FROM tokens WHERE id=?",(tid,)).fetchone()
    if not row: c.close(); return err("not found",404)
    if user_role(u) != "admin" and row["created_by"] != u:
        c.close(); abort(403)
    expired = row["expires_at"] is not None and row["expires_at"] <= int(time.time())
    if not (row["revoked"] or row["status"] == "rejected" or expired):
        c.close(); return err("token must be revoked first",409)
    c.execute("BEGIN IMMEDIATE")
    c.execute("DELETE FROM tokens WHERE id=?",(tid,))
    if not _audit_or_rollback(c, u, "token_delete", f"#{tid} {row['name']}".strip()):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    return jsonify({"ok": True})

@app.route("/api/tokens/<int:tid>", methods=["PATCH"])
def token_rename(tid):
    u = require_user(); c = db()
    d = request.get_json(silent=True) or {}
    allowed_keys = {"name","expires_in_days","allowed_methods","allowed_paths","confirm_shorten"}
    if not isinstance(d, dict) or not d or (set(d.keys()) - allowed_keys):
        c.close(); return err("invalid token")
    sets = []; vals = []; name = None
    if "name" in d:
        if not isinstance(d["name"], str):
            c.close(); return err("invalid token")
        name = d["name"].strip()
        if not name or len(name) > 64 or not _utf8_ok(name):
            c.close(); return err("invalid token")
        sets.append("name=?"); vals.append(name)
    if "expires_in_days" in d:
        raw = d["expires_in_days"]
        if isinstance(raw, bool):
            c.close(); return err("invalid token")
        if raw is None or raw == "" or raw == 0:
            exp = None
        elif isinstance(raw, int) and 1 <= raw <= 3650:
            exp = int(time.time()) + raw * 86400
        else:
            c.close(); return err("invalid token")
        sets.append("expires_at=?"); vals.append(exp)
    if "allowed_methods" in d:
        m, me = normalize_token_methods(d.get("allowed_methods"))
        if me: c.close(); return err(me)
        sets.append("allowed_methods=?"); vals.append(m)
    if "allowed_paths" in d:
        p, pe = normalize_token_paths(d.get("allowed_paths"))
        if pe: c.close(); return err(pe)
        sets.append("allowed_paths=?"); vals.append(p)
    row = c.execute("SELECT created_by,name,expires_at FROM tokens WHERE id=?",(tid,)).fetchone()
    if not row: c.close(); return err("not found",404)
    if user_role(u) != "admin" and row["created_by"] != u:
        c.close(); abort(403)
    if user_role(u) != "admin" and (set(d.keys()) - {"name"}):
        # approved sub-account tokens: expiry/restrictions are admin-controlled
        c.close(); abort(403)
    _old_exp = row["expires_at"]
    _new_exp = exp if "expires_in_days" in d else _old_exp
    _is_shorten = False
    if "expires_in_days" in d:
        if _old_exp is None and _new_exp is not None:
            _is_shorten = True
        elif _old_exp is not None and _new_exp is not None and _new_exp < _old_exp:
            _is_shorten = True
    if _is_shorten and d.get("confirm_shorten") is not True:
        c.close(); return err("shortening expiry requires confirmation", 400)
    if not sets:
        # Only confirm_shorten (or no fields): nothing to update. Never
        # build an empty UPDATE; close cleanly and refuse.
        c.close(); return err("invalid token")
    c.execute("BEGIN IMMEDIATE")
    c.execute(f"UPDATE tokens SET {', '.join(sets)} WHERE id=?", (*vals, tid))
    if set(d.keys()) == {"name"}:
        action = "token_rename"; detail = f"#{tid} {row['name']} -> {name}"
    else:
        action = "token_update"; detail = f"#{tid} {row['name']} fields={','.join(sorted(d.keys()))}"
        if _is_shorten:
            detail += f" expiry {_old_exp}->{_new_exp} (shortened)"
    if not _audit_or_rollback(c, u, action, detail):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    return jsonify({"ok": True})

@app.route("/api/tokens/purge-expired", methods=["POST"])
def tokens_purge_stale():
    u = require_admin(); c = db(); now = int(time.time())
    c.execute("BEGIN IMMEDIATE")
    cur = c.execute("DELETE FROM tokens WHERE revoked=1 OR status='rejected' OR (expires_at IS NOT NULL AND expires_at <= ?)", (now,))
    n = cur.rowcount
    if not _audit_or_rollback(c, u, "token_delete_bulk", f"{n} stale tokens"):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    return jsonify({"ok": True, "deleted": n})

@app.route("/api/tokens/<int:tid>", methods=["DELETE"])
def token_del(tid):
    u = require_user(); c = db()
    row = c.execute("SELECT created_by FROM tokens WHERE id=?",(tid,)).fetchone()
    if not row: c.close(); return err("not found",404)
    if user_role(u) != "admin" and row["created_by"] != u:
        c.close(); abort(403)
    c.execute("BEGIN IMMEDIATE")
    c.execute("UPDATE tokens SET revoked=1 WHERE id=? AND revoked=0",(tid,))
    if not _audit_or_rollback(c, u, "token_revoke", str(tid)):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    return jsonify({"ok": True})

@app.route("/api/tokens/<int:tid>/approve", methods=["POST"])
def token_approve(tid):
    u = require_admin(); _expire_stale_pending(); c = db()
    row = c.execute("SELECT t.status,t.created_by,t.expires_at,s.key_name FROM tokens t LEFT JOIN secrets s ON s.id=t.secret_id WHERE t.id=?",(tid,)).fetchone()
    if not row: c.close(); return err("not found",404)
    if row["status"] != "pending": c.close(); return err("not pending",409)
    if row["expires_at"] is not None and row["expires_at"] <= int(time.time()):
        c.close(); return err("token expired",409)
    if row["created_by"] and not c.execute("SELECT 1 FROM users WHERE username=?",(row["created_by"],)).fetchone():
        c.close(); return err("creator no longer exists",409)
    c.execute("BEGIN IMMEDIATE")
    cur = c.execute("UPDATE tokens SET status='active' WHERE id=? AND status='pending' AND revoked=0",(tid,))
    if cur.rowcount == 0: c.rollback(); c.close(); return err("not pending",409)
    if not _audit_or_rollback(c, u, "token_approve",
                              f"#{tid} {row['key_name'] or ''} by {row['created_by']}"):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    return jsonify({"ok": True})

@app.route("/api/tokens/<int:tid>/reject", methods=["POST"])
def token_reject(tid):
    u = require_admin(); _expire_stale_pending(); c = db()
    row = c.execute("SELECT t.status,t.created_by,s.key_name FROM tokens t LEFT JOIN secrets s ON s.id=t.secret_id WHERE t.id=?",(tid,)).fetchone()
    if not row: c.close(); return err("not found",404)
    if row["status"] != "pending": c.close(); return err("not pending",409)
    if row["created_by"] and not c.execute("SELECT 1 FROM users WHERE username=?",(row["created_by"],)).fetchone():
        c.close(); return err("creator no longer exists",409)
    c.execute("BEGIN IMMEDIATE")
    cur = c.execute("UPDATE tokens SET status='rejected',revoked=1 WHERE id=? AND status='pending' AND revoked=0",(tid,))
    if cur.rowcount == 0: c.rollback(); c.close(); return err("not pending",409)
    if not _audit_or_rollback(c, u, "token_reject",
                              f"#{tid} {row['key_name'] or ''} by {row['created_by']}"):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    return jsonify({"ok": True})

@app.route("/api/tokens/<int:tid>", methods=["GET"])
def token_status(tid):
    u = require_user(); _expire_stale_pending(); c = db()
    row = c.execute("""SELECT t.id,t.name,t.created,t.revoked,t.created_by,t.status,t.expires_at,
      t.last_used,t.last_ip,t.calls,t.ok_calls,t.fail_calls,t.allowed_methods,t.allowed_paths,s.key_name
      FROM tokens t LEFT JOIN secrets s ON s.id=t.secret_id WHERE t.id=?""",(tid,)).fetchone(); c.close()
    if not row: return err("not found",404)
    if user_role(u) != "admin" and row["created_by"] != u: abort(403)
    return jsonify(dict(row))

@app.route("/api/my/tokens")
def my_tokens():
    u = require_user(); _expire_stale_pending(); c = db()
    rows = c.execute("""SELECT t.id,t.name,t.created,t.revoked,t.created_by,t.status,t.expires_at,
      t.last_used,t.last_ip,t.calls,t.ok_calls,t.fail_calls,t.allowed_methods,t.allowed_paths,s.key_name
      FROM tokens t LEFT JOIN secrets s ON s.id=t.secret_id
      WHERE t.created_by=? ORDER BY t.id DESC""",(u,)).fetchall(); c.close()
    return jsonify([dict(r) for r in rows])

def normalize_allowed_secrets(raw):
    if raw is None: return "", None
    if not isinstance(raw, str): return None, "invalid apply key"
    out = []
    for x in [y.strip() for y in raw.split(",") if y.strip()]:
        if len(x) > 128 or not _utf8_ok(x) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]*", x):
            return None, "invalid apply key"
        if x not in out: out.append(x)
    joined = ",".join(out)
    if len(joined) > 1024: return None, "invalid apply key"
    return joined, None

def auth_apply_key():
    # Bearer kka_ only; cookie session is deliberately NOT accepted here so
    # a browser login cannot be CSRF-driven into applying. Apply keys live
    # in their own table: auth_token() only ever reads tokens, so a kka_
    # can never proxy, fetch, approve or manage anything.
    h = request.headers.get("Authorization", "")
    tok = h[7:] if h.startswith("Bearer ") else ""
    row = None
    if tok.startswith("kka_"):
        c = db()
        row = c.execute("""SELECT a.id,a.username,a.name,a.expires_at,a.allowed_secrets
          FROM apply_keys a JOIN users u ON u.username=a.username AND u.role='sub'
          WHERE a.key_hash=? AND a.revoked=0
            AND (a.expires_at IS NULL OR a.expires_at > ?)""",
          (hashlib.sha256(tok.encode()).hexdigest(), int(time.time()))).fetchone()
        if row:
            try:
                c.execute("UPDATE apply_keys SET last_used=?,last_ip=?,calls=calls+1 WHERE id=?",
                          (int(time.time()), _client_ip()[:64], row["id"]))
                c.commit()
            except Exception: pass
        c.close()
    if not row:
        ip = _client_ip()
        if not rate_ok("v1fail:" + ip, 60, 60): abort(429)
        _note_security_event("v1fail:" + ip, 20, 60,
                             f"IP {ip} 1 分钟内无效令牌请求 ≥20 次，请检查令牌是否已过期或泄露")
        return None
    return row

@app.route("/api/apply/tokens", methods=["POST"])
def apply_token_create():
    ak = auth_apply_key()
    if not ak: return err("unauthorized", 401)
    if not rate_ok("apply:" + str(ak["id"]), 10, 300):
        return err("too many token requests", 429)
    d = request.get_json(silent=True)
    if not isinstance(d, dict): return err("invalid token")
    if any(d.get(f) is not None and not isinstance(d.get(f), str)
           for f in ("secret", "name", "note", "allowed_methods", "allowed_paths")):
        return err("invalid token")
    secret = (d.get("secret") or "").strip()
    if not secret or len(secret) > 128 or not _utf8_ok(secret):
        return err("invalid token")
    note = (d.get("name") or d.get("note") or "").strip()
    if len(note) > 64 or not _utf8_ok(note): return err("invalid token")
    expires_at, _ee = _parse_expires_in_days(d)
    if _ee:
        return err(_ee)
    # restrictions are mandatory on the apply path: the admin must always
    # approve a bounded token, never an unrestricted one
    allowed_methods, _me = normalize_token_methods(d.get("allowed_methods"))
    allowed_paths, _pe = normalize_token_paths(d.get("allowed_paths"))
    if _me or _pe or not allowed_methods or not allowed_paths:
        return err("allowed_methods and allowed_paths are required")
    allow = [x for x in (ak["allowed_secrets"] or "").split(",") if x]
    if allow and secret not in allow:
        return err("secret not in apply allowlist", 403)
    u = ak["username"]
    note = f"{u}: {note}"[:64] if note else u
    tok = "kks_" + pysecrets.token_urlsafe(32)
    c = db()
    c.execute("BEGIN IMMEDIATE")
    # re-check credential + account inside the write lock (revoke race)
    live = c.execute("""SELECT 1 FROM apply_keys a JOIN users u
      ON u.username=a.username AND u.role='sub'
      WHERE a.id=? AND a.revoked=0 AND (a.expires_at IS NULL OR a.expires_at > ?)""",
      (ak["id"], int(time.time()))).fetchone()
    if not live: c.rollback(); c.close(); return err("unauthorized", 401)
    row = c.execute("SELECT id,key_name,allowed_domains FROM secrets WHERE key_name=?",
                    (secret,)).fetchone()
    if not row: c.rollback(); c.close(); return err("not found", 404)
    cur = c.execute("INSERT INTO tokens(project_id,secret_id,token_hash,name,created,created_by,status,expires_at,allowed_methods,allowed_paths) VALUES(NULL,?,?,?,?,?,?,?,?,?)",
              (row["id"], hashlib.sha256(tok.encode()).hexdigest(), note,
               int(time.time()), u, "pending", expires_at, allowed_methods, allowed_paths))
    tid_new = cur.lastrowid
    detail = (f"{row['key_name']} ({note})" if note else row["key_name"]) + f" via apply#{ak['id']}"
    if not _audit_or_rollback(c, u, "token_create", detail):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    notify_token_created(u, row["key_name"], note)
    return jsonify({"token": tok, "token_id": tid_new, "key_name": row["key_name"],
                    "allowed_domains": row["allowed_domains"], "status": "pending",
                    "expires_at": expires_at, "allowed_methods": allowed_methods,
                    "allowed_paths": allowed_paths})

@app.route("/api/apply/mine")
def apply_mine():
    ak = auth_apply_key()
    if not ak: return err("unauthorized", 401)
    _expire_stale_pending(); c = db()
    rows = c.execute("""SELECT t.id,t.name,t.created,t.revoked,t.created_by,t.status,t.expires_at,
      t.last_used,t.last_ip,t.calls,t.ok_calls,t.fail_calls,t.allowed_methods,t.allowed_paths,s.key_name
      FROM tokens t LEFT JOIN secrets s ON s.id=t.secret_id
      WHERE t.created_by=? ORDER BY t.id DESC""", (ak["username"],)).fetchall(); c.close()
    return jsonify([dict(r) for r in rows])

@app.route("/api/users/<username>/apply-keys", methods=["POST"])
def apply_key_create(username):
    u = require_admin()
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict) or any(d.get(f) is not None and not isinstance(d.get(f), str)
           for f in ("name", "allowed_secrets")):
        return err("invalid apply key")
    name = (d.get("name") or "").strip()
    if len(name) > 64 or not _utf8_ok(name): return err("invalid apply key")
    raw_days = d.get("expires_in_days", 90)
    if isinstance(raw_days, bool) or not isinstance(raw_days, int) or not (1 <= raw_days <= 3650):
        return err("invalid apply key")
    expires_at = int(time.time()) + raw_days * 86400
    allowed_secrets, _ae = normalize_allowed_secrets(d.get("allowed_secrets"))
    if _ae: return err(_ae)
    key = "kka_" + pysecrets.token_urlsafe(32)
    c = db()
    c.execute("BEGIN IMMEDIATE")
    row = c.execute("SELECT role FROM users WHERE username=?", (username,)).fetchone()
    if not row or row["role"] != "sub":
        c.rollback(); c.close(); return err("not found", 404)
    for kn in [x for x in allowed_secrets.split(",") if x]:
        if not c.execute("SELECT 1 FROM secrets WHERE key_name=?", (kn,)).fetchone():
            c.rollback(); c.close(); return err("unknown secret in allowed_secrets")
    cur = c.execute("""INSERT INTO apply_keys(username,key_hash,name,created,created_by,
      expires_at,allowed_secrets) VALUES(?,?,?,?,?,?,?)""",
      (username, hashlib.sha256(key.encode()).hexdigest(), name,
       int(time.time()), u, expires_at, allowed_secrets))
    kid = cur.lastrowid
    if not _audit_or_rollback(c, u, "apply_key_create",
                              f"#{kid} for {username}" + (f" ({name})" if name else "")):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    return jsonify({"apply_key": key, "id": kid, "username": username, "name": name,
                    "expires_at": expires_at, "allowed_secrets": allowed_secrets})

@app.route("/api/apply-keys")
def apply_key_list():
    require_admin(); c = db()
    username = (request.args.get("username") or "").strip()[:128]
    if username:
        rows = c.execute("""SELECT id,username,name,created,created_by,revoked,expires_at,
          last_used,last_ip,calls,allowed_secrets FROM apply_keys
          WHERE username=? ORDER BY id DESC""", (username,)).fetchall()
    else:
        rows = c.execute("""SELECT id,username,name,created,created_by,revoked,expires_at,
          last_used,last_ip,calls,allowed_secrets FROM apply_keys ORDER BY id DESC""").fetchall()
    c.close()
    return jsonify([dict(r) for r in rows])

@app.route("/api/apply-keys/<int:kid>", methods=["DELETE"])
def apply_key_revoke(kid):
    u = require_admin(); c = db()
    c.execute("BEGIN IMMEDIATE")
    row = c.execute("SELECT username,name FROM apply_keys WHERE id=?", (kid,)).fetchone()
    if not row: c.rollback(); c.close(); return err("not found", 404)
    c.execute("UPDATE apply_keys SET revoked=1 WHERE id=?", (kid,))
    if not _audit_or_rollback(c, u, "apply_key_revoke",
                              f"#{kid} for {row['username']}" + (f" ({row['name']})" if row["name"] else "")):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    return jsonify({"ok": True})


def _help_lang():
    # ?lang= wins (handy for AI/scripts); otherwise Accept-Language; default en.
    q = (request.args.get("lang") or "").strip().lower()
    if q.startswith("zh"): return "zh"
    if q.startswith("en"): return "en"
    entries = []
    for i, part in enumerate((request.headers.get("Accept-Language") or "").split(",")):
        bits = [b.strip() for b in part.split(";") if b.strip()]
        if not bits: continue
        quality = 1.0
        for b in bits[1:]:
            if b.lower().startswith("q="):
                try: quality = float(b[2:])
                except ValueError: quality = 0.0
        entries.append((-quality, i, bits[0].lower()))
    for neg_q, _i, tag in sorted(entries):
        if neg_q >= 0: continue  # q=0 means "not acceptable"
        if tag.startswith("zh"): return "zh"
        if tag.startswith("en") or tag == "*": return "en"
    return "en"

@app.route("/api/help")
def api_help():
    # plain-text guide for AI agents (no secrets in here)
    lang = _help_lang()
    _addr = HELP_ADDRESS or "http://<your-host>:8210"
    _addr_zh = _addr.replace("(LAN)", "（局域网）").replace("(tailnet)", "（尾网）").replace(" or ", " 或 ")
    _addr_en = _addr.replace("（局域网）", "(LAN)").replace("（尾网）", "(tailnet)").replace(" 或 ", " or ")
    _pub = PUBLIC_HTTPS_URL or "(not configured: set OKEY_PUBLIC_HTTPS_URL)"
    resp = Response((HELP_TEXT_ZH.replace("__OKEY_ADDRESS__", _addr_zh).replace("__OKEY_PUBLIC_HTTPS_URL__", _pub) if lang == "zh" else HELP_TEXT_EN.replace("__OKEY_ADDRESS__", _addr_en).replace("__OKEY_PUBLIC_HTTPS_URL__", _pub)).replace("__APP_VERSION__", APP_VERSION),
                    mimetype="text/plain; charset=utf-8")
    resp.headers["Content-Language"] = "zh-CN" if lang == "zh" else "en"
    resp.headers["Vary"] = "Accept-Language"
    return resp

HELP_TEXT_EN = """Okey - AI integration guide
============================
Address: __OKEY_ADDRESS__
Language: default English; ?lang=zh / ?lang=en or Accept-Language: zh.

1. Login: POST /api/login {"username":"<user>","password":"<pass>"}
   Sets okey_session (HttpOnly) + okey_csrf cookies. Send X-CSRF-Token: <csrf> on every POST/PUT/PATCH/DELETE. Session 3h.
   GET /api/me -> {"user":..,"role":"admin"|"sub","needs_setup":false}
   Update reminder (admin only): disabled by default. Set UPDATE_CHECK_URL explicitly to enable; the server then checks at most once per 24h (3s timeout, silent on failure; the check time persists in data/update-check.json (0600) across restarts) and only shows a banner when a strictly newer version exists. It never downloads or upgrades anything. Current version: __APP_VERSION__.
   Public HTTPS (optional, via reverse proxy/Tunnel): __OKEY_PUBLIC_HTTPS_URL__. Separate from the LAN/tailnet address above and from PUBLIC_URL (the ntfy Click target). Cookies use Secure only when the peer is in the trusted-proxy list (OKEY_TRUSTED_PROXIES; code default is EMPTY = trust none, production compose sets it explicitly to the measured Tunnel origin peer) and X-Forwarded-Proto is https. Direct LAN/tailnet HTTP stays without Secure.

2. Secrets: GET /api/secrets -> [{id,key_name,allowed_domains,inject_type,last_used,tokens:[...]}]
   Values are never returned here.

3. Create token: POST /api/secrets/<secret_id>/tokens
   {"name":"purpose","expires_in_days":30,"allowed_methods":"POST","allowed_paths":"/api/v1/chat/completions"}
   Only name is required; expires_in_days 1-3650 (omit = 90 days, explicit null = never); pending applications auto-expire after 7 days; methods GET/POST/PUT/PATCH/DELETE/HEAD; paths comma-separated prefixes.
   Returns {"token":"kks_...","token_id":..,"key_name":..,"allowed_domains":..,"status":"active"|"pending","expires_at":..,"allowed_methods":..,"allowed_paths":..}
   Token is shown ONCE. Admin tokens are active at once; sub tokens stay pending until admin approval (ntfy alert sent).

4. Check status: GET /api/my/tokens or GET /api/tokens/<token_id>
   Fields: status, name, created_by (applicant), created, expires_at, last_used, last_ip, calls, ok_calls, fail_calls, allowed_methods, allowed_paths.
   calls = authenticated /v1 attempts; ok_calls = responses <400; fail_calls = 4xx/5xx/errors.
   Only active + revoked=0 + not expired tokens can call (expired -> 401). If rejected, stop and tell the human.

5. Proxy call (secret stays in Okey): POST /v1/proxy with Authorization: Bearer <token>
   Body {"secret":"<key_name>","url":"https://<allowed-domain>/path","method":"GET"|"POST"|"PUT"|"PATCH"|"DELETE"|"HEAD","headers":{...},"body":{...}|"..."}
   Okey checks the domain allowlist, injects the secret, forwards, and redacts the secret from the response; response = upstream response.
   Errors: 400 bad request (url must be https://, http:// rejected), 401 bad/inactive/expired token, 403 domain/method/path not allowed or wrong secret, 404 secret not found.
   Sub-account tokens and tokens with allowed_methods/allowed_paths are proxy-only: GET /v1/secrets returns 403 (plaintext fetch is unrestricted-admin-token only).
   With allowed_paths, paths match after URL normalization; percent-encoded paths are rejected.

6. Manage tokens (cookie + X-CSRF-Token):
   PATCH /api/tokens/<token_id> {"name":"new purpose"} (admin or creator); admins may also send expires_in_days (0/null=never), allowed_methods, allowed_paths.
   DELETE /api/tokens/<token_id> (revoke); DELETE /api/tokens/<token_id>/purge (revoked/rejected/expired only; admin or creator).
   POST /api/tokens/purge-expired (admin; delete all stale tokens). Approving an expired pending token -> 409.

7. Admin audit:
   GET /api/audit?page=1&per_page=50&actor=&action=&from=&to= (from/to unix seconds)
   GET /api/audit/verify -> {"ok":bool,"total":n,"broken_at":id|null}

8. Apply key (kka_, for sub-account agents; no password login):
   Admin issues it in the sub-account dialog (default 90 days, optional allowed_secrets allowlist).
   POST /api/apply/tokens with Authorization: Bearer <kka_...> (cookie not accepted)
   Body {"secret":"<key_name>","name":"purpose","expires_in_days":30,"allowed_methods":"POST","allowed_paths":"/emails"}
   allowed_methods and allowed_paths are REQUIRED. Returns a pending kks_ token (shown once); admin approval still required.
   GET /api/apply/mine with the same kka_ lists own token status. A kka_ cannot proxy, fetch secrets, approve or manage anything (401).

Rules: never print tokens or secrets to logs/chat beyond the one creation response; one token per secret; wait for admin approval while pending.
"""

HELP_TEXT_ZH = """Okey - AI 调用说明
============================
地址: __OKEY_ADDRESS__
语言: 默认英文; ?lang=zh / ?lang=en 或 Accept-Language: zh 切换中文。

1. 登录: POST /api/login {"username":"<账号>","password":"<密码>"}
   响应设置 cookie: okey_session (HttpOnly) + okey_csrf (可读); 所有 POST/PUT/PATCH/DELETE 带 X-CSRF-Token: <csrf>; 会话 3 小时。
   GET /api/me -> {"user":..,"role":"admin"|"sub","needs_setup":false}
   更新提醒（仅管理员）：默认关闭。显式设置 UPDATE_CHECK_URL 后，服务端至多每 24 小时检查一次（3 秒超时，失败静默；检查时间持久化在 data/update-check.json（0600），重启不重置），仅当存在严格更高版本时显示横条；只提示，绝不下载或自动升级。当前版本：__APP_VERSION__。
   公网 HTTPS（可选，经反向代理/Tunnel）：__OKEY_PUBLIC_HTTPS_URL__。它与上面的局域网/尾网地址、以及 ntfy 点击目标 PUBLIC_URL 互不相关、各自独立。Cookie 仅当对端在可信代理名单内（OKEY_TRUSTED_PROXIES；代码默认空=不信任任何对端，生产 compose 显式设为实测 Tunnel 回源对端）且 X-Forwarded-Proto 为 https 时才带 Secure；局域网/尾网直连 HTTP 不带 Secure。

2. 密钥列表: GET /api/secrets -> [{id,key_name,allowed_domains,inject_type,last_used,tokens:[...]}]
   这里永不返回密钥值; 分账号连末 4 位也看不到。

3. 建令牌: POST /api/secrets/<secret_id>/tokens
   {"name":"用途","expires_in_days":30,"allowed_methods":"POST","allowed_paths":"/api/v1/chat/completions"}
   只有 name 必填; expires_in_days 1-3650 (不传=90天, 显式 null=永不过期); pending 申请 7 天未批准自动失效; 方法 GET/POST/PUT/PATCH/DELETE/HEAD; 路径逗号分隔前缀。
   返回 {"token":"kks_...","token_id":..,"key_name":..,"allowed_domains":..,"status":"active"|"pending","expires_at":..,"allowed_methods":..,"allowed_paths":..}
   令牌只显示一次。主账号令牌立即生效; 分账号令牌先 pending, 等主账号在界面批准 (会发 ntfy 通知)。

4. 查状态: GET /api/my/tokens 或 GET /api/tokens/<token_id>
   字段: status、name、created_by(申请人)、created、expires_at、last_used、last_ip、calls、ok_calls、fail_calls、allowed_methods、allowed_paths。
   calls=认证过的 /v1 调用次数; ok_calls=响应 <400; fail_calls=4xx/5xx/错误。
   只有 active 且 revoked=0 且未过期的令牌能调用 (过期返回 401)。被拒绝就停下告诉管理员。

5. 代理调用 (密钥不出 Okey): POST /v1/proxy, 请求头 Authorization: Bearer <token>
   请求体 {"secret":"<key_name>","url":"https://<白名单域名>/path","method":"GET"|"POST"|"PUT"|"PATCH"|"DELETE"|"HEAD","headers":{...},"body":{...}|"..."}
   Okey 校验域名白名单, 注入真密钥, 转发并把响应里的密钥打码; 响应即上游响应。
   错误: 400 请求不合法 (url 必须 https://, http:// 拒绝), 401 令牌无效/未生效/已过期, 403 域名/方法/路径不允许或绑错密钥, 404 密钥不存在。
   分账号令牌和带 allowed_methods/allowed_paths 的受限令牌只能代理: GET /v1/secrets 返回 403 (明文取用仅限不受限的主账号令牌)。
   设置 allowed_paths 时按 URL 规范化后的路径匹配, 百分号编码路径一律拒绝。

6. 管理令牌 (需 cookie + X-CSRF-Token):
   PATCH /api/tokens/<token_id> {"name":"新用途"} (管理员或创建者); 管理员还可传 expires_in_days (0/null=永不过期)、allowed_methods、allowed_paths。
   DELETE /api/tokens/<token_id> (吊销); DELETE /api/tokens/<token_id>/purge (仅已吊销/已拒绝/已过期; 管理员或创建者)。
   POST /api/tokens/purge-expired (管理员; 一次清理全部失效令牌)。过期 pending 令牌批准返回 409。

7. 管理员审计:
   GET /api/audit?page=1&per_page=50&actor=&action=&from=&to= (from/to 为 unix 秒)
   GET /api/audit/verify -> {"ok":bool,"total":n,"broken_at":id|null}

8. 申请凭据 (kka_, 给分账号代理用, 不用密码登录):
   管理员在分账号弹窗发放 (默认 90 天, 可选 allowed_secrets 白名单)。
   POST /api/apply/tokens, 请求头 Authorization: Bearer <kka_...> (不收 cookie)
   请求体 {"secret":"<key_name>","name":"用途","expires_in_days":30,"allowed_methods":"POST","allowed_paths":"/emails"}
   allowed_methods 和 allowed_paths 必填。返回 pending 的 kks_ 令牌 (只显示一次), 仍需管理员批准。
   GET /api/apply/mine 用同一 kka_ 查自己令牌状态。kka_ 不能代理、取密钥、批准或管理任何东西 (401)。

AI 规矩: 除建令牌那一次响应外, 不要把令牌或密钥打印到日志/聊天里; 一把密钥一个令牌; pending 状态等管理员批准。
"""

HELP_TEXT = HELP_TEXT_EN

_BACKUP_TABLES = ("users", "projects", "secrets", "tokens", "audit", "apply_keys", "totp_secrets", "totp_recovery", "totp_pending")  # pending is MAC-covered so tampering is detected, but import still discards it (see _preserve_current_users)
def _backup_mac(c):
    # HMAC over the full schema DDL plus a canonical dump of every
    # backup table (all columns, all rows, type-tagged). AES-GCM AAD
    # only binds scope+key name, so without this an edited backup could
    # widen allowed_domains or flip allow_fetch and still import; and
    # without the DDL, swapping the unique key_name index for a plain
    # index on another column imported fine and broke later inserts
    # (ON CONFLICT no longer matched a unique constraint). okey_meta
    # itself is excluded: it is created after signing to hold the MAC.
    # Key is HKDF-derived from the master key, so only an instance
    # holding the master key can sign/verify.
    h = hmac.new(MAC_KEY, b"okey-backup-v2", hashlib.sha256)
    for typ, name, tbl, sql in c.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_master "
            "WHERE name NOT LIKE 'sqlite_%' AND name<>'okey_meta' "
            "ORDER BY type,name"):
        for v in (typ, name, tbl, sql or ""):
            b = str(v).encode(); h.update(b"D%d:" % len(b) + b + b";")
    tables = {r[0] for r in c.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    for t in _BACKUP_TABLES:
        if t not in tables: continue
        cols = [r[1] for r in c.execute(f"PRAGMA table_info({t})")]
        h.update(f"\x00{t}\x00{','.join(cols)}\x00".encode())
        for row in c.execute(f"SELECT {','.join(cols)} FROM {t} ORDER BY rowid"):
            for v in row:
                if v is None: h.update(b"N;")
                elif isinstance(v, bytes): h.update(b"B%d:" % len(v) + v + b";")
                elif isinstance(v, int): h.update(b"I%d;" % v)
                elif isinstance(v, float): h.update(b"F%r;" % v)
                else:
                    b = str(v).encode(); h.update(b"S%d:" % len(b) + b + b";")
    return h.hexdigest()

def _sign_backup_conn(c):
    mac = _backup_mac(c)
    c.execute("DROP TABLE IF EXISTS okey_meta")
    c.execute("CREATE TABLE okey_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    c.executemany("INSERT INTO okey_meta(key,value) VALUES(?,?)",
                  [("backup_mac_v", "2"), ("backup_mac", mac)])
    c.commit()

@app.route("/api/export")
def export_backup():
    # Backup DB: secret values are AES-256-GCM ciphertext and the master key
    # is NOT included, but metadata (usernames, hashes, audit) is plaintext:
    # treat the file as sensitive.
    u = require_admin()
    # Temp copy lives in DATA_DIR (0700), never the shared /tmp, and is
    # removed in finally on every path -- backup/sign/read failure included
    # -- together with any -wal/-shm sidecars. It holds ciphertext plus
    # plaintext metadata, so a leftover would be a sensitive file.
    os.makedirs(DATA_DIR, exist_ok=True)
    fd, path = tempfile.mkstemp(dir=DATA_DIR, prefix=".export-", suffix=".db")
    os.close(fd)
    src = dst = None
    try:
        src = db(); dst = sqlite3.connect(path)
        src.backup(dst)
        dst.execute("PRAGMA journal_mode=DELETE")  # single-file backup (no -wal/-shm sidecars)
        _sign_backup_conn(dst)  # sign the copy; live DB is untouched
        dst.close(); dst = None; src.close(); src = None
        with open(path, "rb") as fh: data = fh.read()
    finally:
        for conn in (dst, src):
            if conn is not None:
                try: conn.close()
                except Exception: pass
        for suffix in ("", "-wal", "-shm"):
            try: os.unlink(path + suffix)
            except Exception: pass
    if not audit(u,"backup_export",f"{len(data)} bytes"):
        return err("audit unavailable",503)
    resp = Response(data, mimetype="application/octet-stream")
    resp.headers["Content-Disposition"] = f'attachment; filename="okey-backup-{time.strftime("%Y%m%d")}.db"'
    return resp

_IMPORT_LOCK = threading.Lock()
def _validate_backup(path):
    # Validate an uploaded backup BEFORE touching the live DB: real SQLite,
    # integrity ok, only Okey's own tables/indexes (no triggers/views that
    # could fire on later writes), full schema (required tables/columns,
    # row types and value domains, no orphan references), an admin account
    # present (sanity check that this is a genuine full backup; accounts
    # themselves are not imported), and every secret decryptable under the
    # CURRENT master key. A backup that passes here must not leave the
    # restored DB 500ing on missing columns or bad types. Legacy schemas
    # (pre-role users, project-grouped secrets without aad columns) are
    # accepted where init_db() migration can upgrade them.
    # Returns counts; raises ValueError with a user-facing message.
    with open(path, "rb") as fh:
        _hdr = fh.read(100)
        if _hdr[:16] != b"SQLite format 3\x00":
            raise ValueError("invalid backup file")
        # Strict size: SQLite ignores trailing bytes, so an appended-garbage
        # (or truncated) file would otherwise pass every content check.
        _page_size = int.from_bytes(_hdr[16:18], "big")
        if _page_size == 1: _page_size = 65536
        _page_count = int.from_bytes(_hdr[28:32], "big")
        _fsize = os.fstat(fh.fileno()).st_size
        if _page_size <= 0 or _page_count <= 0 or _fsize != _page_size * _page_count:
            raise ValueError("invalid backup file")
    def bad(): raise ValueError("invalid backup file")
    def is_int(v): return isinstance(v, int) and not isinstance(v, bool)
    def is_ts(v): return is_int(v) and 0 <= v <= 4102444800  # 1970..2100
    try:
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        c.row_factory = sqlite3.Row
        try:
            if [tuple(r) for r in c.execute("PRAGMA integrity_check")] != [("ok",)]:
                raise ValueError("backup file is corrupt")
            if c.execute("PRAGMA foreign_key_check").fetchall(): bad()
            allowed = {"users", "projects", "secrets", "tokens", "audit", "apply_keys", "okey_meta", "totp_secrets", "totp_recovery", "totp_pending"}
            tables = set()
            for typ, name, tbl, sql in c.execute(
                    "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'"):
                if typ == "table" and name in allowed:
                    # No CHECK/generated/strict/without-rowid trickery: a
                    # crafted schema can brick the restored DB (audit
                    # inserts always fail -> everything fail-closed, and
                    # even re-import is blocked by the audit gate).
                    u = (sql or "").upper()
                    if "CHECK" in u or "GENERATED" in u or "WITHOUT ROWID" in u: bad()
                    tables.add(name)
                elif typ == "index" and tbl in allowed and name == "idx_secrets_key_name":
                    pass
                else: bad()
            if not {"users", "secrets", "tokens", "audit", "okey_meta"} <= tables:
                raise ValueError("unsigned backup refused; re-export with the current version")
            # exact column whitelist per table (legacy subsets allowed,
            # extra columns are not) + declared types + no generated cols
            _coltypes = {
                "users": {"username": "TEXT", "pw_hash": "TEXT", "session_version": "INTEGER",
                          "role": "TEXT", "created": "INTEGER"},
                "projects": {"id": "INTEGER", "name": "TEXT", "allow_fetch": "INTEGER", "created": "INTEGER"},
                "secrets": {"id": "INTEGER", "project_id": "INTEGER", "key_name": "TEXT",
                            "ciphertext": "BLOB", "nonce": "BLOB", "last4": "TEXT",
                            "allowed_domains": "TEXT", "inject_type": "TEXT", "inject_name": "TEXT",
                            "created": "INTEGER", "updated": "INTEGER", "allow_fetch": "INTEGER",
                            "last_used": "INTEGER", "aad_scope": "TEXT", "aad_key": "TEXT"},
                "tokens": {"id": "INTEGER", "project_id": "INTEGER", "secret_id": "INTEGER",
                           "token_hash": "TEXT", "name": "TEXT", "created": "INTEGER",
                           "revoked": "INTEGER", "created_by": "TEXT", "status": "TEXT",
                           "expires_at": "INTEGER", "last_used": "INTEGER", "last_ip": "TEXT",
                           "calls": "INTEGER", "ok_calls": "INTEGER", "fail_calls": "INTEGER",
                           "allowed_methods": "TEXT", "allowed_paths": "TEXT"},
                "audit": {"id": "INTEGER", "ts": "INTEGER", "actor": "TEXT", "action": "TEXT",
                          "detail": "TEXT", "prev_hash": "TEXT", "hash": "TEXT"},
                "apply_keys": {"id": "INTEGER", "username": "TEXT", "key_hash": "TEXT",
                               "name": "TEXT", "created": "INTEGER", "created_by": "TEXT",
                               "revoked": "INTEGER", "expires_at": "INTEGER",
                               "last_used": "INTEGER", "last_ip": "TEXT",
                               "calls": "INTEGER", "allowed_secrets": "TEXT"},
                "okey_meta": {"key": "TEXT", "value": "TEXT"},
                "totp_secrets": {"username": "TEXT", "secret_nonce": "BLOB", "secret_ct": "BLOB",
                                  "enabled": "INTEGER", "last_used_step": "INTEGER",
                                  "created": "INTEGER", "enabled_at": "INTEGER"},
                "totp_recovery": {"username": "TEXT", "code_hash": "TEXT",
                                   "used": "INTEGER", "created": "INTEGER"},
                "totp_pending": {"username": "TEXT", "secret_nonce": "BLOB",
                                  "secret_ct": "BLOB", "created": "INTEGER"},
            }
            for t in tables:
                for r in c.execute(f"PRAGMA table_xinfo({t})"):
                    # r: cid,name,type,notnull,dflt,pk,hidden (hidden!=0 = generated)
                    if r[1] not in _coltypes[t] or r[6] != 0: bad()
                    if (r[2] or "").upper() != _coltypes[t][r[1]]: bad()
                for fk in c.execute(f"PRAGMA foreign_key_list({t})"):
                    if fk[2] not in allowed: bad()
            def cols(t): return {r[1] for r in c.execute(f"PRAGMA table_info({t})")}
            required = {
                "users": {"username", "pw_hash"},
                "secrets": {"id", "key_name", "ciphertext", "nonce",
                            "allowed_domains", "inject_type", "inject_name",
                            "created", "updated"},
                "tokens": {"id", "token_hash", "name", "created", "revoked"},
                "audit": {"id", "ts", "actor", "action", "detail",
                          "prev_hash", "hash"},
            }
            if "projects" in tables:
                required["projects"] = {"id", "name", "allow_fetch", "created"}
            if "totp_secrets" in tables:  # optional: pre-2FA backups restore with none
                required["totp_secrets"] = {"username", "secret_nonce", "secret_ct",
                                             "enabled", "last_used_step", "created"}
            if "totp_recovery" in tables:
                required["totp_recovery"] = {"username", "code_hash", "used", "created"}
            if "totp_pending" in tables:
                required["totp_pending"] = {"username", "secret_nonce", "secret_ct", "created"}
            if "apply_keys" in tables:  # optional: pre-kka backups restore with none
                required["apply_keys"] = {"id", "username", "key_hash", "name", "created",
                                          "created_by", "revoked", "expires_at", "last_used",
                                          "last_ip", "calls", "allowed_secrets"}
            for t, need in required.items():
                if not need <= cols(t): bad()
            # required unique constraints must really exist (the DDL is
            # MAC-covered too, but a signed-but-broken schema must not
            # restore into a DB where ON CONFLICT inserts 500)
            def unique_colsets(t):
                out = set()
                pk = tuple(r[1] for r in sorted(
                    (r for r in c.execute(f"PRAGMA table_info({t})") if r[5]),
                    key=lambda r: r[5]))
                if pk: out.add(pk)
                for idx in c.execute(f"PRAGMA index_list({t})"):
                    # seq,name,unique,origin,partial
                    if not idx[2] or idx[4]: continue
                    out.add(tuple(r[2] for r in c.execute(
                        f"PRAGMA index_info({idx[1]})")))
                return out
            for t, need in (("users", ("username",)),
                            ("secrets", ("key_name",)),
                            ("tokens", ("token_hash",)),
                            ("apply_keys", ("key_hash",)),
                            ("totp_secrets", ("username",)),
                            ("totp_pending", ("username",)),
                            ("projects", ("name",))):
                if t in tables and need not in unique_colsets(t): bad()
            # users (sanity only; accounts are not imported)
            ucols = cols("users"); admins = 0; seen_users = set()
            for r in c.execute("SELECT * FROM users"):
                if not isinstance(r["username"], str) or not r["username"] \
                        or not isinstance(r["pw_hash"], str) or not r["pw_hash"] \
                        or r["username"] in seen_users: bad()
                seen_users.add(r["username"])
                role = r["role"] if "role" in ucols else "admin"
                if role not in ("admin", "sub"): bad()
                if role == "admin": admins += 1
                if "session_version" in ucols and not (is_int(r["session_version"]) and r["session_version"] >= 0): bad()
                if "created" in ucols and not is_ts(r["created"]): bad()
            if not admins: raise ValueError("backup has no admin account")
            # projects (legacy grouping)
            project_names = {}
            if "projects" in tables:
                for r in c.execute("SELECT * FROM projects"):
                    if not is_int(r["id"]) or not isinstance(r["name"], str) or not r["name"] \
                            or r["allow_fetch"] not in (0, 1) or not is_ts(r["created"]) \
                            or r["id"] in project_names: bad()
                    project_names[r["id"]] = r["name"]
            # secrets: types, domains, key-name shape (legacy dot/hyphen names
            # allowed; whitespace/control/'=' would break env export)
            scols = cols("secrets"); secret_ids = set(); seen_keys = set()
            rows = c.execute("SELECT * FROM secrets").fetchall()
            for row in rows:
                if not is_int(row["id"]) or row["id"] in secret_ids: bad()
                secret_ids.add(row["id"])
                if not isinstance(row["key_name"], str) or len(row["key_name"]) > 128 \
                        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]*", row["key_name"]) \
                        or row["key_name"] in seen_keys: bad()
                seen_keys.add(row["key_name"])
                if not isinstance(row["nonce"], bytes) or len(row["nonce"]) != 12 \
                        or not isinstance(row["ciphertext"], bytes) or len(row["ciphertext"]) < 16 \
                        or not isinstance(row["allowed_domains"], str) \
                        or normalize_domains(row["allowed_domains"])[1] \
                        or row["inject_type"] not in ("bearer", "header", "query") \
                        or not isinstance(row["inject_name"], str) \
                        or normalize_inject(row["inject_type"], row["inject_name"])[1] \
                        or not is_ts(row["created"]) or not is_ts(row["updated"]): bad()
                if "project_id" in scols and row["project_id"] is not None \
                        and row["project_id"] not in project_names: bad()
                if "allow_fetch" in scols and row["allow_fetch"] not in (0, 1): bad()
                if "last_used" in scols and row["last_used"] is not None \
                        and not is_ts(row["last_used"]): bad()
                for col in ("aad_scope", "aad_key"):
                    if col in scols and (not isinstance(row[col], str) or len(row[col]) > 128): bad()
                scope = project_names.get(row["project_id"], "") if "project_id" in scols else ""
                try: decrypt(scope, row)
                except Exception:
                    raise ValueError("master key cannot decrypt this backup")
            # tokens: types, domains, references
            tcols = cols("tokens"); seen_hashes = set(); token_rows = 0
            for r in c.execute("SELECT * FROM tokens"):
                token_rows += 1
                if not is_int(r["id"]) \
                        or not isinstance(r["token_hash"], str) \
                        or not re.fullmatch(r"[0-9a-f]{64}", r["token_hash"]) \
                        or r["token_hash"] in seen_hashes \
                        or not isinstance(r["name"], str) or not is_ts(r["created"]) \
                        or r["revoked"] not in (0, 1): bad()
                seen_hashes.add(r["token_hash"])
                if "secret_id" in tcols and r["secret_id"] is not None \
                        and r["secret_id"] not in secret_ids: bad()
                if "project_id" in tcols and r["project_id"] is not None \
                        and r["project_id"] not in project_names: bad()
                if len(r["name"]) > 128: bad()
                if "created_by" in tcols and (not isinstance(r["created_by"], str) or len(r["created_by"]) > 128): bad()
                if "status" in tcols and r["status"] not in ("active", "pending", "rejected"): bad()
                for col in ("expires_at", "last_used"):
                    if col in tcols and r[col] is not None and not is_ts(r[col]): bad()
                if "last_ip" in tcols and (not isinstance(r["last_ip"], str) or len(r["last_ip"]) > 64): bad()
                if "calls" in tcols and not (is_int(r["calls"]) and r["calls"] >= 0): bad()
                for col in ("ok_calls", "fail_calls"):
                    if col in tcols and not (is_int(r[col]) and r[col] >= 0): bad()
                for col, lim in (("allowed_methods", 64), ("allowed_paths", 512)):
                    if col in tcols and (not isinstance(r[col], str) or len(r[col]) > lim): bad()
            # apply_keys: hashes only, sane domains (username need not exist
            # in the backup; import revokes credentials of non-current users)
            if "apply_keys" in tables:
                seen_ak = set()
                for r in c.execute("SELECT * FROM apply_keys"):
                    if not is_int(r["id"]) or r["id"] in seen_ak \
                            or not isinstance(r["username"], str) or not r["username"] \
                            or len(r["username"]) > 128 \
                            or not isinstance(r["key_hash"], str) \
                            or not re.fullmatch(r"[0-9a-f]{64}", r["key_hash"]) \
                            or not isinstance(r["name"], str) or len(r["name"]) > 128 \
                            or not is_ts(r["created"]) \
                            or not isinstance(r["created_by"], str) or len(r["created_by"]) > 128 \
                            or r["revoked"] not in (0, 1) \
                            or (r["expires_at"] is not None and not is_ts(r["expires_at"])) \
                            or (r["last_used"] is not None and not is_ts(r["last_used"])) \
                            or not isinstance(r["last_ip"], str) or len(r["last_ip"]) > 64 \
                            or not (is_int(r["calls"]) and r["calls"] >= 0) \
                            or not isinstance(r["allowed_secrets"], str) \
                            or normalize_allowed_secrets(r["allowed_secrets"])[1]: bad()
                    seen_ak.add(r["id"])
            # audit: full hash-chain columns with sane types (a backup
            # missing prev_hash/hash would restore into a DB where every
            # audit insert fails and proxy/fetch fail closed)
            prev = "GENESIS"
            for r in c.execute("SELECT * FROM audit ORDER BY id"):
                if not is_int(r["id"]) or not is_ts(r["ts"]) \
                        or not all(isinstance(r[col], str)
                                   for col in ("actor", "action", "detail", "prev_hash", "hash")) \
                        or len(r["actor"]) > 256 or len(r["action"]) > 64 \
                        or len(r["detail"]) > 2000 \
                        or not re.fullmatch(r"[0-9a-f]{64}", r["hash"]): bad()
                # hash chain must be continuous and recompute exactly
                if r["prev_hash"] != prev: bad()
                expect = _audit_hash(prev, r["ts"], r["actor"], r["action"], r["detail"])
                legacy = _legacy_audit_hash(prev, r["ts"], r["actor"], r["action"], r["detail"])
                if not (hmac.compare_digest(expect, r["hash"]) or
                        hmac.compare_digest(legacy, r["hash"])): bad()
                prev = r["hash"]
            # backup signature: metadata (domains, allow_fetch, tokens,
            # users) is authenticated, not just the secret ciphertexts
            meta = dict(c.execute("SELECT key,value FROM okey_meta").fetchall())
            if set(meta) != {"backup_mac_v", "backup_mac"} or meta["backup_mac_v"] != "2" \
                    or not re.fullmatch(r"[0-9a-f]{64}", meta["backup_mac"] or "") \
                    or not hmac.compare_digest(_backup_mac(c), meta["backup_mac"]):
                raise ValueError("backup signature invalid")
            return {"users": len(seen_users), "secrets": len(rows), "tokens": token_rows}
        finally: c.close()
    except ValueError: raise
    except Exception: raise ValueError("invalid backup file")

def _restore_db_file(path):
    # Replace live DB contents via the SQLite backup API: transactional and
    # WAL-safe, no file swap under open connections.
    src = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    dst = db()
    try: src.backup(dst)
    finally: dst.close(); src.close()

def _preserve_current_users(path):
    # Import restores secrets/tokens/audit only: accounts are NOT taken from
    # the backup. Merge the CURRENT users table (admin + sub-accounts,
    # password hashes and session_versions) into the uploaded copy before
    # restore, so the live DB never holds backup accounts and the admin's
    # password/session survive the import untouched.
    # Token reconciliation: backup tokens whose creator is not a CURRENT
    # account (deleted sub-account, or an account from the old instance)
    # are revoked in the copy before restore. Otherwise importing would
    # resurrect a deleted sub-account's token as active — and fetch
    # denial keys off the creator's role, which no longer exists.
    # Returns (user count, revoked token count).
    live = db()
    try:
        rows = [dict(r) for r in live.execute(
            "SELECT username,pw_hash,session_version,role,created FROM users")]
    finally: live.close()
    c = sqlite3.connect(path)
    try:
        c.executescript("""
        DROP TABLE IF EXISTS users;
        CREATE TABLE users(username TEXT PRIMARY KEY, pw_hash TEXT NOT NULL,
          session_version INTEGER NOT NULL DEFAULT 0,
          role TEXT NOT NULL DEFAULT 'admin', created INTEGER NOT NULL DEFAULT 0);
        """)
        c.executemany(
            "INSERT INTO users(username,pw_hash,session_version,role,created) VALUES(?,?,?,?,?)",
            [(r["username"], r["pw_hash"], r["session_version"], r["role"], r["created"]) for r in rows])
        revoked = 0
        tcols = _cols(c, "tokens")
        if "secret_id" not in tcols or "created_by" not in tcols:
            # legacy project tokens: unbound, invisible in the UI and
            # impossible to revoke there; never resurrect them
            revoked = c.execute(
                "UPDATE tokens SET revoked=1 WHERE revoked=0").rowcount
        else:
            names = [r["username"] for r in rows]
            marks = ",".join("?" * len(names)) or "''"
            cur = c.execute(
                f"UPDATE tokens SET revoked=1 WHERE revoked=0 AND "
                f"(secret_id IS NULL OR created_by='' OR created_by NOT IN ({marks}))",
                names)
            revoked = cur.rowcount
        if "apply_keys" in {r[0] for r in c.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}:
            subs = [r["username"] for r in rows if r["role"] == "sub"]
            marks = ",".join("?" * len(subs)) or "''"
            c.execute(f"UPDATE apply_keys SET revoked=1 WHERE revoked=0 "
                      f"AND username NOT IN ({marks})", subs)
        # 2FA state is NEVER taken from the backup (default restore): the
        # CURRENT totp_secrets/totp_recovery rows are carried over verbatim
        # for every current account, so importing an old/disabled backup
        # cannot silently turn off (or replace the factor of) an enabled
        # 2FA. There is deliberately no opt-in checkbox path in this build.
        # totp_pending IS covered by the backup MAC (tamper-evident) but is
        # still discarded on import: a half-finished enrollment is never
        # restored, and a backup cannot overwrite a live pending enrollment
        # either -- re-bind after import if needed.
        _btables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "totp_pending" in _btables:
            c.execute("DELETE FROM totp_pending")
        if False:  # backup 2FA rows intentionally unused; live rows below win
            pass
        else:
            live_totp = []
            lt = db()
            try:
                live_totp = [dict(r) for r in lt.execute("SELECT * FROM totp_secrets")]
                live_rec = [dict(r) for r in lt.execute("SELECT * FROM totp_recovery")]
            finally:
                lt.close()
            c.executescript("""
            DROP TABLE IF EXISTS totp_secrets;
            CREATE TABLE totp_secrets(username TEXT PRIMARY KEY, secret_nonce BLOB NOT NULL,
              secret_ct BLOB NOT NULL, enabled INTEGER NOT NULL DEFAULT 0,
              last_used_step INTEGER NOT NULL DEFAULT -1, created INTEGER NOT NULL DEFAULT 0,
              enabled_at INTEGER);
            DROP TABLE IF EXISTS totp_recovery;
            CREATE TABLE totp_recovery(username TEXT NOT NULL, code_hash TEXT NOT NULL,
              used INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL DEFAULT 0);
            """)
            for r in live_totp:
                c.execute("INSERT INTO totp_secrets VALUES(?,?,?,?,?,?,?)",
                          (r["username"], r["secret_nonce"], r["secret_ct"], r["enabled"],
                           r["last_used_step"], r["created"], r["enabled_at"]))
            for r in live_rec:
                c.execute("INSERT INTO totp_recovery VALUES(?,?,?,?)",
                          (r["username"], r["code_hash"], r["used"], r["created"]))
        c.commit()
    finally: c.close()
    return len(rows), revoked

@app.route("/api/import", methods=["POST"])
def import_backup():
    # Admin-only (CSRF enforced by require_user). Restores secrets/tokens/
    # audit from the uploaded backup after validation + decrypt check;
    # current accounts/passwords/sessions are preserved (backup accounts
    # are not imported). Current DB is snapshotted into DATA_DIR first.
    u = require_admin()
    f = request.files.get("backup") or request.files.get("file")
    if not f or not f.filename: return err("backup file required")
    if not _IMPORT_LOCK.acquire(blocking=False): return err("import in progress", 409)
    if not _maintenance_begin():
        _IMPORT_LOCK.release()
        return err("other requests still in progress, try again", 503)
    tmp = None
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=DATA_DIR, prefix=".import-", suffix=".db")
        os.fchmod(fd, 0o600); os.close(fd)
        f.save(tmp)
        size = os.path.getsize(tmp)
        if not size: return err("backup file required")
        try: counts = _validate_backup(tmp)
        except ValueError as e: return err(str(e))
        # Audit must work before we change anything (fail closed); this
        # record lands in the pre-import snapshot, the completion record
        # below lands in the restored DB.
        if not audit(u, "backup_import_start", f"{size} bytes, {counts['secrets']} secrets"):
            return err("audit unavailable", 503)
        snap = f"okey.db.pre-import-{time.strftime('%Y%m%d-%H%M%S')}-{pysecrets.token_hex(3)}.db"
        snap_path = os.path.join(DATA_DIR, snap)
        snapshot_created = False
        src = dst = None
        try:
            fd = os.open(snap_path, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
            snapshot_created = True
            os.close(fd)
            src = db(); dst = sqlite3.connect(snap_path)
            src.backup(dst)
            dst.execute("PRAGMA journal_mode=DELETE")  # single-file snapshot, no -wal/-shm on later reads
            dst.close(); dst = None; src.close(); src = None
            for suffix in ("-wal", "-shm"):
                try: os.unlink(snap_path + suffix)
                except OSError: pass
            os.chmod(snap_path, 0o600)
        except Exception:
            for conn in (dst, src):
                if conn is not None:
                    try: conn.close()
                    except Exception: pass
            if snapshot_created:
                for suffix in ("", "-wal", "-shm"):
                    try: os.unlink(snap_path + suffix)
                    except Exception: pass
            return err("cannot create pre-import snapshot", 500)
        try:
            counts["users"], counts["revoked_tokens"] = _preserve_current_users(tmp)
            _restore_db_file(tmp)
            init_db()  # migrate older backup schemas in place
        except Exception:
            try: _restore_db_file(snap_path); init_db()
            except Exception: pass
            return err("import failed, current data restored", 500)
        # Restore already succeeded: a failed completion-audit write is a
        # warning on a 200, never a 500 the UI reads as "import failed"
        # (which invited a repeat import that could resurrect tokens).
        body = {"ok": True, "pre_import_backup": snap,
                "users_preserved": True, **counts}
        if not audit(u, "backup_import",
                     f"{counts['secrets']} secrets, accounts preserved, "
                     f"{counts['revoked_tokens']} orphan tokens revoked, "
                     f"pre-import backup {snap}"):
            body["warning"] = "restored but audit unavailable"
        return jsonify(body)
    finally:
        if tmp:
            for suffix in ("", "-wal", "-shm"):
                try: os.unlink(tmp + suffix)
                except Exception: pass
        try: _prune_pre_import_snapshots(5)
        except Exception: pass
        _maintenance_end()
        _IMPORT_LOCK.release()

@app.route("/api/users", methods=["GET","POST"])
def users_manage():
    u = require_admin()
    if request.method == "GET":
        c = db(); rows = c.execute(
          "SELECT username,created FROM users WHERE role='sub' ORDER BY username").fetchall(); c.close()
        return jsonify([dict(r) for r in rows])
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict) or not isinstance(d.get("username"), str) or not isinstance(d.get("password"), str):
        return err("invalid username or password")
    username = d["username"].strip(); password = d["password"]
    if not valid_username(username): return err("invalid username")
    if not _utf8_ok(password): return err("invalid password")
    if len(password) < 8: return err("password too short")
    if len(password) > MAX_PW_LEN: return err("password too long")
    pw_hash = argon_hash(password)  # hash before taking the write lock
    c = db()
    try:
        c.execute("BEGIN IMMEDIATE")
        c.execute("INSERT INTO users(username,pw_hash,session_version,role,created) VALUES(?,?,?,?,?)",
                  (username, pw_hash, pysecrets.randbelow(2**31), 'sub', int(time.time())))
    except sqlite3.IntegrityError:
        c.rollback(); c.close(); return err("username already exists", 409)
    if not _audit_or_rollback(c, u, "subaccount_create", username):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    return jsonify({"ok": True, "username": username})

@app.route("/api/users/<username>", methods=["DELETE"])
def user_delete(username):
    u = require_admin(); c = db()
    c.execute("BEGIN IMMEDIATE")
    row = c.execute("SELECT role FROM users WHERE username=?", (username,)).fetchone()
    if not row or row["role"] != "sub": c.rollback(); c.close(); return err("not found", 404)
    cur = c.execute("UPDATE tokens SET revoked=1 WHERE created_by=? AND revoked=0", (username,))
    n = cur.rowcount
    nk = c.execute("UPDATE apply_keys SET revoked=1 WHERE username=? AND revoked=0",
                   (username,)).rowcount
    c.execute("DELETE FROM users WHERE username=? AND role='sub'", (username,))
    if not _audit_or_rollback(c, u, "subaccount_delete",
                              f"{username} (revoked {n} tokens, {nk} apply keys)"):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    return jsonify({"ok": True, "revoked_tokens": n, "revoked_apply_keys": nk})

@app.route("/api/audit")
def audit_list():
    require_admin(); c = db()
    def _like_escape(s):
        return "%" + s.replace("\\","\\\\").replace("%","\\%").replace("_","\\_") + "%"
    where, params = [], []
    actor = (request.args.get("actor") or "").strip()[:128]
    action = (request.args.get("action") or "").strip()[:64]
    if actor:
        where.append("actor LIKE ? ESCAPE '\\'"); params.append(_like_escape(actor))
    if action:
        where.append("action LIKE ? ESCAPE '\\'"); params.append(_like_escape(action))
    for name, op in (("from", ">="), ("to", "<=")):
        raw = (request.args.get(name) or "").strip()
        if raw:
            try: v = int(raw)
            except ValueError: c.close(); return err("invalid request")
            if v < -2**63 or v > 2**63 - 1:
                c.close(); return err("invalid request")
            where.append(f"ts {op} ?"); params.append(v)
    wsql = (" WHERE " + " AND ".join(where)) if where else ""
    if "page" not in request.args and "per_page" not in request.args:
        rows = c.execute(f"SELECT id,ts,actor,action,detail FROM audit{wsql} ORDER BY id DESC LIMIT 100", params).fetchall(); c.close()
        return jsonify([dict(r) for r in rows])
    try:
        page = int(request.args.get("page", "1")); per_page = int(request.args.get("per_page", "50"))
    except ValueError:
        c.close(); return err("invalid page")
    page = max(1, page); per_page = min(100, max(10, per_page))
    total = c.execute(f"SELECT COUNT(*) FROM audit{wsql}", params).fetchone()[0]
    pages = max(1, (total + per_page - 1) // per_page); page = min(page, pages)
    rows = c.execute(f"SELECT id,ts,actor,action,detail FROM audit{wsql} ORDER BY id DESC LIMIT ? OFFSET ?",
                     params + [per_page, (page - 1) * per_page]).fetchall(); c.close()
    return jsonify({"items": [dict(r) for r in rows], "total": total,
                    "page": page, "per_page": per_page, "pages": pages})

@app.route("/api/audit/verify")
def audit_verify():
    require_admin(); c = db()
    rows = c.execute("SELECT id,ts,actor,action,detail,prev_hash,hash FROM audit ORDER BY id").fetchall(); c.close()
    prev = "GENESIS"; broken = None
    for r in rows:
        expect = _audit_hash(prev, r["ts"], r["actor"], r["action"], r["detail"])
        legacy = _legacy_audit_hash(prev, r["ts"], r["actor"], r["action"], r["detail"])
        if r["prev_hash"] != prev or not (expect == r["hash"] or legacy == r["hash"]):
            broken = r["id"]; break
        prev = r["hash"]
    return jsonify({"ok": broken is None, "total": len(rows), "broken_at": broken})

def csv_safe(value):
    # Neutralize spreadsheet formula injection: actor/detail are attacker-
    # influenced (failed-login usernames, token notes) and the export is
    # opened in Excel/LibreOffice. csv quoting alone does not stop formulas.
    # Also cover leading whitespace/newline before a formula character:
    # spreadsheets trim leading blanks before deciding what a cell is.
    s = "" if value is None else str(value)
    if s[:1] in ("=", "+", "-", "@", "\t", "\r", "\n") \
            or s.lstrip(" \t\r\n")[:1] in ("=", "+", "-", "@"):
        return "'" + s
    return s

@app.route("/api/audit/export")
def audit_export():
    u = require_admin()
    if not audit(u, "audit_export"):
        return err("audit unavailable", 503)
    import csv, io
    from datetime import datetime, timezone
    c = db()
    rows = c.execute("SELECT id,ts,actor,action,detail,prev_hash,hash FROM audit ORDER BY id").fetchall(); c.close()
    out = io.StringIO(); w = csv.writer(out)
    w.writerow(["id", "time_utc", "ts", "actor", "action", "detail", "prev_hash", "hash"])
    for r in rows:
        w.writerow([r["id"], csv_safe(datetime.fromtimestamp(r["ts"], timezone.utc).isoformat()), r["ts"],
                    csv_safe(r["actor"]), csv_safe(r["action"]), csv_safe(r["detail"]),
                    csv_safe(r["prev_hash"]), csv_safe(r["hash"])])
    resp = Response("\ufeff" + out.getvalue(), mimetype="text/csv; charset=utf-8")
    resp.headers["Content-Disposition"] = f'attachment; filename="okey-audit-{time.strftime("%Y%m%d")}.csv"'
    return resp

def auth_token():
    h = request.headers.get("Authorization","")
    tok = h[7:] if h.startswith("Bearer ") else request.headers.get("X-Token","")
    # Look the token up BEFORE rate-limiting per token: random forged tokens
    # must not each create an RL key (unbounded growth + O(n) trim scans).
    # Invalid/missing tokens share one per-IP failure bucket instead;
    # valid tokens keep their own 600/min bucket and are unaffected by an
    # invalid-token flood from the same IP.
    row = None
    if tok:
        c = db()
        row = c.execute("""SELECT t.id AS tid, t.secret_id, t.project_id, t.name AS token_name, t.created_by,
          t.expires_at, t.allowed_methods, t.allowed_paths,
          p.name AS project_name, p.allow_fetch AS project_allow_fetch
          FROM tokens t LEFT JOIN projects p ON p.id=t.project_id
          WHERE t.token_hash=? AND t.revoked=0 AND t.status='active' AND t.secret_id IS NOT NULL
            AND (t.expires_at IS NULL OR t.expires_at > ?)""",
          (hashlib.sha256(tok.encode()).hexdigest(), int(time.time()))).fetchone()
        c.close()
    if not row:
        ip = _client_ip()
        if not rate_ok("v1fail:" + ip, 60, 60): abort(429)
        _note_security_event("v1fail:" + ip, 20, 60,
                             f"IP {ip} 1 分钟内无效令牌请求 ≥20 次，请检查令牌是否已过期或泄露")
        return None
    if not rate_ok("tok:"+hashlib.sha256(tok.encode()).hexdigest()[:16], 600, 60): abort(429)
    _record_token_use(row["tid"])
    g._tok_tid = row["tid"]
    return row

def _record_token_use(tid):
    c = None
    try:
        c = db()
        c.execute("UPDATE tokens SET last_used=?, last_ip=?, calls=calls+1 WHERE id=?",
                  (int(time.time()), _client_ip()[:64], tid))
        c.commit()
    except Exception:
        pass
    finally:
        if c is not None:
            try: c.close()
            except Exception: pass

def token_secret(tok_row, key_hint=""):
    """Resolve the single secret a token may use.
    New tokens bind one secret; legacy project tokens name the secret."""
    c = db()
    if tok_row["secret_id"]:
        row = c.execute("SELECT * FROM secrets WHERE id=?", (tok_row["secret_id"],)).fetchone()
    elif tok_row["project_id"] and key_hint:
        row = c.execute("SELECT * FROM secrets WHERE project_id=? AND key_name=?",
                        (tok_row["project_id"], key_hint)).fetchone()
    else:
        row = None
    c.close(); return row

def token_actor(tok_row, row=None):
    try:
        if tok_row["created_by"]: return tok_row["created_by"]
    except Exception: pass
    if tok_row["token_name"]: return tok_row["token_name"]
    if row is not None: return row["key_name"]
    return tok_row["project_name"] or "token"

@app.route("/v1/secrets")
def fetch_secrets():
    tok = auth_token()
    if not tok: return err("unauthorized",401)
    # Only a current admin's token may fetch plaintext. Sub-account tokens
    # are proxy-only, and a token whose creator no longer exists (deleted
    # sub-account resurrected by an old backup) must not slip through
    # because user_role() returns None for it.
    if user_role(tok["created_by"]) != "admin":
        audit(tok["created_by"],"fetch_denied","sub-account token")
        return err("fetch disabled for sub-account tokens",403)
    if tok["allowed_methods"] or tok["allowed_paths"]:
        audit(token_actor(tok), "fetch_denied", "restricted token")
        return err("fetch disabled for restricted token", 403)
    if tok["secret_id"]:
        row = token_secret(tok)
        if not row: return err("secret not found",404)
        if not row["allow_fetch"]:
            audit(token_actor(tok,row),"fetch_denied",row["key_name"])
            return err("fetch disabled for this secret",403)
        if not audit(token_actor(tok,row),"fetch",row["key_name"]):
            return err("audit unavailable",503)
        data = {row["key_name"]: decrypt("", row)}
        c = db(); c.execute("UPDATE secrets SET last_used=? WHERE id=?", (int(time.time()), row["id"]))
        c.commit(); c.close()
    else:
        if not tok["project_allow_fetch"]:
            audit(tok["project_name"],"fetch_denied"); return err("fetch disabled for this project",403)
        if not audit(tok["project_name"],"fetch","legacy project token"):
            return err("audit unavailable",503)
        c = db(); rows = c.execute("SELECT * FROM secrets WHERE project_id=?",(tok["project_id"],)).fetchall(); c.close()
        data = {r["key_name"]: decrypt(tok["project_name"], r) for r in rows}
        c = db(); c.execute("UPDATE secrets SET last_used=? WHERE project_id=?", (int(time.time()), tok["project_id"]))
        c.commit(); c.close()
    if request.args.get("format") == "env":
        body = "\n".join(f"{k}={shlex.quote(v)}" for k,v in data.items()) + "\n"
        return Response(body, mimetype="text/plain")
    return jsonify(data)

def domain_allowed(host, allowed):
    host = (host or "").lower().rstrip(".")
    for pat in [x.strip().lower() for x in allowed.split(",") if x.strip()]:
        if pat.startswith("*."):
            if host.endswith(pat[1:]) and host != pat[2:]: return True
        elif host == pat: return True
    return False

# httpcore's HTTP-proxy tunnel ignores the sni_hostname extension (direct
# and SOCKS connections honour it): it TLS-handshakes with the origin host
# as SNI, which for a pinned IP literal many upstreams (Cloudflare) reject.
# Wrap the tunnel's CONNECT response stream so start_tls uses the real
# hostname. Remove once httpcore honours sni_hostname in the tunnel.
class _SniStream:
    def __init__(self, stream, sni): self._stream, self._sni = stream, sni
    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        return self._stream.start_tls(ssl_context, server_hostname=self._sni,
                                      timeout=timeout)
    def __getattr__(self, name): return getattr(self._stream, name)

try:
    from httpcore._sync.http_proxy import TunnelHTTPConnection as _Tunnel
    _tunnel_handle = _Tunnel.handle_request
    def _patched_tunnel_handle(self, request):
        sni = request.extensions.get("sni_hostname")
        if not sni or self._connected:
            return _tunnel_handle(self, request)
        inner, orig = self._connection, self._connection.handle_request
        def handle(req):
            resp = orig(req)
            stream = resp.extensions.get("network_stream")
            if stream is not None:
                resp.extensions["network_stream"] = _SniStream(stream, sni)
            return resp
        inner.handle_request = handle
        try: return _tunnel_handle(self, request)
        finally: inner.handle_request = orig
    _Tunnel.handle_request = _patched_tunnel_handle
    _TUNNEL_SNI_PATCHED = True
except Exception:
    _TUNNEL_SNI_PATCHED = False

# One client (and connection pool) per origin hostname.  The request URL is
# rewritten to the SSRF-pinned IP literal, so a single shared pool is keyed
# by IP: two allowed domains resolving to the same IP would otherwise reuse
# the same TLS connection, skipping certificate/SNI verification for the
# second domain and sending its Host over a connection negotiated for the
# first.  Per-host pools keep connection reuse within a hostname while
# isolating different hostnames.  Idle LRU clients are closed past the cap;
# clients with active streams are never closed mid-flight.
_HTTP_CLIENTS = OrderedDict()
_HTTP_CLIENTS_LOCK = threading.Lock()
_HTTP_CLIENTS_MAX = max(1, int(os.environ.get("HTTP_CLIENT_CACHE", "128")))
def _new_http_client():
    return httpx.Client(proxy=UPSTREAM_PROXY or None, trust_env=False,
        timeout=httpx.Timeout(120.0, connect=15.0), follow_redirects=False)
def _http_client_idle(c):
    try:
        return all(conn.is_idle() for conn in c._transport._pool._connections)
    except Exception:
        return False
def http_client(host_key=""):
    host_key = (host_key or "").lower()
    with _HTTP_CLIENTS_LOCK:
        c = _HTTP_CLIENTS.get(host_key)
        if c is not None:
            _HTTP_CLIENTS.move_to_end(host_key)
            return c
        c = _new_http_client()
        _HTTP_CLIENTS[host_key] = c
        while len(_HTTP_CLIENTS) > _HTTP_CLIENTS_MAX:
            victim = next((k for k in _HTTP_CLIENTS
                           if k != host_key and _http_client_idle(_HTTP_CLIENTS[k])), None)
            if victim is None: break
            old = _HTTP_CLIENTS.pop(victim)
            try: old.close()
            except Exception: pass
        return c
def _reset_http_clients():
    with _HTTP_CLIENTS_LOCK:
        for c in list(_HTTP_CLIENTS.values()):
            try: c.close()
            except Exception: pass
        _HTTP_CLIENTS.clear()

def redact_stream(chunks, pats):
    # Hold back the last (longest pattern - 1) bytes of every chunk: a
    # secret split across chunks then always lies fully inside
    # held-tail + next chunk and is caught by replace. The previous
    # suffix-prefix scan was O(pattern^2) per chunk, so a long secret
    # value turned redaction into a CPU amplifier.
    hold = max((len(pat) for pat in pats), default=1) - 1
    buf = b""
    for chunk in chunks:
        buf += chunk
        for pat in pats: buf = buf.replace(pat, b"[REDACTED]")
        if hold and len(buf) > hold:
            out, buf = buf[:-hold], buf[-hold:]
        elif hold:
            continue
        else:
            out, buf = buf, b""
        if out: yield out
    if buf:
        for pat in pats: buf = buf.replace(pat, b"[REDACTED]")
        yield buf

def redact_patterns(value):
    # Values shorter than 4 chars would redact nearly every occurrence
    # of that substring in upstream responses (e.g. a 1-char value
    # replaces every 'a' in the body); real API keys are far longer.
    if not isinstance(value, str) or len(value) < 4: return []
    forms = {value, urlquote(value, safe=''), quote_plus(value, safe=''),
             json.dumps(value)[1:-1]}
    pats = []
    for f in forms:
        if not f: continue
        pats.append(f.encode())
        pats.append(re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), f).encode())
    return list(dict.fromkeys(pats))

HOP = {"host","content-length","connection","keep-alive","transfer-encoding","te","trailer","upgrade","proxy-authorization","proxy-connection","cookie","authorization","x-token","x-csrf-token","forwarded","x-forwarded-for","x-forwarded-host","x-forwarded-proto",
# Range/If-Range: a caller could fetch an echoing upstream's response in
# slices, each slice too short to contain the whole secret, defeating
# redaction. Accept-Encoding is forced below for the same reason class:
# iter_bytes() only decompresses gzip/deflate, so a caller-chosen br
# would pass through compressed with Content-Encoding stripped.
"range","if-range","accept-encoding"}

# Per-token proxy concurrency cap: with 32 waitress threads one token's
# slow/streaming calls must not occupy them all and starve the UI/health.
TOKEN_CONCURRENCY = int(os.environ.get("TOKEN_CONCURRENCY", "8"))
# Global proxy cap below the 32 waitress threads: a few tokens' slow
# streams must not occupy every thread and starve UI/health.
_PROXY_SEM = threading.BoundedSemaphore(int(os.environ.get("PROXY_CONCURRENCY", "24")))
_TOK_SEMS = {}
_TOK_SEMS_LOCK = threading.Lock()
def _token_semaphore(tid):
    with _TOK_SEMS_LOCK:
        sem = _TOK_SEMS.get(tid)
        if sem is None:
            if len(_TOK_SEMS) > 10000:
                # Evict only idle semaphores. Clearing the whole table
                # would hand busy tokens a fresh semaphore and silently
                # bypass their concurrency cap.
                for k in [k for k, v in _TOK_SEMS.items()
                          if getattr(v, "_value", 0) >= TOKEN_CONCURRENCY]:
                    del _TOK_SEMS[k]
            sem = _TOK_SEMS[tid] = threading.BoundedSemaphore(TOKEN_CONCURRENCY)
        return sem

class _ProxyBody:
    # Response body iterator that releases the concurrency slots exactly
    # once, including when the client disconnects or the iterator is
    # closed before being consumed (a plain generator's finally does not
    # run if it was never started).
    def __init__(self, upstream, pats, release, started,
                 max_bytes=MAX_PROXY_RESPONSE_BYTES,
                 max_duration=MAX_PROXY_DURATION_SECONDS):
        self._upstream = upstream
        self._started = started
        self._max_bytes = max_bytes
        self._max_duration = max_duration
        self._sent = 0
        self._it = redact_stream(_bounded_response(upstream.iter_bytes(), started,
                                                    max_bytes, max_duration), pats)
        self._release = release
        self._done = False
    def __iter__(self): return self
    def __next__(self):
        if time.monotonic() - self._started > self._max_duration:
            self.close(); raise ProxyResponseLimitError("proxy response duration exceeded")
        try: chunk = next(self._it)
        except BaseException:
            self.close(); raise
        if time.monotonic() - self._started > self._max_duration:
            self.close(); raise ProxyResponseLimitError("proxy response duration exceeded")
        self._sent += len(chunk)
        if self._sent > self._max_bytes:
            self.close(); raise ProxyResponseLimitError("proxy response size exceeded")
        return chunk
    def close(self):
        if self._done: return
        self._done = True
        try: self._upstream.close()
        except Exception: pass
        self._release()

class ProxyResponseLimitError(RuntimeError): pass

def _bounded_response(chunks, started, max_bytes, max_duration):
    total = 0
    for chunk in chunks:
        if time.monotonic() - started > max_duration:
            raise ProxyResponseLimitError("proxy response duration exceeded")
        total += len(chunk)
        if total > max_bytes:
            raise ProxyResponseLimitError("proxy response size exceeded")
        yield chunk

_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
def _ip_is_public(ip):
    """True only for ordinary public unicast. is_global alone is not
    enough: NAT64 (64:ff9b::7f00:1 embeds 127.0.0.1), site-local
    fec0::/10 and multicast all report is_global=True in Python."""
    if ip.version == 6:
        embedded = ip.ipv4_mapped or ip.sixtofour or (
            ip.teredo[1] if ip.teredo else None)
        if embedded is not None:
            return _ip_is_public(embedded)
        if ip in _NAT64_WELL_KNOWN or ip in _NAT64_LOCAL:
            return False  # translation prefixes embed an IPv4: refuse outright
        if ip.is_site_local:
            return False
    return (ip.is_global and not ip.is_private and not ip.is_loopback
            and not ip.is_link_local and not ip.is_multicast
            and not ip.is_reserved and not ip.is_unspecified)

@app.route("/v1/proxy", methods=["POST"])
def proxy():
    tok = auth_token()
    if not tok: return err("unauthorized",401)
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict): return err("invalid request")
    key = d.get("secret") or ""; url = d.get("url") or ""
    if not isinstance(key, str) or not isinstance(url, str) or not isinstance(d.get("method") or "GET", str):
        return err("invalid request")
    method = (d.get("method") or "GET").upper()
    raw_headers = d.get("headers")
    if raw_headers is None: raw_headers = {}
    if not isinstance(raw_headers, dict) or any(
            not isinstance(k, str) or not isinstance(v, str) or
            not re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", k) or not _utf8_ok(v) or
            re.search(r"[\r\n\x00]", v)
            for k, v in raw_headers.items()):
        return err("invalid headers")
    body = d.get("body")
    if body is not None and not isinstance(body, (dict,list,str)):
        return err("invalid body")
    if method not in ("GET","POST","PUT","PATCH","DELETE","HEAD"): return err("invalid method")
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname
    except ValueError:
        return err("invalid url")
    # https only: an http target would send the injected secret in plaintext
    if parsed.scheme != "https" or not hostname: return err("https url required")
    if parsed.username or parsed.password: return err("invalid url")
    try: port = parsed.port
    except ValueError: return err("invalid url")
    if port not in (None,443): return err("port not allowed",403)
    try:
        ip = ipaddress.ip_address(hostname)
        if not _ip_is_public(ip):
            return err("private target denied",403)
    except ValueError: pass
    if hostname in ("localhost",): return err("private target denied",403)
    row = token_secret(tok, key)
    if not row: return err("secret not found",404)
    if key and key != row["key_name"]: return err("secret not allowed for this token",403)
    key = row["key_name"]
    if not domain_allowed(hostname, row["allowed_domains"]):
        audit(token_actor(tok,row),"proxy_denied",f"{key} -> {hostname}")
        return err("domain not allowed",403)
    _meths = [m for m in (tok["allowed_methods"] or "").split(",") if m]
    if _meths and method not in _meths:
        audit(token_actor(tok,row),"proxy_denied",f"{key} -> {hostname} method {method}")
        return err("method not allowed for this token",403)
    if (tok["allowed_paths"] or "") and not _restricted_path_ok(parsed.path or "/", url, tok["allowed_paths"]):
        audit(token_actor(tok,row),"proxy_denied",f"{key} -> {hostname} path {(parsed.path or '/')[:120]}")
        return err("path not allowed for this token",403)
    # Take the concurrency slots BEFORE DNS: getaddrinfo has no timeout,
    # so resolving first let 32 slow lookups occupy every waitress
    # thread, bypassing the per-token/global caps entirely.
    if not _PROXY_SEM.acquire(blocking=False):
        g._retry_after = 1
        return err("too many concurrent proxy requests", 429)
    sem = _token_semaphore(tok["tid"])
    if not sem.acquire(blocking=False):
        _PROXY_SEM.release()
        g._retry_after = 1
        return err("too many concurrent requests for this token", 429)
    _released = threading.Event()
    def _release():
        if not _released.is_set():
            _released.set(); sem.release(); _PROXY_SEM.release()
    _handed_off = [False]
    try:
        # SSRF: resolve locally, validate every IP is global, then pin the
        # connection to a validated IP (below). Pinning is what makes this
        # hold with UPSTREAM_PROXY set: otherwise the proxy re-resolves the
        # hostname itself, so a split-DNS/rebinding answer could send the
        # injected secret to a private target the local check never saw.
        # With an IP literal the proxy CONNECTs to that IP and does no DNS;
        # SNI/cert validation and the Host header still use the hostname.
        # (Direct mode gets the same TOCTOU fix for free.)
        try:
            infos = socket.getaddrinfo(hostname, port or 443, proto=socket.IPPROTO_TCP)
            ips = list(dict.fromkeys(i[4][0] for i in infos))
            if not ips: return err("dns failed",502)
            pinned = None
            for ip_s in ips:
                ip = ipaddress.ip_address(ip_s)
                if not _ip_is_public(ip): return err("private target denied",403)
                if pinned is None or (pinned.version == 6 and ip.version == 4):
                    pinned = ip  # prefer IPv4: proxy/direct v6 routes vary
        except (socket.gaierror, ValueError):
            return err("dns failed",502)
        # legacy rows saved before inject_name validation: refuse dangerous names
        _inj, _ierr = normalize_inject(row["inject_type"], row["inject_name"])
        if _ierr: return err("invalid inject_name configured for this secret", 400)
        value = decrypt("", row)
        inj_name = _inj if row["inject_type"] in ("bearer","header") else None
        headers = {}; seen = {}
        for k, v in raw_headers.items():
            lk = k.lower()
            if lk in HOP or (inj_name and lk == inj_name.lower()):
                continue
            if lk in seen: del headers[seen[lk]]  # collapse case-variant duplicates (last wins)
            headers[k] = v; seen[lk] = k
        if row["inject_type"] == "bearer":
            headers["Authorization"] = f"Bearer {value}"
        elif row["inject_type"] == "header":
            headers[inj_name] = value
        elif row["inject_type"] == "query":
            qname = _inj
            q = [(k,v) for k,v in parse_qsl(parsed.query, keep_blank_values=True) if k != qname]
            q.append((qname, value))
            url = urlunparse(parsed._replace(query=urlencode(q)))
        headers["Accept-Encoding"] = "gzip, deflate"
        if isinstance(body, (dict,list)):
            body = json.dumps(body).encode()
            if not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/json"
        elif isinstance(body, str):
            try: body = body.encode()
            except UnicodeEncodeError: return err("invalid body")
        try: host_ascii = hostname.encode("idna").decode("ascii")
        except (UnicodeError, ValueError): return err("invalid url")
        headers["Host"] = host_ascii
        _pin = f"[{pinned}]" if pinned.version == 6 else str(pinned)
        pinned_url = urlunparse(urlparse(url)._replace(netloc=_pin))
        proxy_started = time.monotonic()
        # Everything after acquire is inside try: an exception in audit, the
        # last_used update or client creation must not leak the slots (8 leaks
        # would 429 the token forever).
        try:
            if not audit(token_actor(tok,row),"proxy",f"{key} -> {parsed.hostname} {method}"):
                _release()
                return err("audit unavailable",503)  # fail closed (tokenless design)
            c = db()
            try:
                c.execute("UPDATE secrets SET last_used=? WHERE id=?", (int(time.time()), row["id"]))
                c.commit()
            finally: c.close()
            client = http_client(host_ascii)
            req = client.build_request(method, pinned_url, headers=headers, content=body,
                                       timeout=httpx.Timeout(MAX_PROXY_DURATION_SECONDS,
                                                             connect=min(15.0, MAX_PROXY_DURATION_SECONDS)),
                                       extensions={"sni_hostname": host_ascii})
            upstream = client.send(req, stream=True)
        except Exception:
            _release()
            return err("upstream error",502)
        pats = redact_patterns(value)
        # iter_bytes() already decompresses: forwarding Content-Encoding would
        # make callers try to decompress plaintext and fail.
        def _redact_text(t):
            for pat in pats: t = t.replace(pat.decode(), "[REDACTED]")
            return t
        resp_headers = {k:_redact_text(v)
          for k,v in upstream.headers.items() if k.lower() not in HOP and k.lower() not in ("set-cookie","content-encoding")}
        if time.monotonic() - proxy_started > MAX_PROXY_DURATION_SECONDS:
            try: upstream.close()
            except Exception: pass
            _release()
            return err("upstream response timeout", 504)
        _handed_off[0] = True
        return Response(_ProxyBody(upstream, pats, _release, proxy_started),
                        status=upstream.status_code, headers=resp_headers)

    finally:
        if not _handed_off[0]:
            _release()

@app.route("/")
def index():
    resp = Response(INDEX_HTML, mimetype="text/html")
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
    resp.headers["Pragma"] = "no-cache"
    resp.headers["Expires"] = "0"
    return resp

INDEX_HTML = r"""<!doctype html><html lang="zh"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Okey</title><link rel="icon" href="data:image/svg+xml,<svg xmlns=%27http://www.w3.org/2000/svg%27 viewBox=%270 0 16 16%27><rect width=%2716%27 height=%2716%27 rx=%274%27 fill=%27%23171717%27/><circle cx=%278%27 cy=%278%27 r=%273%27 fill=%27%23ffffff%27/></svg>">
<style>
:root{color-scheme:light dark;--bg:#fafafa;--card:#fff;--text:#171717;--muted:#6b6b6b;--border:#e8e8e8;--input:#fff;--subtle:#f7f7f7;--hover:#fbfbfb;--accent:#171717;--accent-h:#333;--on-accent:#fff;--danger:#b42318;--danger-bg:#fff5f4;--ok:#287a4b;--warn:#b54708;--radius:14px}
@media(prefers-color-scheme:dark){:root{--bg:#0a0a0a;--card:#111;--text:#f5f5f5;--muted:#a3a3a3;--border:#262626;--input:#0d0d0d;--subtle:#161616;--hover:#141414;--accent:#f5f5f5;--accent-h:#d4d4d4;--on-accent:#111;--danger:#f97066;--danger-bg:#241514;--ok:#6fbf8f;--warn:#f0b35a}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{font-family:Inter,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;margin:0;background:var(--bg);color:var(--text);font-size:15px;line-height:1.6;letter-spacing:-.01em;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
::selection{background:var(--text);color:var(--bg)}
header{position:sticky;top:0;z-index:5;display:flex;justify-content:space-between;align-items:center;gap:16px;padding:16px max(32px,calc((100vw - 1040px)/2));background:color-mix(in srgb,var(--bg) 88%,transparent);border-bottom:1px solid var(--border);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px)}
header .brand{font-weight:650;font-size:18px;letter-spacing:-.035em}
header .actions{display:flex;gap:2px}
.iconbtn{background:transparent;color:var(--muted);border:0;border-radius:999px;padding:8px;min-width:40px;min-height:40px;cursor:pointer;display:inline-flex;transition:background .15s,color .15s}
.iconbtn:hover{background:var(--subtle);color:var(--text)}
.iconbtn svg{width:19px;height:19px;stroke-width:1.7}
main{padding:56px 32px 80px;max-width:1104px;margin:0 auto}
.card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:32px;margin-bottom:20px}
h2{font-size:28px;line-height:1.15;font-weight:650;letter-spacing:-.045em;margin:0 0 8px}
h3{font-size:15px;line-height:1.4;font-weight:600;letter-spacing:-.015em;margin:0 0 18px}
h4{font-size:14px;font-weight:600;margin:32px 0 12px;padding-top:24px;border-top:1px solid var(--border)}
.sub{color:var(--muted);font-size:13px;margin:0 0 28px}
button{background:var(--accent);color:var(--on-accent);border:1px solid var(--accent);border-radius:999px;padding:8px 16px;font:inherit;font-size:13px;font-weight:550;line-height:1.35;cursor:pointer;transition:background .15s,border-color .15s,color .15s,opacity .15s}
button:hover{background:var(--accent-h);border-color:var(--accent-h)}
button:disabled{opacity:.45;cursor:wait}
button.ghost{background:transparent;color:var(--muted);border-color:transparent;padding:6px 10px;font-size:13px}
button.ghost:hover{background:var(--subtle);border-color:transparent;color:var(--text)}
button.danger{background:transparent;color:var(--danger);border-color:transparent;padding:6px 10px;font-size:13px}
button.danger:hover{background:var(--danger-bg);border-color:transparent}
button.secondary{background:transparent;color:var(--text);border-color:var(--border);padding:6px 12px;font-size:13px}
button.secondary:hover{background:var(--subtle);border-color:var(--muted)}
button.danger.bordered{border-color:color-mix(in srgb,var(--danger) 45%,transparent);padding:6px 12px}
button.danger.bordered:hover{border-color:var(--danger)}
button:focus-visible,input:focus-visible,select:focus-visible{outline:1px solid var(--text);outline-offset:2px}
input,select{background:var(--input);color:var(--text);border:1px solid var(--border);border-radius:9px;padding:10px 12px;margin:6px 0;width:100%;font:inherit;font-size:14px;line-height:1.45;transition:border-color .15s}
input:hover,select:hover{border-color:var(--muted)}
input:focus,select:focus{border-color:var(--text);outline:none}
input::placeholder{color:var(--muted);opacity:.75}
.sr-only{position:absolute!important;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
label.fl{display:block;font-size:12px;font-weight:550;color:var(--muted);margin-top:18px}
.cardhead{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:22px}
.cardhead h3{margin:0}
dialog#keydlg,dialog#pwdlg,dialog#mkdlg,dialog#importdlg,dialog#tokdlg,dialog#tokrdlg,dialog#cfdlg,dialog#t2dlg{border:1px solid var(--border);border-radius:16px;background:var(--card);color:var(--text);padding:32px;width:min(480px,calc(100vw - 32px));max-height:min(760px,calc(100dvh - 32px));overflow-y:auto;overscroll-behavior:contain;scrollbar-width:thin;box-shadow:0 24px 64px rgba(0,0,0,.12)}
dialog#keydlg::backdrop,dialog#pwdlg::backdrop,dialog#mkdlg::backdrop,dialog#importdlg::backdrop,dialog#tokdlg::backdrop,dialog#tokrdlg::backdrop,dialog#cfdlg::backdrop,dialog#t2dlg::backdrop{background:rgba(0,0,0,.32);backdrop-filter:blur(3px);-webkit-backdrop-filter:blur(3px)}
dialog#keydlg h3,dialog#pwdlg h3,dialog#mkdlg h3,dialog#importdlg h3,dialog#tokdlg h3,dialog#tokrdlg h3,dialog#cfdlg h3,dialog#t2dlg h3{font-size:17px;margin:0 0 8px}
dialog#t2dlg{width:min(420px,calc(100vw - 32px))}
.dlgbtns{display:flex;justify-content:flex-end;gap:8px;margin-top:28px;position:sticky;bottom:-32px;background:var(--card);padding:16px 0 2px}
.warn{color:var(--danger);font-size:14px;line-height:1.6;margin:0 0 18px}.warn p{margin:0 0 8px}.warn p:first-child{font-weight:600}.warn p:last-child{margin-bottom:0}
.logerror{color:var(--danger);padding:24px 2px;text-align:center}
#pendingcard{border-color:color-mix(in srgb,var(--warn) 40%,var(--border));background:color-mix(in srgb,var(--warn) 4%,var(--card))}
#search{margin:0 0 8px;padding:10px 2px;background:transparent;border:0;border-bottom:1px solid var(--border);border-radius:0}
#search:focus{border-bottom-color:var(--text)}
.empty{color:var(--muted);font-size:14px;padding:52px 12px;text-align:center;line-height:1.8}
.tblwrap{overflow-x:auto;margin:0 -2px;padding:0 2px;scrollbar-width:thin}
table{width:100%;border-collapse:collapse;font-size:14px}
th{color:var(--muted);font-weight:550;font-size:11px;text-transform:uppercase;letter-spacing:.08em}
td,th{padding:16px 12px;border-bottom:1px solid var(--border);text-align:left;vertical-align:middle}
tbody tr:not(.tokrow):hover{background:var(--hover)}
th:last-child,tbody tr:not(.tokrow)>td:last-child{text-align:right;white-space:nowrap}
th[data-sort]{cursor:pointer}.sorthead{background:none;border:0;color:inherit;font:inherit;letter-spacing:inherit;text-transform:inherit;padding:0;min-height:40px;cursor:pointer}.sorthead:hover{color:var(--accent)}th[data-sort]:hover{color:var(--accent)}
td.mono,code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;letter-spacing:-.02em;word-break:break-all}
th:nth-child(1),tbody tr:not(.tokrow):not(.mobstrip)>td:nth-child(1){min-width:170px;white-space:nowrap;word-break:normal}
th:nth-child(2),tbody tr:not(.tokrow):not(.mobstrip)>td:nth-child(2){min-width:52px;white-space:nowrap;word-break:normal}
tbody tr:not(.tokrow):not(.mobstrip)>td:nth-child(3){min-width:150px;word-break:break-all;overflow-wrap:anywhere}
th:nth-child(5),tbody tr:not(.tokrow):not(.mobstrip)>td:nth-child(5){white-space:nowrap}
@media(max-width:900px){td,th{padding:14px 8px}thead th:nth-child(4),tbody tr:not(.tokrow):not(.mobstrip)>td:nth-child(4){display:none}}
@media(min-width:901px){th:nth-child(1),tbody tr:not(.tokrow):not(.mobstrip)>td:nth-child(1){min-width:0;max-width:260px;overflow:hidden;text-overflow:ellipsis}tbody tr:not(.tokrow):not(.mobstrip)>td:nth-child(3){min-width:0}}
td .ops,.item .ops{display:inline-flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}
.tokrow td{background:var(--subtle);padding:20px 22px}
.item{display:flex;justify-content:space-between;align-items:center;gap:14px;padding:12px 2px;border-bottom:1px solid var(--border);font-size:14px}
.item>span:first-child{flex:1;min-width:0}
.item small{color:var(--muted);line-height:1.65}
.item .ops{flex:none;flex-wrap:nowrap}
.item .st-ok,.item .st-no{display:inline-block;font-size:11px;line-height:1.6;padding:1px 8px;border:1px solid var(--border);border-radius:999px;vertical-align:1px;white-space:nowrap}
.item .st-ok{color:var(--ok);border-color:color-mix(in srgb,var(--ok) 35%,transparent)}
.item .st-no{color:var(--muted)}
.item .st-warn{display:inline-block;font-size:11px;line-height:1.6;padding:1px 8px;border:1px solid color-mix(in srgb,var(--warn) 45%,transparent);border-radius:999px;color:var(--warn);vertical-align:1px;white-space:nowrap}.expbadge{display:inline-block;font-size:11px;line-height:1.6;padding:1px 8px;border-radius:999px;vertical-align:1px;white-space:nowrap;border:1px solid transparent}.expbadge.bad{color:var(--danger);border-color:color-mix(in srgb,var(--danger) 45%,transparent);background:var(--danger-bg)}.expbadge.warn{color:var(--warn);border-color:color-mix(in srgb,var(--warn) 45%,transparent)}.expbadge.soon{color:var(--warn);border-color:var(--warn);background:color-mix(in srgb,var(--warn) 18%,var(--card))}.mobmeta .expbadge{margin-left:4px}
.pill{display:inline-block;font-size:11px;line-height:1.6;padding:1px 8px;border:1px solid var(--border);border-radius:999px;color:var(--muted);margin-top:3px}
.row{display:flex;gap:10px;align-items:center;margin-top:10px;flex-wrap:wrap}
.row input{flex:1 1 200px;min-width:0;margin:0}
.row select{flex:0 0 auto;width:auto;min-width:132px;max-width:200px;margin:0}
.row button{flex:none;white-space:nowrap}
.adv{margin-top:12px;font-size:13px;color:var(--muted)}
.adv summary{cursor:pointer;padding:4px 0;user-select:none}
.adv input{display:block;width:auto;max-width:520px;margin:8px 0 0}
.auditf{margin:0 0 8px}
.auditf input{flex:1 1 180px}
.auditf input[type=date]{flex:0 1 150px;width:auto}
.toggle{display:flex;gap:10px;align-items:flex-start;font-size:13px;color:var(--muted);cursor:pointer;margin-top:18px}
.toggle input{width:auto;margin-top:3px;flex:none;accent-color:var(--text)}
.tokrplain{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:14px;line-height:1.5;word-break:break-all;background:var(--bg);border:1px solid var(--border);border-radius:10px;padding:12px 14px;margin:10px 0}.tokrhead{display:flex;align-items:center;justify-content:space-between;gap:10px;margin-top:6px}.tokrhead b{font-size:14px}.example{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:16px 18px;margin-top:16px}
.example pre{margin:8px 0;overflow-x:auto;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;line-height:1.65;white-space:pre-wrap;word-break:break-all}
.example .exhead{display:flex;justify-content:space-between;align-items:center;font-size:12px;color:var(--muted);margin-top:14px}
.example .exhead:first-child{margin-top:0}
.loghead{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px}
#alist{font-size:13px;color:var(--muted)}
#alist>div{padding:11px 2px;border-bottom:1px solid var(--border);word-break:break-all}
#alist>.logitem{display:grid;grid-template-columns:170px 120px minmax(0,1fr);gap:12px;align-items:start;word-break:normal}
#alist .logtime,#alist .logactor{color:var(--muted);font-size:12px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
#alist .logbody{color:var(--muted);word-break:break-word;line-height:1.55}
#alist .logbody b{color:var(--text);font-weight:600;margin-right:6px}
#login{max-width:400px;margin:13vh auto 0;background:var(--card);border:1px solid var(--border);padding:40px;border-radius:16px}
#login .mainbtn{width:100%;padding:11px;margin-top:24px}
.mkrow{display:flex;gap:8px;align-items:center;margin:6px 0}.mkrow input{flex:1;min-width:0;margin:0}.mkrow label.mkpick{flex:none;cursor:pointer;border:1px solid var(--border);border-radius:999px;padding:8px 14px;font-size:13px;font-weight:550;color:var(--muted);white-space:nowrap;transition:border-color .15s,color .15s}.mkrow label.mkpick:hover{border-color:var(--muted);color:var(--text)}#smkfile{display:none}
#lerr{color:var(--danger);font-size:13px;min-height:20px;margin:12px 0 0}
#toast{position:fixed;inset:auto;left:50%;bottom:28px;margin:0;border:0;transform:translateX(-50%) translateY(12px);background:var(--text);color:var(--bg);padding:9px 16px;border-radius:999px;font-size:13px;opacity:0;pointer-events:none;transition:opacity .2s,transform .2s;z-index:2147483647;max-width:calc(100vw - 32px);text-align:center;box-shadow:0 12px 32px rgba(0,0,0,.14)}
#toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
@media(max-width:900px){.auditf input[type=date]{flex:1 1 130px}
.tblwrap{overflow:hidden}table{min-width:0;table-layout:fixed;width:100%}thead{display:none}tbody tr:not(.tokrow){display:block;border:1px solid var(--border);border-radius:10px;padding:2px 12px;margin-bottom:8px;background:var(--card)}tbody tr:not(.tokrow)>td{display:grid;grid-template-columns:64px minmax(0,1fr);gap:8px;align-items:center;padding:5px 0;border-bottom:1px solid var(--border);text-align:left;word-break:break-word;font-size:13.5px;line-height:1.45}tbody tr:not(.tokrow)>td::before{content:attr(data-label);color:var(--muted);font-size:11px;font-weight:550;text-transform:uppercase;letter-spacing:.06em}tbody tr:not(.tokrow)>td:last-child{display:block;border-bottom:0;padding:7px 0}tbody tr:not(.tokrow)>td:last-child::before{content:none}td .ops{display:flex;justify-content:flex-start;flex-wrap:wrap;gap:6px}td .ops button{min-height:36px;padding:6px 11px;font-size:12.5px}
tbody tr.tokrow{display:block;border:1px solid var(--border);border-radius:10px;margin:-2px 0 8px;overflow:hidden}.tokrow td{display:block;padding:10px 12px}.empty{padding:16px 8px;font-size:13px}.item{align-items:stretch;flex-direction:column;gap:8px;flex-wrap:wrap}.item .ops{width:100%;margin-left:0;justify-content:flex-end;flex-wrap:wrap}.item .ops button{min-height:40px}.row{align-items:stretch}.row input{min-width:0}.row select{flex:1 1 140px;max-width:none}.adv input{width:100%;max-width:none}.row button{padding-inline:14px;min-height:42px}#alist>.logitem{grid-template-columns:1fr;gap:2px}#alist .logtime,#alist .logactor{display:inline;margin-right:8px}#alist .logbody{grid-column:1}
tbody tr:not(.tokrow):not(.mobstrip){display:none!important}
.mobstrip{display:block;max-width:100%;box-sizing:border-box;border:1px solid var(--border);border-radius:10px;margin-bottom:8px;background:var(--card);padding:0}
.mobstrip>td{display:flex!important;flex-direction:row!important;flex-wrap:nowrap!important;align-items:center;gap:8px;padding:8px 10px!important;border-bottom:0!important;min-width:0;max-width:100%;box-sizing:border-box;overflow:hidden}
.mobmain{flex:1;min-width:0;min-height:44px;display:block;text-align:left;background:none;border:0;padding:6px 0;color:inherit;cursor:pointer;font:inherit;-webkit-tap-highlight-color:transparent;-webkit-touch-callout:none;user-select:none;-webkit-user-select:none}.mobmain *,.mobgen *{-webkit-touch-callout:none;user-select:none;-webkit-user-select:none}
.mobname{display:block;font-weight:600;font-size:14px;line-height:1.35;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.mobmeta{display:block;color:var(--muted);font-size:11.5px;line-height:1.4;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;margin-top:1px}
.mobfp{display:block;color:var(--muted);font-size:11px;font-family:ui-monospace,monospace;margin-top:1px}
.mobgen{flex:none;min-height:44px;padding:6px 10px;font-size:12.5px;-webkit-tap-highlight-color:transparent;-webkit-touch-callout:none;user-select:none;-webkit-user-select:none}

.tokrow .toktop{order:-1}.tokdetail{color:var(--muted);font-size:12.5px;line-height:1.5;margin:2px 0 8px;word-break:break-word}
.tokrow td{display:flex;flex-direction:column}
.tokfoot{margin-top:14px;padding-top:12px;border-top:1px solid var(--border);display:flex;gap:8px}
.tokfoot .danger{margin-left:auto}
}
@media(max-width:640px){header{padding:12px 16px}header .brand{font-size:17px}.iconbtn{padding:8px}main{padding:28px 14px 56px}.card{padding:20px 14px;border-radius:12px;margin-bottom:10px}.cardhead{margin-bottom:18px}dialog#keydlg,dialog#pwdlg,dialog#mkdlg,dialog#importdlg,dialog#tokdlg,dialog#tokrdlg,dialog#cfdlg,dialog#t2dlg{padding:26px 22px;border-radius:14px;max-height:calc(100dvh - 24px)}.dlgbtns{bottom:-26px;flex-wrap:wrap}.dlgbtns button{min-height:42px}#login{margin:9vh 16px 0;padding:32px 24px}input,select{font-size:16px}#search{font-size:16px}}.badge{position:absolute;top:2px;right:2px;min-width:16px;height:16px;padding:0 4px;border-radius:999px;background:var(--danger);color:#fff;font-size:10px;font-weight:700;line-height:16px;text-align:center;pointer-events:none}
.iconbtn{position:relative;min-width:40px;min-height:40px}
.eyewrap{display:flex;gap:8px;align-items:center}.eyewrap input{flex:1;min-width:0;margin:0}
#scount{color:var(--muted);font-size:12.5px;margin:2px 0 10px;min-height:18px}
.cfmsg{font-size:14px;line-height:1.65;margin:0 0 4px;word-break:break-word}
.cfmsg b{word-break:break-all}
.mobstrip{display:none}#sortbtn{margin:0 0 10px 8px;min-height:40px;padding:4px 10px;font-size:12.5px}
.mobmain,.mobgen,#sortbtn{touch-action:manipulation}
.mobmain:focus-visible,.mobgen:focus-visible,#sortbtn:focus-visible{outline:2px solid var(--accent,#2563eb);outline-offset:2px}.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px;vertical-align:1px}.dot.on{background:var(--ok)}.dot.off{background:var(--muted)}
/* density + hierarchy pass */
header{padding-block:10px}
.brandrow{display:flex;align-items:center;gap:12px}
.pendjump{background:color-mix(in srgb,var(--warn) 10%,var(--card));color:var(--warn);border-color:color-mix(in srgb,var(--warn) 40%,transparent);padding:5px 12px;white-space:nowrap}
.pendjump:hover{background:color-mix(in srgb,var(--warn) 18%,var(--card));border-color:var(--warn)}
#updbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:10px 16px 0;padding:8px 12px;border:1px solid var(--warn);border-radius:10px;background:color-mix(in srgb,var(--warn) 10%,var(--card));color:var(--warn);font-size:13px}
#updbar .updmsg{flex:1 1 auto;min-width:0}
#updbar .updops{display:flex;gap:6px;flex:none}
.iconbtn{align-items:center;gap:6px}.ibt{font-size:13px;font-weight:500;white-space:nowrap}
main{padding-top:28px}
.card{padding:22px 24px}
.cardhead{margin-bottom:12px}
.toolbar{display:flex;align-items:center;gap:14px;margin-bottom:6px}
.toolbar #search{flex:1;min-width:0;margin:0}
.toolbar #scount{margin:0;min-height:0;white-space:nowrap}
.toolbar #sortbtn{margin:0;white-space:nowrap}
#sortth[aria-sort=descending] .sorthead::after{content:" \2193"}
.pill{margin-top:0}
.pillwarn{color:var(--warn);border-color:color-mix(in srgb,var(--warn) 45%,transparent);font-family:inherit;letter-spacing:0}
.tstate{white-space:nowrap}
.tid{color:var(--muted);font-size:12.5px}
.facts{display:flex;flex-wrap:wrap;gap:2px 20px;margin-top:4px;font-size:13px;line-height:1.6}
.fact{min-width:0;overflow-wrap:anywhere}.fact.wide{flex-basis:100%}
.fk{color:var(--muted);margin-right:3px}
.fact code{font-size:12.5px}
.fact.bad{color:var(--danger)}
.item:last-of-type{border-bottom:0}
.subblock{border:1px solid var(--border);border-radius:12px;padding:4px 12px 8px;margin:0 0 10px}.subhead{display:flex;align-items:center;gap:8px;min-height:48px;flex-wrap:wrap}.subhead .submeta{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis}.subhead .subname{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.subhead .submeta{color:var(--muted);font-size:12.5px;white-space:nowrap}.subhead .subeditbtn{margin-left:auto;flex:none;min-height:44px;padding:8px 16px}.subbody{display:none;padding:4px 2px 2px}.subblock.open .subbody{display:block}.subblock.open .subeditbtn .subeditarr{transform:rotate(180deg)}.subeditarr{display:inline-block;transition:transform .15s}.subdanger{margin-top:10px;padding-top:10px;border-top:1px solid var(--border)}.subdanger .danger{border:1px solid var(--danger);background:transparent;color:var(--danger);border-radius:8px;padding:8px 14px;min-height:44px}.applyrow{display:flex;align-items:center;gap:8px;padding:7px 2px;border-top:1px solid var(--border);min-height:44px}.applyrow .applyinfo{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:13px}.applyrow .danger{flex:none;border:1px solid var(--danger);background:transparent;color:var(--danger);border-radius:8px;padding:6px 12px;min-height:44px}.aklabel{display:block;font-size:12.5px;color:var(--muted);margin:8px 0 3px}.applyform .ak-days{max-width:160px}.issuebtn{width:100%;margin-top:10px;min-height:44px}.newsubbody{display:none}.createSub.open .newsubbody{display:block}.newsubtoggle{width:100%;text-align:left;min-height:44px}
.subblock>.item{border-bottom:0;padding-bottom:4px}
.subblock .applyhead{font-size:13px;font-weight:600;color:var(--muted);margin:8px 0 2px}
.subblock .applylist{margin-left:0}
.applyform{display:flex;flex-wrap:wrap;gap:8px;margin:4px 0 8px}.applyform input{flex:1 1 160px;min-width:0}.applyform .ak-days{flex:0 1 130px}

#applyresult:empty{display:none}
#applyresult{border:1px solid var(--border);border-radius:12px;padding:12px 16px;margin:0 0 14px}
.createSub{border-top:1px solid var(--border);margin-top:14px;padding-top:8px}
.createSub .dlgbtns{position:static}
.toktop{display:flex;align-items:center;justify-content:space-between;gap:12px}
.toktop .tokdetail{color:var(--muted);font-size:13px;min-width:0;margin:0;overflow-wrap:anywhere}
.genbtn{flex:none}
.tokrow .empty{padding:20px 12px}
.tokfoot{display:flex;gap:8px;margin-top:12px;padding-top:10px;border-top:1px solid var(--border)}
.tokfoot{align-items:center;flex-wrap:wrap}.tokfoot .toggle{margin:0}.tokfoot .toggle input{margin:3px 0 0}
.tokfoot .danger{margin-left:auto}
.mobgen{background:transparent;color:var(--text);border-color:var(--border)}
.mobgen:hover{background:var(--subtle);border-color:var(--muted)}
@media(min-width:901px){td,th{padding:9px 12px}th{padding-block:4px}.toolbar #sortbtn{display:none}.tokfoot .ghost{display:none}td .ops{flex-wrap:nowrap}.tokrow td{padding:16px 20px}}
@media(max-width:900px){.ibt{display:none}.mobstrip>td{padding:6px 0!important}.toktop{order:-1}}
@media(max-width:640px){header{padding:8px 12px;gap:6px}header .actions{gap:0}main{padding-top:16px}.card{padding:16px 14px}.iconbtn{min-width:36px;padding:8px}.pendjump{padding:4px 9px;font-size:12px}#logoutbtn{padding:6px 10px!important;white-space:nowrap}.pendjump .pl{display:none}.pendjump{min-width:28px;text-align:center}.toolbar{flex-wrap:wrap;gap:0 8px;justify-content:space-between}.toolbar #search{flex:1 0 100%}.tokfoot .toggle{flex:1 0 100%}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{transition:none!important}}
</style></head>
<body><div id="login">
<h2>Okey</h2><p class="sub" id="authsub"></p>
<div id="setupform" style="display:none">
<label class="fl" for="su" data-i="username"></label><input id="su" autocomplete="username">
<label class="fl" for="sp" data-i="password"></label><input id="sp" type="password" placeholder="••••••••" autocomplete="new-password">
<label class="fl" for="sp2" data-i="confirmpw"></label><input id="sp2" type="password" placeholder="••••••••" autocomplete="new-password" onkeydown="if(event.key=='Enter')setup()">
<label class="fl" for="smk" data-i="mkold"></label><div class="mkrow"><input id="smk" type="password" placeholder="64 hex" autocomplete="off" oninput="mkPaste()" onkeydown="if(event.key=='Enter')setup()"><label class="mkpick" for="smkfile" data-i="mkfile"></label><input id="smkfile" type="file" accept=".key,.txt,application/octet-stream" onchange="mkPick()"></div>
<button id="setupbtn" class="mainbtn" onclick="setup()" data-i="createadmin"></button></div>
<div id="loginform" style="display:none">
<label class="fl" for="u" data-i="username"></label><input id="u" autocomplete="username">
<label class="fl" for="p" data-i="password"></label><input id="p" type="password" placeholder="••••••••" autocomplete="current-password" onkeydown="if(event.key=='Enter')login()">
<button id="loginbtn" class="mainbtn" onclick="login()" data-i="login"></button></div>
<p id="lerr" role="alert" aria-live="assertive"></p><button id="retrybtn" class="mainbtn" style="display:none" onclick="retryShow()" data-i="retry"></button></div>
<div id="app" style="display:none"><header><span class="brandrow"><span class="brand">Okey</span><button type="button" id="pendbadge" class="pendjump" style="display:none" onclick="showMain();scrollTo({top:0})"></button></span>
<span class="actions">
<button class="iconbtn" id="usersbtn" onclick="openUsers(this)" title="" aria-label="分账号" style="display:none">
<svg aria-hidden="true" focusable="false" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg><span class="ibt" data-i="subaccounts"></span></button>
<button class="iconbtn" id="logbtn" onclick="showLog()" title="" aria-label="审计日志">
<svg aria-hidden="true" focusable="false" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg><span class="ibt" data-i="audit"></span></button>
<button class="iconbtn" id="exportbtn" onclick="exportBackup()" title="" aria-label="导出备份">
<svg aria-hidden="true" focusable="false" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg><span class="ibt" data-i="export"></span></button>
<button class="iconbtn" id="importbtn" onclick="openImport()" title="" aria-label="导入备份" style="display:none">
<svg aria-hidden="true" focusable="false" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg><span class="ibt" data-i="import"></span></button>
<button class="iconbtn" id="pwbtn" onclick="changePw()" title="" aria-label="改密码">
<svg aria-hidden="true" focusable="false" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg><span class="ibt" data-i="changepw"></span></button>
<button class="secondary" id="logoutbtn" onclick="logout()" title="" data-i="logout" style="min-height:34px;padding:6px 12px"></button>
</span></header>
<div id="updbar" style="display:none"><span id="updmsg" class="updmsg"></span><span class="updops"><button type="button" class="ghost" onclick="laterUpdate()" data-i="updLater"></button><button type="button" class="ghost" onclick="dismissUpdate()" data-i="updClose"></button></span></div>
<main>
<div id="mainview">
<section class="card" id="pendingcard" style="display:none"><div class="cardhead"><h3 data-i="pendinglist"></h3><span id="pendcount" class="pill"></span></div><div id="plist"></div></section>
<section class="card"><div class="cardhead"><h3 data-i="secrets"></h3>
<span class="ops"><button id="purgeexp" class="ghost" onclick="purgeStale(this)" data-i="purgeExpired" style="display:none"></button>
<button id="addbtn" onclick="openAdd()" data-i="addkey"></button></span></div>
<div class="toolbar"><label class="sr-only" for="search" data-i="search"></label>
<input id="search" oninput="renderSecrets()" placeholder="">
<div id="scount" role="status"></div><button id="sortbtn" type="button" class="ghost" data-i="sortRecent"></button></div>
<div class="tblwrap"><table><thead><tr><th scope="col" data-i="key"></th><th scope="col" data-i="tokstate"></th><th scope="col" data-i="domains"></th><th scope="col" data-i="inject"></th><th scope="col" id="sortth" aria-sort="descending"><button type="button" id="sortheadbtn" class="sorthead" data-sort="1" data-i="lastused" data-ph="sortToggle"></button></th><th scope="col"><span class="sr-only" data-i="ops"></span></th></tr></thead>
<tbody id="slist"></tbody></table></div>
<div id="sempty" class="empty" style="display:none"></div>
</section>
</div>
<div id="logview" style="display:none">
<section class="card"><div class="loghead"><h3 data-i="audit" style="margin:0"></h3><span class="ops"><button class="ghost" onclick="verifyAudit()" data-i="verifyBtn"></button><button class="ghost" onclick="exportAudit()" data-i="exportlog"></button><button class="ghost" onclick="showMain()" data-i="back"></button></span></div>
<div class="row auditf"><label class="sr-only" for="af_actor" data-i="filterActor"></label><input id="af_actor" data-ph="filterActor" aria-label="操作人"><label class="sr-only" for="af_action" data-i="filterAction"></label><input id="af_action" data-ph="filterAction" aria-label="动作"><label class="sr-only" for="af_from" data-i="filterFrom"></label><input id="af_from" type="date" data-ph="filterFrom" aria-label="开始日期"><label class="sr-only" for="af_to" data-i="filterTo"></label><input id="af_to" type="date" data-ph="filterTo" aria-label="结束日期"><button class="secondary" onclick="loadAudit(1)" data-i="filterBtn"></button><button class="ghost" onclick="resetAuditFilter()" data-i="filterReset"></button></div>
<div id="auditstatus" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></div><div id="alist" aria-busy="false"></div><div class="loghead" style="margin:16px 0 0"><button class="ghost" id="aprev" onclick="loadAudit(auditPage-1)" data-i="prevpage"></button><span id="apageinfo"></span><button class="ghost" id="anext" onclick="loadAudit(auditPage+1)" data-i="nextpage"></button></div></section>
</div>
<div id="usersview" style="display:none">
<section class="card"><div class="loghead"><h3 data-i="subaccounts" style="margin:0"></h3><span class="ops"><button class="ghost" onclick="showMain()" data-i="back"></button></span></div>
<div id="ulist"></div>
<div id="applyresult"></div>
<div class="createSub" id="createsubbox">
<button type="button" class="ghost newsubtoggle" onclick="toggleNewSub(this)"><span data-i="newsubtoggle"></span></button>
<div class="newsubbody">
<label class="fl" for="newu" data-i="username"></label><input id="newu" autocomplete="off">
<label class="fl" for="newp" data-i="password"></label><input id="newp" type="password" autocomplete="new-password" onkeydown="if(event.key=='Enter')addUser()">
<div class="dlgbtns"><button id="usersave" class="primary" onclick="addUser()" data-i="createsub"></button></div>
</div>
</div>
</section>
</div>
</main></div>
<dialog id="keydlg" aria-labelledby="dlgtitle">
<h3 id="dlgtitle"></h3>
<label class="fl" for="skey" data-i="key"></label><input id="skey" placeholder="OPENROUTER_KEY" oninput="syncEdit()">
<label class="fl" for="sval" data-i="value"></label><div class="eyewrap"><input id="sval" type="password" placeholder="sk-..." autocomplete="off"><button type="button" class="ghost eyebtn" id="svaleye" onclick="toggleValVis(this)" aria-label="显示值">显示</button></div>
<label class="fl" for="sdom" data-i="domains"></label><input id="sdom" placeholder="api.openrouter.ai">
<label class="fl" for="sinj" data-i="inject"></label>
<select id="sinj" onchange="syncInjName()"><option value="bearer" selected>Bearer</option><option value="header">Header</option><option value="query">Query</option></select>
<label class="fl" for="sinjname" data-i="injectname"></label><input id="sinjname" value="Authorization" placeholder="Authorization / X-API-Key / api_key">
<div class="dlgbtns"><button class="ghost" onclick="closeDlg()" data-i="cancel"></button>
<button id="keysave" onclick="addSecret()" data-i="save"></button></div>
</dialog>
<dialog id="tokdlg" aria-labelledby="tokdlg-title">
<h3 id="tokdlg-title" data-i="editToken"></h3>
<label class="fl" for="te_name" data-i="purpose"></label><input id="te_name" onkeydown="if(event.key=='Enter')saveTok()">
<label class="fl" for="te_exp" data-i="expires"></label>
<select id="te_exp"><option value="keep" data-i="keepExpiry"></option><option value="never" data-i="expNever"></option><option value="7" data-i="exp7"></option><option value="30" data-i="exp30"></option><option value="90" data-i="exp90"></option></select>
<label class="fl" for="te_meth" data-i="methodsLabel"></label><input id="te_meth" data-ph="methodsPh">
<label class="fl" for="te_path" data-i="pathsLabel"></label><input id="te_path" data-ph="pathsPh">
<div class="dlgbtns"><button class="ghost" onclick="document.getElementById('tokdlg').close()" data-i="cancel"></button>
<button id="te_save" onclick="tokDlgSave()" data-i="save"></button></div>
</dialog>
<dialog id="tokrdlg" aria-labelledby="tokrdlg-title">
<h3 id="tokrdlg-title" data-i="tokengot"></h3>
<div id="tokrbody"></div>
<div class="dlgbtns"><button id="tokrclose" class="ghost" onclick="document.getElementById('tokrdlg').close()" data-i="cancel"></button></div>
</dialog>
<dialog id="pwdlg" aria-labelledby="pwdlg-title">
<h3 id="pwdlg-title" data-i="changepw"></h3>
<label class="fl" for="pwold" data-i="oldpw"></label><input id="pwold" type="password" autocomplete="current-password">
<label class="fl" for="pwnew" data-i="newpw"></label><input id="pwnew" type="password" autocomplete="new-password" onkeydown="if(event.key=='Enter')submitPw()">
<div id="pwdlg2fa" style="display:none;margin-top:10px"><button type="button" class="ghost" id="pwdlg2fabtn" onclick="openTotpFromPw()" data-i="totpTitle"></button></div>
<div class="dlgbtns"><button class="ghost" onclick="document.getElementById('pwdlg').close()" data-i="cancel"></button>
<button id="pwsave" onclick="submitPw()" data-i="save"></button></div>
</dialog>
<dialog id="importdlg" aria-labelledby="import-title">
<h3 id="import-title" data-i="import"></h3>
<div class="warn"><p data-i="importwarn1"></p><p data-i="importwarn2"></p><p data-i="importwarn3"></p><p data-i="importwarn4"></p></div>
<label class="fl" for="importfile" data-i="backupfile"></label>
<input id="importfile" type="file" accept=".db,application/octet-stream">
<div class="dlgbtns"><button class="ghost" onclick="document.getElementById('importdlg').close()" data-i="cancel"></button>
<button id="importgo" onclick="submitImport()" data-i="importgo"></button></div>
</dialog>
<dialog id="mkdlg" aria-labelledby="mk-title">
<h3 id="mk-title" data-i="mktitle"></h3>
<div class="warn"><p data-i="mkwarn1"></p><p data-i="mkwarn2"></p><p data-i="mkwarn3"></p></div>
<pre id="mkval" style="word-break:break-all;white-space:pre-wrap;font-size:13px"></pre>
<div class="dlgbtns"><button class="ghost" id="mkcopy" onclick="copyText(this)" data-i="copy"></button>
<button onclick="closeMk()" data-i="mksaved"></button></div>
</dialog>
<dialog id="t2dlg" aria-labelledby="t2-title">
<h3 id="t2-title" data-i="totpTitle"></h3>
<div id="t2body"></div>
<p id="t2err" class="logerror" role="alert" style="display:none"></p>
<div class="dlgbtns"><button class="ghost" onclick="t2TryClose()" data-i="cancel"></button></div>
</dialog>
<dialog id="cfdlg" aria-labelledby="cf-title">
<h3 id="cf-title" data-i="confirmTitle"></h3>
<p class="cfmsg" id="cfmsg"></p>
<div class="dlgbtns"><button class="ghost" id="cfcancel" data-i="cancel"></button>
<button class="danger" id="cfok"></button></div>
</dialog>
<div id="toast" popover="manual" role="status" aria-live="polite" aria-atomic="true"></div>
<script>
let lang=(navigator.language||'').toLowerCase().startsWith('zh')?'zh':'en',secrets=[],needsSetup=false,authKnown=false,openTok=null,newTok={},autoFill=false,filledDom=null,role=null,auditPage=1,auditPages=1,deadOpen={};function isAdmin(){return role=='admin'}
const I={zh:{tokstate:'令牌状态',nactive:'{n} 个有效',nonetok:'无',pendjump:'待审批 {n}',updMsg:'有新版本 {v}（当前 {c}），建议在方便时更新。',updLater:'稍后',updClose:'关闭',cffetch:'开启后，不受限的主账号令牌可以直接取走密钥明文：',cffetchok:'允许取用',subtitle:'程序拿令牌调用，密钥不出软件',setupsub:'首次创建管理员',confirmpw:'确认密码',createadmin:'创建管理员',pwshort:'密码至少 8 位',pwmismatch:'两次密码不一致',needuser:'请填写用户名',username:'用户名',password:'密码',login:'登录',logout:'退出登录',changepw:'改密码',totpTitle:'两步验证',totpHint:'输入动态码或 10 位恢复码',totpVerify:'验证',totpBack:'返回登录',totpEnabledNote:'仅管理员登录需要第二步；子账号、申请凭据和令牌调用不受影响。',totpOn:'已启用',totpLeft:'剩余恢复码 {n} 个',totpPwPh:'当前密码',totpPwSetup:'当前密码（设置两步验证）',totpUnsaved:'恢复码尚未保存，确定关闭吗？关闭后将无法再次查看。',totpSavedOk:'我已保存',totpClose:'仍要关闭',totpRegen:'重生恢复码',totpDisable:'解绑两步验证',totpBegin:'开始绑定',totpManual:'扫码或手动输入密钥：',totpEnableBtn:'验证并启用',totpSaved:'恢复码（只显示一次，请保存）：',totpDownload:'下载',totpOff:'已解绑',export:'导出备份',secrets:'密钥',search:'搜索键名 / 令牌用途 / 申请人…',key:'键名',value:'值',domains:'允许域名',inject:'注入方式',injectname:'自定义注入字段名',backupfile:'备份文件',loading:'加载中…',auditloaded:'审计日志已加载',networkfail:'网络请求失败，请检查网络后重试',requestfail:'请求失败，请重试',startupfail:'无法加载 Okey，请检查网络后刷新页面',lastused:'最近使用',never:'从未',addsecret:'添加 / 更新',addkey:'添加 Key',edit:'编辑',cancel:'取消',editvalue:'留空不改',save:'保存',tokens:'令牌',gentoken:'生成令牌',noteph:'用途：申请来做什么',audit:'审计日志',back:'返回',revoke:'吊销',rename:'改名',applicant:'申请人',purpose:'用途',expires:'到期',expNever:'永不过期',exp7:'7 天',exp30:'30 天',exp90:'90 天',expired:'已过期',calls:'调用',created:'创建',restrictions:'限制',adv:'高级限制（可选）',methodsPh:'允许方法，如 POST 或 GET,POST（留空不限）',pathsPh:'允许路径前缀，如 /api/v1/chat/completions（逗号分隔，留空不限）',archived:'已吊销/已拒绝/已过期',filterActor:'操作人',filterAction:'动作',filterBtn:'筛选',filterReset:'重置',verifyBtn:'校验日志链',verifyOk:'审计日志链完整',verifyBad:'审计日志链断裂',del:'删除',newpw:'新密码（至少8位）',oldpw:'旧密码',nosecret:'还没有密钥，点「添加 Key」。',nomatch:'没有匹配的密钥',notoken:'还没有令牌',noaudit:'暂无日志',saved:'已保存',deleted:'已删除',revoked:'已吊销',tokengot:'令牌只显示一次，请复制',pwok:'密码已修改',confirmdel:'确定删除？',active:'有效',revokedst:'已吊销',allowfetch:'允许取用（默认关）',copy:'复制',copied:'已复制',copyfail:'复制失败，请长按选中文本手动复制',exportnote:'备份含元数据，按敏感文件保管。主密钥单独保管，恢复需两者齐全。',callcurl:'curl 调用',callpy:'Python 调用',subaccounts:'分账号',createsub:'创建分账号',nosub:'还没有分账号',subcreated:'分账号已创建',subdeleted:'分账号已删除，令牌已吊销',pendinglist:'待审批令牌',approve:'批准',reject:'拒绝',pending:'待审批',rejected:'已拒绝',approved:'已批准',fetchon:'允许取用',fetchoff:'不取用',pendingnote:'待审批，批准后才能调用',applied:'申请',exportlog:'导出日志',prevpage:'上一页',nextpage:'下一页',mktitle:'主密钥（只显示这一次）',mkwarn1:'这是解密备份用的主密钥，只显示这一次。',mkwarn2:'请单独保管，不要和备份放一起。丢了无法恢复备份，泄露等于所有密钥泄露。',mkwarn3:'恢复时把这串 64 位十六进制存为 secrets/master.key。',mksaved:'我已保存',mkold:'旧主密钥（选填，恢复备份用）',mkbad:'旧主密钥须为 64 位十六进制，或选 .key 文件',mkfile:'选 .key 文件',import:'导入备份',importwarn1:'导入会覆盖当前密钥、令牌和日志。',importwarn2:'备份里的已吊销令牌可能复活；创建者不是当前账号的令牌会被吊销。',importwarn3:'当前账号、密码、登录状态和两步验证（2FA）状态保留，备份里的账号与 2FA 不导入、不覆盖；恢复前会自动备份当前库。',importwarn4:'当前主密钥必须能解密备份，否则拒绝导入。',importgo:'导入恢复',importpick:'请选择备份文件',importok:'导入成功，正在刷新',importauditwarn:'导入成功，但审计日志写入失败，正在刷新',auditwarn:'审计日志写入失败',loadfail:'刷新失败，新令牌已显示在下方请先复制',tokoverwrite:'已有未复制的新令牌，生成新的会覆盖它，确定？',exportfail:'导出失败',logfail:'日志加载失败，请重试',refreshfail:'操作成功，但刷新失败，请手动刷新',retry:'重试',tokexpire:'登录已失效：新令牌未复制前请勿刷新页面，复制后重新登录',editToken:'编辑令牌',renew:'续期30天',daysLeft:'剩 {n} 天',expSoon:'{n}天后到期',okCalls:'成功',failCalls:'失败',purgeExpired:'清理失效令牌',keepExpiry:'不修改到期',deletedn:'已清理 {n} 条',filterFrom:'开始日期',filterTo:'结束日期',methodsLabel:'允许方法',pathsLabel:'允许路径',ops:'操作',showval:'显示',hideval:'隐藏',seccount:'共 {n} 个密钥',confirmTitle:'请确认',cfdelete:'确定要删除吗？此操作不可恢复。',cfrevoke:'确定要吊销这个令牌吗？吊销后立即失效。',cfrenew:'确认续期30天？新到期日 {new}（当前剩余 {left} 天）。',cfgen:'确认生成新令牌？用途：{name}；范围：{scope}。',cfedittok:'确认保存修改？用途：{name}；范围：{scope}。',cfsecret:'确认保存密钥？键名：{name}；允许域名：{dom}；注入：{inj}。',avail:'有可用令牌',noavail:'无可用令牌',pendn:'待审 {n}',tokcount:'共 {n} 个令牌',expand:'展开',collapse:'收起',mproject:'项目',sortRecent:'最近调用',sortABC:'ABC 顺序',tokno:'令牌 #{n}',applykey:'申请凭据',issueapply:'发放申请凭据',subedit:'编辑',subcollapse:'收起',newsubtoggle:'+ 新建分账号',applydayslabel:'有效期（天）',applyallowlabel:'允许申请的密钥',applyallowph:'密钥名，逗号分隔，留空=全部',applycount:'{n} 张申请凭据',cfTotpOff:'解绑将关闭两步验证，恢复码与动态码立即失效，此后仅密码即可登录。确定解绑吗？',cfTotpRegen:'重生将作废全部旧恢复码（已保存的旧码不可再用），并生成 10 个新恢复码。确定重生吗？',sortToggle:'点击切换排序',applyname:'凭据名（可选）',applyallow:'允许申请的密钥',applygot:'申请凭据只显示一次，请复制',applyrevoked:'申请凭据已吊销',noapply:'还没有申请凭据',applyloadfail:'申请凭据列表加载失败，请重试（不要重复发放）',cfrevokeapply:'撤销这把申请凭据？撤销后立即失效。',cfissueapply:'确认发放申请凭据？范围：可申请的密钥 {scope}；用途：仅提交令牌申请，不能直接调用密钥、不能批准；有效期 {days} 天。',applydays:'有效天数（默认 90）',applyScopeAll:'无限制（全部密钥）',totpRebind:'重新绑定（旧的在新码验证成功前保持有效）',cfapprove:'确认批准此令牌？批准后将按下方范围生效。',cfreject:'确认拒绝此令牌申请？拒绝后该令牌立即失效。',scopeUnlimited:'无范围限制（全域）',scopeMethodsNone:'方法无限制',scopePathsNone:'路径无限制',cfshorten:'缩短到期日？当前 {old} → 新 {new}（剩余 {oldDays} 天 → {newDays} 天），确定保存吗？',expNeverShort:'永不过期'},
en:{tokstate:'Tokens',nactive:'{n} active',nonetok:'None',pendjump:'{n} pending',updMsg:'Update {v} is available (current {c}).',updLater:'Later',updClose:'Dismiss',cffetch:'Unrestricted admin tokens will be able to read the plaintext of:',cffetchok:'Allow fetch',subtitle:'Apps call with tokens; secrets stay here',setupsub:'Create the admin account',confirmpw:'Confirm password',createadmin:'Create admin',pwshort:'Password must be at least 8 characters',pwmismatch:'Passwords do not match',needuser:'Enter a username',username:'Username',password:'Password',login:'Login',logout:'Log out',changepw:'Change password',totpTitle:'Two-step verification',totpHint:'Enter the 6-digit code or a 10-char recovery code',totpVerify:'Verify',totpBack:'Back to login',totpEnabledNote:'Only admin login needs a second step; sub-accounts, apply keys and token calls are unaffected.',totpOn:'Enabled',totpLeft:'{n} recovery codes left',totpPwPh:'Current password',totpPwSetup:'Current password (to set up 2FA)',totpUnsaved:'Recovery codes not saved yet. Close anyway? They cannot be shown again.',totpSavedOk:'I saved them',totpClose:'Close anyway',totpRegen:'Regenerate recovery codes',totpDisable:'Disable two-step verification',totpBegin:'Start enrollment',totpManual:'Scan or enter manually:',totpEnableBtn:'Verify & enable',totpSaved:'Recovery codes (shown once — save them):',totpDownload:'Download',totpOff:'Disabled',export:'Export backup',secrets:'Secrets',search:'Search keys, token purpose or applicant…',key:'Key',value:'Value',domains:'Allowed domains',inject:'Inject via',injectname:'Custom header/query name',backupfile:'Backup file',loading:'Loading…',auditloaded:'Audit log loaded',networkfail:'Network request failed. Check your connection and try again.',requestfail:'Request failed. Please try again.',startupfail:'Could not load Okey. Check your connection, then refresh the page.',lastused:'Last used',never:'Never',addsecret:'Add / update',addkey:'Add Key',edit:'Edit',cancel:'Cancel',editvalue:'Leave blank to keep',save:'Save',tokens:'Tokens',gentoken:'Generate token',noteph:'Purpose: what it is for',audit:'Audit log',back:'Back',revoke:'Revoke',rename:'Rename',applicant:'Applicant',purpose:'Purpose',expires:'Expires',expNever:'Never expires',exp7:'7 days',exp30:'30 days',exp90:'90 days',expired:'expired',calls:'Calls',created:'Created',restrictions:'Restrictions',adv:'Restrictions (optional)',methodsPh:'Methods, e.g. POST or GET,POST (blank = any)',pathsPh:'Path prefixes, e.g. /api/v1/chat/completions (comma separated, blank = any)',archived:'Revoked/Rejected/Expired',filterActor:'Actor',filterAction:'Action',filterBtn:'Filter',filterReset:'Reset',verifyBtn:'Verify chain',verifyOk:'Audit chain intact',verifyBad:'Audit chain broken',del:'Delete',newpw:'New password (8+)',oldpw:'Old password',nosecret:'No secrets yet. Click Add Key.',nomatch:'No matching secrets',notoken:'No tokens yet',noaudit:'No log entries',saved:'Saved',deleted:'Deleted',revoked:'Revoked',tokengot:'Shown once — copy it now',pwok:'Password changed',confirmdel:'Delete for sure?',active:'active',revokedst:'revoked',allowfetch:'Allow fetch (off by default)',copy:'Copy',copied:'Copied',copyfail:'Copy failed — press and hold to select the text manually',exportnote:'Backup contains metadata; treat as sensitive. Keep the master key separately; restore needs both.',callcurl:'curl',callpy:'Python',subaccounts:'Sub-accounts',createsub:'Create sub-account',nosub:'No sub-accounts yet',subcreated:'Sub-account created',subdeleted:'Sub-account deleted, tokens revoked',pendinglist:'Pending tokens',approve:'Approve',reject:'Reject',pending:'pending',rejected:'rejected',approved:'Approved',fetchon:'fetch on',fetchoff:'fetch off',pendingnote:'Pending approval — usable after admin approves',applied:'applied',exportlog:'Export log',prevpage:'Previous',nextpage:'Next',mktitle:'Master key (shown only once)',mkwarn1:'This master key decrypts your backups. It is shown only once.',mkwarn2:'Store it separately from the backup. Losing it makes backups unrecoverable; leaking it exposes every secret.',mkwarn3:'To restore, save this 64-char hex string as secrets/master.key.',mksaved:'I saved it',mkold:'Old master key (optional, for restore)',mkbad:'Old master key must be 64 hex chars, or pick a .key file',mkfile:'Pick .key file',import:'Import backup',importwarn1:'Importing overwrites current secrets, tokens and log.',importwarn2:'Revoked tokens in the backup may come back; tokens whose creator is not a current account are revoked.',importwarn3:'Current accounts, passwords, login session and 2FA state are kept. Backup accounts and 2FA are not imported or overwritten; the current database is auto-backed-up first.',importwarn4:'The current master key must decrypt the backup or the import is refused.',importgo:'Import & restore',importpick:'Choose a backup file',importok:'Imported, refreshing',importauditwarn:'Imported, but audit log write failed; refreshing',auditwarn:'Audit log write failed',loadfail:'Refresh failed — the new token is shown below, copy it first',tokoverwrite:'An uncopied new token is shown; generating another replaces it. Continue?',exportfail:'Export failed',logfail:'Could not load the log. Please retry.',refreshfail:'Done, but refresh failed. Please refresh manually.',retry:'Retry',tokexpire:'Session expired: copy the new token before refreshing, then log in again',editToken:'Edit token',renew:'Renew 30d',daysLeft:'{n}d left',expSoon:'expires in {n}d',okCalls:'OK',failCalls:'Failed',purgeExpired:'Purge stale tokens',keepExpiry:'Keep expiry',deletedn:'Removed {n}',filterFrom:'From date',filterTo:'To date',methodsLabel:'Allowed methods',pathsLabel:'Allowed paths',ops:'Actions',showval:'Show',hideval:'Hide',seccount:'{n} secret(s)',confirmTitle:'Please confirm',cfdelete:'Delete this? This cannot be undone.',cfrevoke:'Revoke this token? It stops working immediately.',cfrenew:'Extend by 30 days? New expiry {new} (currently {left} days left).',cfgen:'Create a new token? Purpose: {name}; scope: {scope}.',cfedittok:'Save these changes? Purpose: {name}; scope: {scope}.',cfsecret:'Save this secret? Key: {name}; allowed domains: {dom}; injection: {inj}.',avail:'Usable token(s)',noavail:'No usable token',pendn:'{n} pending',tokcount:'{n} token(s)',expand:'Expand',collapse:'Collapse',mproject:'Project',sortRecent:'Recently called',sortABC:'A-Z by name',tokno:'Token #{n}',applykey:'Apply key',issueapply:'Issue apply key',subedit:'Edit',subcollapse:'Collapse',newsubtoggle:'+ New sub-account',applydayslabel:'Valid for (days)',applyallowlabel:'Secrets it may request',applyallowph:'Names, comma-separated, empty = all',applycount:'{n} apply keys',cfTotpOff:'Unbinding turns off two-factor authentication: recovery codes and authenticator codes stop working and only the password will be needed. Unbind?',cfTotpRegen:'Regenerating invalidates ALL old recovery codes (saved copies stop working) and issues 10 new ones. Regenerate?',sortToggle:'Click to toggle sorting',applyname:'Key name (optional)',applyallow:'Allowed secrets (comma separated, blank = any)',applygot:'Shown once — copy it now',applyrevoked:'Apply key revoked',noapply:'No apply keys yet',applyloadfail:'Could not load apply keys. Retry - do not issue duplicates.',cfrevokeapply:'Revoke this apply key? It stops working immediately.',cfissueapply:'Issue this apply key? Scope: secrets that may be applied for: {scope}; use: submit token applications only — cannot call secrets directly or approve; valid {days} days.',applydays:'Valid days (default 90)',applyScopeAll:'unlimited (all secrets)',totpRebind:'Re-bind (old stays valid until the new code verifies)',cfapprove:'Approve this token? It takes effect with the scope shown below.',cfreject:'Reject this token application? It stops working immediately.',scopeUnlimited:'No scope limit (all)',scopeMethodsNone:'Any method',scopePathsNone:'Any path',cfshorten:'Shorten expiry? Current {old} -> new {new} ({oldDays}d left -> {newDays}d), save anyway?',expNeverShort:'Never expires'}};
const ERROR_ZH={
  'allow_fetch must be boolean':'取用开关设置无效','audit unavailable':'审计日志暂不可用','fetch disabled for restricted token':'受限令牌禁止明文取用','token expired':'令牌已过期','method not allowed for this token':'该令牌不允许这个请求方法','path not allowed for this token':'该令牌不允许这个请求路径','token must be revoked first':'只能彻底删除已吊销、已拒绝或已过期的令牌','backup file required':'请选择备份文件','backup file is corrupt':'备份文件已损坏','backup has no admin account':'备份中没有管理员账号','backup signature invalid':'备份签名无效','unsigned backup refused; re-export with the current version':'拒绝无签名备份，请用当前版本重新导出','invalid backup file':'备份文件无效','master key cannot decrypt this backup':'当前主密钥无法解密此备份','invalid allowed_domains':'允许域名格式无效','wildcard too broad':'通配域名范围过宽','invalid inject_name':'注入字段名无效','inject_name not allowed':'注入字段名不允许','body too large':'请求内容超过大小限制','cannot create pre-import snapshot':'无法创建导入前快照','cannot store master key':'无法保存主密钥','creator no longer exists':'令牌创建者已不存在','dns failed':'域名解析失败','domain not allowed':'域名不在允许列表中','fetch disabled for sub-account tokens':'分账号令牌禁止明文取用','fetch disabled for this project':'此项目未启用明文取用','fetch disabled for this secret':'此密钥未启用明文取用','forbidden':'无权限执行此操作','https url required':'仅允许 HTTPS 地址','import failed, current data restored':'导入失败，已恢复原数据','import in progress':'备份导入进行中','invalid body':'请求数据格式无效','invalid credentials':'用户名或密码错误','invalid headers':'请求头无效','invalid inject_name configured for this secret':'此密钥的注入字段配置无效','invalid inject_type':'注入方式无效','invalid key name':'密钥名无效','invalid master key':'主密钥格式无效','invalid method':'请求方法不允许','invalid page':'页码无效','invalid password':'密码格式无效','invalid request':'请求无效','invalid secret':'密钥无效','invalid token':'令牌无效','invalid url':'URL 无效','invalid username':'用户名无效','invalid username or password':'用户名或密码无效','key and value required':'请填写密钥名和值','maintenance in progress':'系统维护中，请稍后重试','master key does not decrypt existing secrets':'主密钥无法解密现有密钥','master key file and pasted key differ':'文件与输入的主密钥不一致','not found':'内容不存在','not pending':'该令牌不在待审批状态','other requests still in progress, try again':'仍有请求进行中，请稍后重试','password too long':'密码过长','password too short':'密码至少 8 位','passwords do not match':'两次密码不一致','port not allowed':'端口不允许','private target denied':'不允许访问私有网络目标','secret not allowed for this token':'此令牌未获准访问该密钥','secret not found':'密钥不存在','secret value too long':'密钥值过长（上限 16KB）','setup already completed':'已完成初始化设置','shortening expiry requires confirmation':'缩短到期日需要确认','too many attempts':'操作过于频繁，请稍后重试','too many concurrent proxy requests':'代理请求过多，请稍后重试','too many concurrent requests for this token':'此令牌请求过多，请稍后重试','too many token requests':'令牌创建过于频繁，请稍后重试','unauthorized':'登录已失效，请重新登录','upstream error':'上游服务请求失败','upstream response timeout':'上游响应超时','username already exists':'用户名已存在','wrong old password':'旧密码错误','invalid apply key':'申请凭据无效','allowed_methods and allowed_paths are required':'申请必须填写允许方法与允许路径','secret not in apply allowlist':'该密钥不在申请凭据白名单内','unknown secret in allowed_secrets':'白名单里有不存在的密钥名','invalid code':'验证码错误','setup not started':'尚未开始绑定','2fa not enabled':'两步验证未启用'
};
function errorText(e){const s=String(e??'');if(lang==='zh'&&ERROR_ZH[s])return ERROR_ZH[s];if(/failed to fetch|network|connection/i.test(s))return I[lang].networkfail;if(/^\d{3}$/.test(s))return I[lang].requestfail+' (HTTP '+s+')';if(lang==='zh'){let _safe=s&&s.length<=120&&!/^\d+$/.test(s);return _safe?(I[lang].requestfail+': '+s):I[lang].requestfail}return s||I[lang].requestfail}
const AUDIT_ACTIONS={
zh:{admin_create:'创建管理员',audit_export:'导出审计日志',backup_export:'导出备份',backup_import:'导入备份',backup_import_start:'开始导入备份',fetch:'取用密钥',fetch_denied:'密钥取用被拒绝',login:'登录成功',login_failed:'登录失败',logout:'退出登录',master_key_imported:'导入主密钥',master_key_shown:'显示主密钥',password_change:'修改密码',password_change_failed:'密码修改失败',proxy:'代理请求',proxy_denied:'代理请求被拒绝',secret_delete:'删除密钥',secret_update:'更新密钥',secret_upsert:'添加或更新密钥',subaccount_create:'创建分账号',subaccount_delete:'删除分账号',token_approve:'批准令牌',token_create:'创建令牌',token_rename:'改令牌名',token_update:'编辑令牌',token_delete:'删除令牌',token_delete_bulk:'批量清理令牌',token_reject:'拒绝令牌',token_revoke:'吊销令牌',apply_key_create:'发放申请凭据',apply_key_revoke:'吊销申请凭据',totp_setup_begin:'开始绑定两步验证',totp_enabled:'启用两步验证',totp_disabled:'解绑两步验证',totp_recovery_regenerated:'重生恢复码',totp_disable_failed:'两步验证解绑/重生失败',login_2fa_failed:'两步验证登录失败',login_2fa_totp:'两步验证登录（动态码）',login_2fa_recovery:'两步验证登录（恢复码）',token_pending_expired:'待审批令牌已过期失效'},
en:{admin_create:'Admin account created',audit_export:'Audit log exported',backup_export:'Backup exported',backup_import:'Backup imported',backup_import_start:'Backup import started',fetch:'Secret fetched',fetch_denied:'Secret fetch denied',login:'Logged in',login_failed:'Login failed',logout:'Logged out',master_key_imported:'Master key imported',master_key_shown:'Master key displayed',password_change:'Password changed',password_change_failed:'Password change failed',proxy:'Proxy request',proxy_denied:'Proxy request denied',secret_delete:'Secret deleted',secret_update:'Secret updated',secret_upsert:'Secret added or updated',subaccount_create:'Sub-account created',subaccount_delete:'Sub-account deleted',token_approve:'Token approved',token_create:'Token created',token_rename:'Token renamed',token_update:'Token updated',token_delete:'Token deleted',token_delete_bulk:'Stale tokens purged',token_reject:'Token rejected',token_revoke:'Token revoked',apply_key_create:'Apply key issued',apply_key_revoke:'Apply key revoked',totp_setup_begin:'2FA setup begun',totp_enabled:'2FA enabled',totp_disabled:'2FA unbound',totp_recovery_regenerated:'Recovery codes regenerated',totp_disable_failed:'2FA disable/regenerate failed',login_2fa_failed:'2FA login failed',login_2fa_totp:'2FA login (authenticator)',login_2fa_recovery:'2FA login (recovery code)',token_pending_expired:'Pending token expired'},
};
function auditAction(action){return (AUDIT_ACTIONS[lang]||AUDIT_ACTIONS.en)[action]||action}
function applyLang(){document.documentElement.lang=lang=='zh'?'zh':'en';
 document.querySelectorAll('[data-i]').forEach(e=>e.textContent=I[lang][e.dataset.i]);
 document.querySelectorAll('[data-ph]').forEach(e=>{e.placeholder=I[lang][e.dataset.ph]||'';e.title=I[lang][e.dataset.ph]||''});
 document.getElementById('search').placeholder=I[lang].search;
 let _eb0=document.getElementById('svaleye');if(_eb0){_eb0.textContent=I[lang].showval;_eb0.setAttribute('aria-label',I[lang].showval)}let _sv0=document.getElementById('sval');if(_sv0)_sv0.type='password';
 document.getElementById('logbtn').title=I[lang].audit;
 document.getElementById('usersbtn').title=I[lang].subaccounts;
 document.getElementById('exportbtn').title=I[lang].export;
 document.getElementById('importbtn').title=I[lang].import;
 document.getElementById('pwbtn').title=I[lang].changepw;
 document.getElementById('sortheadbtn').title=I[lang].sortToggle;
 for(const [id,key] of [['logbtn','audit'],['usersbtn','subaccounts'],['exportbtn','export'],['importbtn','import'],['pwbtn','changepw']]){let b=document.getElementById(id);b.setAttribute('aria-label',I[lang][key])}
 for(const [id,key] of [['af_actor','filterActor'],['af_action','filterAction'],['af_from','filterFrom'],['af_to','filterTo']]){let e=document.getElementById(id);if(e)e.setAttribute('aria-label',I[lang][key])}
 applyAuth();renderSecrets()}
function applyAuth(){let _tb=document.getElementById('pwdlg2fa');if(_tb)_tb.style.display=(authKnown&&!needsSetup&&role=='admin')?'':'none';
 document.getElementById('setupform').style.display=authKnown&&needsSetup?'block':'none';
 document.getElementById('loginform').style.display=authKnown&&!needsSetup?'block':'none';
 document.getElementById('authsub').textContent=!authKnown?I[lang].loading:(needsSetup?I[lang].setupsub:I[lang].subtitle)}
let toastTimer=null;
function toast(msg){let t=document.getElementById('toast');t.textContent=msg;
 /* popover top layer: a plain z-index toast renders UNDER modal <dialog>
    (top layer), so errors inside dialogs looked like no reaction */
 try{if(t.showPopover&&!t.matches(':popover-open'))t.showPopover()}catch(e){}
 t.classList.add('show');clearTimeout(toastTimer);
 toastTimer=setTimeout(()=>{t.classList.remove('show');
  try{if(t.hidePopover&&t.matches(':popover-open'))t.hidePopover()}catch(e){}},3200)}
function csrf(){return document.cookie.split('; ').find(x=>x.startsWith('okey_csrf='))?.split('=')[1]||''}
function hasUncopiedTok(){return Object.values(newTok).some(t=>t.token&&!t.copied)}
window.addEventListener('beforeunload',e=>{if(hasUncopiedTok()){e.preventDefault();e.returnValue=''}});
async function api(m,path,body){let r=await fetch(path,{method:m,headers:{'Content-Type':'application/json','X-CSRF-Token':csrf()},body:body?JSON.stringify(body):undefined});
 if(r.status==401&&path!='/api/login'&&path!='/api/login/2fa'&&path!='/api/setup'&&path!='/api/password'&&path!='/api/2fa/disable'&&path!='/api/2fa/enable'&&path!='/api/2fa/setup'){
  if(hasUncopiedTok())toast(I[lang].tokexpire);else location.reload()}
 let d=await r.json().catch(()=>({})); if(!r.ok)throw d.error||r.status; return d}
let authBusy=false;let totpEnabled=false;
function t2Open(html){document.getElementById('t2body').innerHTML=html;let _e=document.getElementById('t2err');if(_e){_e.textContent='';_e.style.display='none'}let d=document.getElementById('t2dlg');if(!d.open)d.showModal();let _f=document.querySelector('#t2body input');if(_f)_f.focus()}
function t2Close(){_t2Saved=true;let d=document.getElementById('t2dlg');if(d.open)d.close()}
function t2Err(e){let _e=document.getElementById('t2err');let _m=errorText(e);if(_e){_e.textContent=_m;_e.style.display='block'}else toast(_m)}
(function(){let d=document.getElementById('t2dlg');if(d){d.addEventListener('cancel',function(e){if(!_t2Saved){e.preventDefault();t2TryClose()}});d.addEventListener('click',function(e){if(e.target===d&&!_t2Saved){e.preventDefault();t2TryClose()}})}})();
async function totpSettings(){if(role!='admin')return;_t2Saved=true;
 let st;try{st=await api('GET','/api/2fa/status')}catch(e){toast(errorText(e));return}
 let body=I[lang].totpEnabledNote+'<br><br>';
 if(st.enabled){body+='<b>'+I[lang].totpOn+'</b> · '+I[lang].totpLeft.replace('{n}',st.recovery_left)+'<br><br><input id="t2pw" type="password" class="tin" autocomplete="current-password" placeholder="'+I[lang].totpPwPh+'"><input id="t2code" class="tin" inputmode="numeric" autocomplete="one-time-code" placeholder="123456"><br><br><button class="ghost" onclick="totpAction(true,this)">'+I[lang].totpRegen+'</button> <button class="ghost" onclick="totpBegin()">'+I[lang].totpRebind+'</button> <button class="danger" onclick="totpAction(false,this)">'+I[lang].totpDisable+'</button><div id="t2setup"></div>'}
 else{body+='<input id="t2pwsetup" type="password" class="tin" autocomplete="current-password" placeholder="'+I[lang].totpPwSetup+'"><br><br><button class="primary" onclick="totpBegin()">'+I[lang].totpBegin+'</button><div id="t2setup"></div>'}
 t2Open(body)}
async function totpBegin(){try{let pw=document.getElementById('t2pwsetup')||document.getElementById('t2pw');let d=await api('POST','/api/2fa/setup',{password:pw?pw.value:'',code:(document.getElementById('t2code')||{}).value||''});
 let h='<br>'+(d.qr?'<img src="'+d.qr+'" style="max-width:220px">':'')+'<br><small>'+I[lang].totpManual+'<br><code>'+esc(d.secret)+'</code></small><br><input id="t2code2" class="tin" inputmode="text" autocomplete="one-time-code" placeholder="123456"><br><br><button class="primary" onclick="totpEnable()">'+I[lang].totpEnableBtn+'</button>';
 document.getElementById('t2setup').innerHTML=h}catch(e){t2Err(e)}}
async function totpEnable(){let c=document.getElementById('t2code2')||document.getElementById('t2code');let pw=document.getElementById('t2pwsetup')||document.getElementById('t2pw');try{let d=await api('POST','/api/2fa/enable',{code:c.value.trim(),password:pw?pw.value:''});
 t2Close();totpEnabled=true;showRecovery(d.recovery_codes);applyAuth()}catch(e){t2Err(e)}}
let _t2Saved=true;
function showRecovery(codes){if(!codes)return;_t2Saved=false;let txt=codes.join('\n');
 let h='<b>'+I[lang].totpSaved+'</b><br><br><code style="white-space:pre-wrap">'+esc(txt)+'</code><br><br><button class="ghost" id="t2copy" data-t="'+esc(txt)+'" onclick="copyText(this)">'+I[lang].copy+'</button> <a class="ghost" download="okey-recovery-codes.txt" href="data:text/plain;charset=utf-8,'+encodeURIComponent(txt)+'">'+I[lang].totpDownload+'</a><br><br><label class="toggle"><input type="checkbox" id="t2savedok" onchange="_t2Saved=this.checked"> <span>'+I[lang].totpSavedOk+'</span></label>';
 t2Open(h+'<br><br><button class="primary" id="t2done" onclick="_t2Saved=true;t2Close()">'+I[lang].mksaved+'</button>');let _cb=document.getElementById('t2savedok');if(_cb)_cb.focus()}
async function t2TryClose(){if(!_t2Saved&&!await cfAsk(I[lang].totpUnsaved,'',I[lang].totpClose))return;_t2Saved=true;t2Close()}
async function totpAction(regen,btn){let pw=document.getElementById('t2pw'),c=document.getElementById('t2code');if(!pw||!c)return;
 if(!await cfAsk(regen?I[lang].cfTotpRegen:I[lang].cfTotpOff,'',regen?I[lang].totpRegen:I[lang].totpDisable))return;
 let _btns=document.querySelectorAll('#t2dlg button');_btns.forEach(b=>b.disabled=true);
 try{let d=await api('POST','/api/2fa/disable',{password:pw.value,code:c.value.trim(),regenerate:regen});
 pw.value='';c.value='';t2Close();if(regen){showRecovery(d.recovery_codes)}else{totpEnabled=false;applyAuth();toast(I[lang].totpOff)}}catch(e){t2Err(e);_btns.forEach(b=>b.disabled=false)}}
async function login(){if(authBusy)return;authBusy=true;let b=document.getElementById('loginbtn');b.disabled=true;lerr.textContent='';
 try{let _r=await api('POST','/api/login',{username:u.value,password:p.value});
  if(_r&&_r.need_2fa){show2fa();return}
  await show()}catch(e){lerr.textContent=errorText(e)}finally{b.disabled=false;authBusy=false}}
function show2fa(){let f=document.getElementById('loginform');if(!f)return;
 f.innerHTML='<div class="authsub">'+I[lang].totpTitle+'</div><input id="totpcode" class="tin" inputmode="numeric" autocomplete="one-time-code" placeholder="123456"><div class="authsub">'+I[lang].totpHint+'</div><button class="primary" id="totpbtn" onclick="submit2fa()">'+I[lang].totpVerify+'</button><button class="ghost" onclick="location.reload()">'+I[lang].totpBack+'</button>';
 let _c=document.getElementById('totpcode');if(_c){_c.focus();_c.addEventListener('keydown',e=>{if(e.key==='Enter')submit2fa()})}}
async function submit2fa(){let c=document.getElementById('totpcode');if(!c||authBusy)return;authBusy=true;let b=document.getElementById('totpbtn');if(b)b.disabled=true;lerr.textContent='';
 try{await api('POST','/api/login/2fa',{code:c.value.trim()});location.reload()}catch(e){lerr.textContent=errorText(e)}finally{b.disabled=false;authBusy=false}}
function mkPick(){let f=document.getElementById('smkfile');if(f.files&&f.files[0]){smk.value='';smk.placeholder=f.files[0].name}}
function mkPaste(){let f=document.getElementById('smkfile');if(smk.value&&f.files&&f.files[0])f.value='';if(!smk.value)smk.placeholder='64 hex'}
async function setup(){if(authBusy)return;lerr.textContent='';
 if(!su.value.trim()){lerr.textContent=I[lang].needuser;return}
 if(sp.value.length<8){lerr.textContent=I[lang].pwshort;return}
 if(sp.value!=sp2.value){lerr.textContent=I[lang].pwmismatch;return}
 let mkv=smk.value.trim();
 if(mkv&&!/^[0-9a-fA-F]{64}$/.test(mkv)){lerr.textContent=I[lang].mkbad;return}
 authBusy=true;let b=document.getElementById('setupbtn');b.disabled=true;
 try{let d;let mkf=document.getElementById('smkfile');
 if(mkf.files&&mkf.files[0]){let fd=new FormData();fd.append('username',su.value.trim());fd.append('password',sp.value);fd.append('confirm_password',sp2.value);fd.append('master_key_file',mkf.files[0]);
 let r=await fetch('/api/setup',{method:'POST',body:fd});d=await r.json().catch(()=>({}));if(!r.ok)throw d.error||r.status;mkf.value=''}
 else{let body={username:su.value.trim(),password:sp.value,confirm_password:sp2.value};if(mkv)body.master_key=mkv;
 d=await api('POST','/api/setup',body)}smk.value='';needsSetup=false;
 if(d.master_key){mkval.textContent=d.master_key;document.getElementById('mkcopy').dataset.t=d.master_key;document.getElementById('mkdlg').showModal();if(d.warning)toast(I[lang].auditwarn)}
 else{if(d.warning)toast(I[lang].auditwarn);await show()}}
 catch(e){lerr.textContent=errorText(e)}finally{b.disabled=false;authBusy=false}}
async function closeMk(){mkval.textContent='';document.getElementById('mkcopy').dataset.t='';document.getElementById('mkdlg').close();try{await show()}catch(e){toast(errorText(e))}}
document.getElementById('mkdlg').addEventListener('cancel',e=>e.preventDefault());
async function logout(){let b=document.getElementById('logoutbtn');b.disabled=true;try{await api('POST','/api/logout');location.reload()}catch(e){toast(errorText(e));b.disabled=false}}
function changePw(){pwold.value='';pwnew.value='';document.getElementById('pwdlg').showModal();pwold.focus()}
function openTotpFromPw(){let d=document.getElementById('pwdlg');if(d.open)d.close();totpSettings()}
async function submitPw(){let b=document.getElementById('pwsave');if(b.disabled)return;
 if(pwnew.value.length<8){toast(I[lang].pwshort);return}
 b.disabled=true;
 try{await api('POST','/api/password',{old_password:pwold.value,new_password:pwnew.value});
 document.getElementById('pwdlg').close();toast(I[lang].pwok)}catch(e){toast(errorText(e))}finally{b.disabled=false}}
async function downloadFile(path,name){let r=await fetch(path);if(!r.ok){let d=await r.json().catch(()=>({}));throw d.error||r.status}
 let a=document.createElement('a');a.href=URL.createObjectURL(await r.blob());a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000)}
async function exportBackup(){toast(I[lang].exportnote);try{await downloadFile('/api/export','okey-backup.db')}catch(e){toast(I[lang].exportfail+': '+errorText(e))}}
function openImport(){document.getElementById('importfile').value='';document.getElementById('importdlg').showModal()}
async function submitImport(){let inp=document.getElementById('importfile'),b=document.getElementById('importgo');
 if(!inp.files.length){toast(I[lang].importpick);return}
 if(b.disabled)return;b.disabled=true;
 let fd=new FormData();fd.append('backup',inp.files[0]);
 try{let r=await fetch('/api/import',{method:'POST',headers:{'X-CSRF-Token':csrf()},body:fd});
 let d=await r.json().catch(()=>({}));if(!r.ok&&!d.ok)throw d.error||r.status;
 document.getElementById('importdlg').close();
 toast(d.warning?I[lang].importauditwarn:I[lang].importok);setTimeout(()=>location.reload(),800)}
 catch(e){toast(errorText(e));b.disabled=false}}
async function show(){let m=await api('GET','/api/me');needsSetup=!!m.needs_setup;authKnown=true;role=m.role||null;totpEnabled=!!m.totp_enabled;applyAuth();if(!m.user)return;
 await load();
 document.getElementById('login').style.display='none';document.getElementById('app').style.display='block';
 document.getElementById('addbtn').style.display=isAdmin()?'':'none';
 document.getElementById('purgeexp').style.display=isAdmin()?'':'none';
 document.getElementById('exportbtn').style.display=isAdmin()?'':'none';
 document.getElementById('importbtn').style.display=isAdmin()?'':'none';
 document.getElementById('logbtn').style.display=isAdmin()?'':'none';
 document.getElementById('usersbtn').style.display=isAdmin()?'':'none';checkUpdate();
 startPoll()}
async function checkUpdate(){if(!isAdmin())return;try{let r=await api('GET','/api/update-check');if(r&&r.update_available&&r.latest){if(document.cookie.split('; ').find(x=>x.startsWith('okey_upd_dismissed='))?.split('=')[1]===String(r.latest))return;let b=document.getElementById('updbar');document.getElementById('updmsg').textContent=I[lang].updMsg.replace('{v}',r.latest).replace('{c}',r.current||'');b.dataset.latest=r.latest;b.style.display='flex'}}catch(e){}}
function laterUpdate(){let b=document.getElementById('updbar');if(b)b.style.display='none'}
function dismissUpdate(){let b=document.getElementById('updbar');if(b&&b.dataset.latest){try{document.cookie='okey_upd_dismissed='+encodeURIComponent(b.dataset.latest)+';path=/;max-age=31536000;samesite=lax'}catch(e){}}if(b)b.style.display='none'}
async function load(){secrets=await api('GET','/api/secrets');
 for(let sid in newTok){let x=secrets.find(v=>v.id==sid);let t=x&&x.tokens.find(v=>v.id==newTok[sid].token_id);if(t){newTok[sid].status=tokStatus(t);newTok[sid].methods=t.allowed_methods||'';newTok[sid].paths=t.allowed_paths||''}else delete newTok[sid]}
 renderSecrets()}
async function refreshAfterSuccess(...loaders){let results=await Promise.allSettled(loaders.map(fn=>fn()));if(results.some(r=>r.status==='rejected'))toast(I[lang].refreshfail)}
let pollTimer=null;
function startPoll(){if(pollTimer)return;pollTimer=setInterval(async()=>{
 if(document.hidden||document.querySelector('dialog[open]'))return;
 let ae=document.activeElement;if(ae&&/INPUT|TEXTAREA|SELECT/.test(ae.tagName))return;
 let pend=isAdmin()||secrets.some(x=>x.tokens.some(t=>tokStatus(t)=='pending'))||Object.values(newTok).some(t=>t.status=='pending');
 if(pend)try{await load()}catch(e){}},30000)}
async function showLog(){document.getElementById('mainview').style.display='none';document.getElementById('usersview').style.display='none';document.getElementById('logview').style.display='block';await loadAudit(1)}
async function loadAudit(page){aprev.disabled=true;anext.disabled=true;document.getElementById('auditstatus').textContent=I[lang].loading;alist.setAttribute('aria-busy','true');alist.innerHTML=`<div class="empty">${I[lang].loading}</div>`;
 try{let _q='?page='+Math.max(1,page)+'&per_page=50';
 let _fa=(document.getElementById('af_actor').value||'').trim(),_fc=(document.getElementById('af_action').value||'').trim();
 if(_fa)_q+='&actor='+encodeURIComponent(_fa);if(_fc)_q+='&action='+encodeURIComponent(_fc);
 let _ff=document.getElementById('af_from').value,_ft=document.getElementById('af_to').value;
 if(_ff){let t=new Date(_ff+'T00:00:00').getTime();if(!isNaN(t))_q+='&from='+Math.floor(t/1000)}
 if(_ft){let t=new Date(_ft+'T23:59:59').getTime();if(!isNaN(t))_q+='&to='+Math.floor(t/1000)}
 let a=await api('GET','/api/audit'+_q);
 auditPage=a.page;auditPages=a.pages;
 alist.innerHTML=a.items.length?a.items.map(x=>`<div class="logitem"><span class="logtime">${fmtAbs(x.ts)}</span><span class="logactor">${esc(x.actor)}</span><span class="logbody"><b>${esc(auditAction(x.action))}</b>${esc(x.detail)}</span></div>`).join(''):`<div class="empty">${I[lang].noaudit}</div>`;
 apageinfo.textContent=a.page+' / '+a.pages+' · '+a.total;
 aprev.disabled=a.page<=1;anext.disabled=a.page>=a.pages;document.getElementById('auditstatus').textContent=I[lang].auditloaded}
 catch(e){alist.innerHTML=`<div class="logerror">${esc(I[lang].logfail)}<br><small>${esc(errorText(e))}</small></div>`;
 apageinfo.textContent='';aprev.disabled=true;anext.disabled=false;toast(I[lang].logfail)}finally{alist.setAttribute('aria-busy','false')}}
async function exportAudit(){try{await downloadFile('/api/audit/export','okey-audit.csv')}catch(e){toast(I[lang].exportfail+': '+errorText(e))}}
function resetAuditFilter(){document.getElementById('af_actor').value='';document.getElementById('af_action').value='';document.getElementById('af_from').value='';document.getElementById('af_to').value='';loadAudit(1)}
async function verifyAudit(){try{let r=await api('GET','/api/audit/verify');toast(r.ok?I[lang].verifyOk+' ('+r.total+')':I[lang].verifyBad+' #'+r.broken_at)}catch(e){toast(errorText(e))}}
function showMain(){document.getElementById('logview').style.display='none';document.getElementById('usersview').style.display='none';document.getElementById('mainview').style.display='block'}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function fmtAbs(ts){return new Date(ts*1000).toLocaleString(lang=='zh'?'zh-CN':'en-US',{year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hour12:false})}
function fmtUsed(ts){if(!ts)return I[lang].never;let d=ts-Date.now()/1000,a=Math.abs(d),f=new Intl.RelativeTimeFormat(lang=='zh'?'zh-CN':'en',{numeric:'auto'});
 return a<60?f.format(0,'second'):a<3600?f.format(Math.round(d/60),'minute'):a<86400?f.format(Math.round(d/3600),'hour'):a<2592000?f.format(Math.round(d/86400),'day'):fmtAbs(ts)}
function secStatus(x){let act=(x.tokens||[]).filter(t=>tokStatus(t)=='active').length;let pend=isAdmin()?(x.tokens||[]).filter(t=>tokStatus(t)=='pending').length:0;return {act:act,pend:pend,on:act>0}}
function tokState(x){let st=secStatus(x);return `<span class="tstate"><span class="dot ${st.on?'on':'off'}" aria-hidden="true"></span>${st.on?I[lang].nactive.replace('{n}',st.act):I[lang].nonetok}</span>${st.pend?` <span class="pill pillwarn">${I[lang].pendn.replace('{n}',st.pend)}</span>`:''}${secExpBadge(x)?` <span>${secExpBadge(x)}</span>`:''}`}
function secExpBadge(x){let best=null,hasExp=false;for(const t of (x.tokens||[])){let _st=tokStatus(t);if(_st=='expired'){hasExp=true;continue}if(_st!='active'||!t.expires_at)continue;let d=daysLeft(t);if(d===null||d<=0||d>90)continue;if(best===null||d<best)best=d}if(best===null)return hasExp?`<span class="expbadge bad">${I[lang].expired}</span>`:'';let txt=I[lang].expSoon.replace('{n}',best);return `<span class="expbadge ${best<=30?'soon':'warn'}">${txt}</span>`}
function tokNoOf(x){let ts=(x.tokens||[]).slice().sort((a,b)=>b.id-a.id);let t=ts.find(t=>tokStatus(t)=='active')||ts[0];return t?'#'+t.id:null}
function fpOf(x){let n=tokNoOf(x);return n?I[lang].tokno.replace('{n}',n.slice(1)):I[lang].notoken}
let sortMode='recent';
function sortList(a){return a.slice().sort((x,y)=>{let nx=x.key_name.toLowerCase(),ny=y.key_name.toLowerCase();if(sortMode=='abc')return nx.localeCompare(ny);let ux=x.last_used||0,uy=y.last_used||0;if(ux||uy)return (uy-ux)||nx.localeCompare(ny);return ((y.updated||0)-(x.updated||0))||((y.created||0)-(x.created||0))||nx.localeCompare(ny)})}
function toggleSort(){sortMode=sortMode=='recent'?'abc':'recent';let _sb=document.getElementById('sortbtn');if(_sb)_sb.textContent=sortMode=='recent'?I[lang].sortRecent:I[lang].sortABC;let _th=document.getElementById('sortth');if(_th)_th.setAttribute('aria-sort',sortMode=='recent'?'descending':'none');renderSecrets()}
function renderPending(){let card=document.getElementById('pendingcard');if(!card)return;
 let pend=isAdmin()?secrets.flatMap(x=>x.tokens.filter(t=>tokStatus(t)=='pending').map(t=>({...t,key_name:x.key_name,allowed_domains:x.allowed_domains,inject_type:x.inject_type,allow_fetch:x.allow_fetch}))):[];
 card.style.display=pend.length?'block':'none';
 document.getElementById('pendcount').textContent=pend.length||'';
 let _pb=document.getElementById('pendbadge');if(_pb){_pb.style.display=pend.length?'block':'none';_pb.setAttribute('aria-label',I[lang].pendjump.replace('{n}',pend.length));_pb.innerHTML='<span class="pl">'+I[lang].pendjump.replace('{n}','')+'</span>'+pend.length}
 document.getElementById('plist').innerHTML=pend.map(t=>`<div class="item"><span><b>${esc(t.key_name)}</b> <span class="tid">#${t.id}</span>${expWarn(t)}<span class="facts">${fact(I[lang].applicant,esc(t.created_by||'-'))}${fact(I[lang].purpose,esc(purposeOf(t)||'-'))}${fact(I[lang].applied,fmtUsed(t.created))}${fact(I[lang].expires,t.expires_at?fmtAbs(t.expires_at):I[lang].expNever)}${fact(I[lang].domains,esc(t.allowed_domains||'-'))}${t.allow_fetch?`<span class="pill pillwarn">${I[lang].fetchon}</span>`:''}${restrFacts(t)}</span></span><span class="ops"><button onclick="approveTok(${t.id},this)">${I[lang].approve}</button> <button class="danger bordered" onclick="rejectTok(${t.id},this)">${I[lang].reject}</button></span></div>`).join('')}
function tokHit(x,q){return q&&(x.tokens||[]).some(t=>(purposeOf(t)||'').toLowerCase().includes(q)||(t.created_by||'').toLowerCase().includes(q))}
function renderSecrets(){renderPending();let q=(document.getElementById('search').value||'').toLowerCase();
 let list=sortList(secrets.filter(x=>!q||x.key_name.toLowerCase().includes(q)||tokHit(x,q)));
 slist.innerHTML=list.map(x=>`<tr><td class="mono" data-label="${I[lang].key}">${esc(x.key_name)}${x.allow_fetch?` <span class="pill pillwarn">${I[lang].fetchon}</span>`:''}</td><td data-label="${I[lang].tokstate}">${tokState(x)}</td><td data-label="${I[lang].domains}">${esc(x.allowed_domains)}</td><td data-label="${I[lang].inject}">${esc(x.inject_type)}</td><td data-label="${I[lang].lastused}"${x.last_used?` title="${esc(fmtAbs(x.last_used))}"`:''}>${fmtUsed(x.last_used)}</td>
 <td><span class="ops">${isAdmin()?`<button class="ghost" onclick="openEdit(${x.id})">${I[lang].edit}</button>`:''}
 <button type="button" class="secondary tokbtn" data-sid="${x.id}" aria-expanded="${openTok==x.id}" aria-controls="tokrow-${x.id}" onclick="toggleTok(${x.id})">${I[lang].tokens}</button></span></td></tr>`+mobStrip(x)+(openTok==x.id||tokHit(x,q)?tokRow(x):'')).join('');
 let _sc=document.getElementById('scount');if(_sc)_sc.textContent=I[lang].seccount.replace('{n}',list.length);let _sb=document.getElementById('sortbtn');if(_sb)_sb.textContent=sortMode=='recent'?I[lang].sortRecent:I[lang].sortABC;
 let em=document.getElementById('sempty');
 if(!secrets.length){em.innerHTML=I[lang].nosecret;em.style.display='block'}
 else if(!list.length){em.textContent=I[lang].nomatch;em.style.display='block'}
 else em.style.display='none'
 if(window.__restoreFocusSid!=null){let _sid=window.__restoreFocusSid;window.__restoreFocusSid=null;let _c=document.querySelectorAll('.mobmain[data-sid="'+_sid+'"],.tokbtn[data-sid="'+_sid+'"]');let _t=[..._c].find(e=>e.getClientRects().length)||_c[0];if(_t)_t.focus({preventScroll:true})}}
function tokStatus(t){if(t.revoked)return 'revoked';if(t.status=='rejected')return 'rejected';if(t.expires_at&&t.expires_at*1000<=Date.now())return 'expired';if(t.status=='pending')return 'pending';return 'active'}
function purposeOf(t){let n=t.name||'';if(t.created_by&&n.startsWith(t.created_by+': '))return n.slice(t.created_by.length+2);return n}
function fact(k,v,cls){return `<span class="fact${cls?' '+cls:''}"><span class="fk">${k}</span> ${v}</span>`}
function failHigh(t){return (t.calls||0)>=20&&(t.fail_calls||0)/t.calls>=.1}
function restrFacts(t){let r=[t.allowed_methods,t.allowed_paths].filter(Boolean);return r.length?fact(I[lang].restrictions,`<code>${esc(r.join('  ').replace(/,/g,', '))}</code>`,'wide'):''}
function tokMeta(t){return `<span class="facts">${fact(I[lang].applicant,esc(t.created_by||'-'))}${fact(I[lang].expires,t.expires_at?fmtAbs(t.expires_at):I[lang].expNever)}${fact(I[lang].lastused,t.last_used?`<span title="${esc(fmtAbs(t.last_used)+(t.last_ip?' '+t.last_ip:''))}">${fmtUsed(t.last_used)}</span>`:I[lang].never)}${t.calls?fact(I[lang].calls,`${t.calls} (${I[lang].okCalls} ${t.ok_calls||0} / ${I[lang].failCalls} ${t.fail_calls||0})`,failHigh(t)?'bad':''):''}${restrFacts(t)}</span>`}
function daysLeft(t){if(!t.expires_at)return null;return Math.ceil((t.expires_at*1000-Date.now())/86400000)}
function expWarn(t){let st=tokStatus(t);if(st=='revoked'||st=='rejected')return '';if(!t.expires_at)return '';if(st=='expired')return ` <span class="expbadge bad">${I[lang].expired}</span>`;let d=daysLeft(t);if(d===null||d<=0)return '';if(d>90)return '';let txt=I[lang].expSoon.replace('{n}',d);let cls=d<=30?'expbadge soon':'expbadge warn';return ` <span class="${cls}">${txt}</span>`}
function tokBadge(t){let s=tokStatus(t);let cls=s=='active'?'st-ok':'st-no';let txt=s=='pending'?I[lang].pending:s=='rejected'?I[lang].rejected:s=='revoked'?I[lang].revokedst:s=='expired'?I[lang].expired:I[lang].active;return `<span class="${cls}">${txt}</span>`}
function tokItem(t,archived){let ops;if(archived)ops=`<span class="ops"><button class="danger" onclick="purgeTok(${t.id},this)">${I[lang].del}</button></span>`;else if(isAdmin())ops=`<span class="ops"><button class="ghost" onclick="openEditTok(${t.id})">${I[lang].edit}</button>${t.expires_at?`<button class="ghost" onclick="renewTok(${t.id},this)">${I[lang].renew}</button>`:''}<button class="danger" onclick="revoke(${t.id},this)">${I[lang].revoke}</button></span>`;else ops=`<span class="ops"><button class="ghost" onclick="renameTok(${t.id},this)">${I[lang].rename}</button><button class="danger" onclick="revoke(${t.id},this)">${I[lang].revoke}</button></span>`;return `<div class="item"><span><b>${esc(purposeOf(t)||'-')}</b> <span class="tid">#${t.id}</span> ${tokBadge(t)}${expWarn(t)}${tokMeta(t)}</span>${ops}</div>`}
function toggleDead(id){deadOpen[id]=!deadOpen[id];renderSecrets()}
function mobStrip(x){let st=secStatus(x);let open=openTok==x.id;let last=x.last_used?I[lang].lastused+': '+fmtUsed(x.last_used):'';
return `<tr class="mobstrip" data-sid="${x.id}"><td><button type="button" class="mobmain" data-sid="${x.id}" aria-expanded="${open}" aria-controls="tokrow-${x.id}" aria-label="${esc(x.key_name)} · ${open?I[lang].collapse:I[lang].expand}"><span class="mobname">${esc(x.key_name)}</span><span class="mobmeta"><span class="dot ${st.on?'on':'off'}" aria-hidden="true"></span>${st.on?I[lang].avail+' ('+st.act+')':I[lang].noavail}${st.pend?' · '+I[lang].pendn.replace('{n}',st.pend):''}${last?' · '+esc(last):''}${secExpBadge(x)}</span><span class="mobfp">${esc(fpOf(x))}</span></button><button type="button" class="mobgen" aria-label="${I[lang].gentoken} · ${esc(x.key_name)}" onclick="openGenTok(${x.id},this)">${I[lang].gentoken}</button></td></tr>`}
function tokRow(x){let live=x.tokens.filter(t=>['active','pending'].includes(tokStatus(t))),dead=x.tokens.filter(t=>['revoked','rejected','expired'].includes(tokStatus(t)));
 let toks=live.length?live.map(t=>tokItem(t,false)).join(''):`<div class="empty">${I[lang].notoken}</div>`;
 if(dead.length)toks+=`<div class="item"><button class="ghost" onclick="toggleDead(${x.id})">${deadOpen[x.id]?'▾':'▸'} ${I[lang].archived} (${dead.length})</button></div>`+(deadOpen[x.id]?dead.map(t=>tokItem(t,true)).join(''):'');
 return `<tr class="tokrow" id="tokrow-${x.id}"><td colspan="6">
 <div class="toktop"><div class="tokdetail">${esc(x.allowed_domains||'-')}</div><button class="genbtn" onclick="openGenTok(${x.id},this)">${I[lang].gentoken}</button></div>
 ${toks}
 ${newTok[x.id]&&newTok[x.id].status!='revoked'&&newTok[x.id].status!='rejected'&&newTok[x.id].status!='expired'&&newTok[x.id].status=='pending'?`<div class="empty">${I[lang].pendingnote}</div>`:''}
 ${isAdmin()?`<div class="tokfoot"><label class="toggle"><input type="checkbox" ${x.allow_fetch?'checked':''} onchange="toggleFetch(${x.id},this)"> <span>${I[lang].allowfetch}</span></label><button class="ghost" onclick="openEdit(${x.id})">${I[lang].edit}</button><button class="danger" data-name="${esc(x.key_name)}" onclick="delSecret(${x.id},this.dataset.name,this)">${I[lang].del}</button></div>`:''}</td></tr>`}
function exampleHtml(x,tok,methods,paths){let ms=(methods||'').split(',').map(s=>s.trim()).filter(Boolean);let method=ms.includes('POST')?'POST':(ms[0]||'GET');let pp=(paths||'').split(',').map(s=>s.trim()).filter(Boolean);let path=pp.length?pp[0]:'/v1/...';let hasBody=['POST','PUT','PATCH'].includes(method);let cbody=hasBody?',"body":{"a":1}':'';let pybody=hasBody?', "body": {"a": 1}':'';let dom=(x.allowed_domains.split(',')[0]||'api.example.com').trim().replace(/^\*\./,'api.');
 let origin=location.origin;
 let payload=JSON.stringify({secret:x.key_name,url:"https://"+dom+path,method:method,...(hasBody?{body:{a:1}}:{})});
 let sq=s=>"'"+String(s).replace(/'/g,"'\\''")+"'";
 let curl=`curl -X ${method} ${origin}/v1/proxy \\\n  -H "Authorization: Bearer ${tok}" \\\n  -H "Content-Type: application/json" \\\n  -d ${sq(payload)}`;
 let py=`import httpx\nr = httpx.request("${method}", "${origin}/v1/proxy",\n    headers={"Authorization": "Bearer ${tok}"},\n    json=${JSON.stringify(JSON.parse(payload))})\nprint(r.text)`;
 return `<div class="example"><div class="exhead"><span>${I[lang].callcurl}</span><button class="ghost" onclick="copyText(this)" data-t="${esc(curl)}">${I[lang].copy}</button></div><pre>${esc(curl)}</pre>
 <div class="exhead"><span>${I[lang].callpy}</span><button class="ghost" onclick="copyText(this)" data-t="${esc(py)}">${I[lang].copy}</button></div><pre>${esc(py)}</pre></div>`}
function copyLegacy(text,host){/* plain-HTTP pages have no navigator.clipboard: fallback must really select+copy */
 let a=document.createElement('textarea');a.value=text;a.readOnly=true;a.setAttribute('readonly','');a.style.cssText='position:fixed;top:0;left:0;width:1px;height:1px;opacity:0.01;font-size:16px';a.setAttribute('popover','manual');host.appendChild(a);
 try{a.showPopover()}catch(e){}
 a.focus();a.select();try{a.setSelectionRange(0,a.value.length)}catch(e){}
 let ok=false;try{ok=document.execCommand('copy')}catch(e){ok=false}
 let _selOk=false;try{_selOk=(a.selectionStart===0&&(a.selectionEnd-a.selectionStart)>=text.length)}catch(e){_selOk=false}
 try{a.hidePopover()}catch(e){}
 a.remove();return !!(ok&&_selOk)}
async function copyText(btn){let t=btn.dataset&&btn.dataset.t||'';if(!t){toast(I[lang].copyfail);return}
 let ok=false;
 if(navigator.clipboard&&navigator.clipboard.writeText){try{await navigator.clipboard.writeText(t);ok=true}catch(e){ok=false}}
 if(!ok){try{ok=copyLegacy(t,btn.closest('dialog')||document.body)}catch(e){ok=false}try{btn.focus()}catch(e){}}
 if(!ok){try{prompt(I[lang].copyfail,t)}catch(e){}toast(I[lang].copyfail);return}
 for(let k in newTok)if(t.includes(newTok[k].token))newTok[k].copied=true;
 toast(I[lang].copied)}
function toggleTok(id){openTok=openTok==id?null:id;window.__restoreFocusSid=id;renderSecrets()}
document.getElementById('slist').addEventListener('click',e=>{if(e.target.closest('.mobgen'))return;let tr=e.target.closest('tr.mobstrip');if(!tr)return;let b=tr.querySelector('.mobmain');if(b)toggleTok(+b.dataset.sid)});
document.getElementById('slist').addEventListener('contextmenu',e=>{if(e.target.closest('tr.mobstrip'))e.preventDefault()});
document.getElementById('mainview').addEventListener('click',e=>{if(e.target.closest('#sortbtn')||e.target.closest('#sortheadbtn')||e.target.closest('th[data-sort]'))toggleSort()});
function syncInjName(){let d={bearer:'Authorization',header:'X-API-Key',query:'api_key'};
 if(['Authorization','X-API-Key','api_key',''].includes(sinjname.value.trim()))sinjname.value=d[sinj.value]}
function syncEdit(){let x=secrets.find(s=>s.key_name==skey.value.trim());
 if(x){sinj.value=x.inject_type||'bearer';sinjname.value=x.inject_name||'Authorization';
  if(!sdom.value||sdom.value==filledDom){sdom.value=x.allowed_domains||'';filledDom=sdom.value}
  autoFill=true}
 else if(autoFill){sinj.value='bearer';sinjname.value='Authorization';
  if(sdom.value==filledDom)sdom.value='';filledDom=null;autoFill=false}}
function openAdd(){dlgtitle.textContent=I[lang].addkey;skey.value='';skey.readOnly=false;sval.value='';sval.placeholder='sk-...';sval.type='password';let _eb1=document.getElementById('svaleye');if(_eb1)_eb1.textContent=I[lang].showval;
 sdom.value='';sinj.value='bearer';sinjname.value='Authorization';filledDom=null;autoFill=false;
 document.getElementById('keydlg').showModal();skey.focus()}
function openEdit(id){let x=secrets.find(s=>s.id==id);if(!x)return;
 dlgtitle.textContent=I[lang].edit;skey.value=x.key_name;skey.readOnly=true;sval.value='';sval.placeholder=I[lang].editvalue;sval.type='password';let _eb2=document.getElementById('svaleye');if(_eb2)_eb2.textContent=I[lang].showval;
 sdom.value=x.allowed_domains||'';filledDom=sdom.value;autoFill=true;sinj.value=x.inject_type||'bearer';sinjname.value=x.inject_name||'Authorization';
 document.getElementById('keydlg').showModal();sval.focus()}
function closeDlg(){document.getElementById('keydlg').close()}
document.getElementById('keydlg').addEventListener('click',e=>{if(e.target.id=='keydlg')closeDlg()});
async function addSecret(){let b=document.getElementById('keysave');if(b.disabled)return;b.disabled=true;let _cmsg=I[lang].cfsecret.replace('{name}',skey.value.trim()).replace('{dom}',sdom.value.trim()||I[lang].scopeUnlimited).replace('{inj}',sinj.value+(sinj.value=='custom'?(':'+sinjname.value.trim()):''));if(!await cfAsk(_cmsg,'',I[lang].save)){b.disabled=false;return}
 try{await api('POST','/api/secrets',{key_name:skey.value,value:sval.value,allowed_domains:sdom.value,inject_type:sinj.value,inject_name:sinjname.value});sval.value='';closeDlg();toast(I[lang].saved);await refreshAfterSuccess(load)}catch(e){toast(errorText(e))}finally{b.disabled=false}}
async function delSecret(id,name,btn){if(btn&&btn.disabled)return;if(!await cfAsk(I[lang].cfdelete,name||'',I[lang].del))return;if(btn)btn.disabled=true;
 try{await api('DELETE',`/api/secrets/${id}`);delete newTok[id];toast(I[lang].deleted);await refreshAfterSuccess(load)}catch(e){toast(errorText(e));if(btn)btn.disabled=false}}
async function toggleFetch(id,box){let on=box.checked;let _x=secrets.find(v=>v.id==id);if(on&&!await cfAsk(I[lang].cffetch,_x?_x.key_name:'',I[lang].cffetchok)){box.checked=!on;return}box.disabled=true;
 try{await api('PUT',`/api/secrets/${id}`,{allow_fetch:on});
 let x=secrets.find(v=>v.id==id);if(x)x.allow_fetch=on?1:0;renderSecrets();toast(I[lang].saved)}
 catch(e){box.checked=!on;toast(errorText(e))}finally{box.disabled=false}}
let tokDlgMode='edit',genTokId=null;
function tokDlgLimits(show){for(const i of ['te_exp','te_meth','te_path']){document.getElementById(i).style.display=show?'':'none';document.querySelector('label[for='+i+']').style.display=show?'':'none'}}
function tokDlgSave(){if(tokDlgMode=='create')createTokSave();else if(tokDlgMode=='rename')renameSave();else saveTok()}
async function openGenTok(id,btn){if(btn&&btn.disabled)return;
 if(newTok[id]&&!await cfAsk(I[lang].tokoverwrite,'',I[lang].gentoken))return;
 genTokId=id;tokDlgMode='create';tokDlgLimits(true);
 let _n=document.getElementById('note-'+id);te_name.value=_n?_n.value:'';
 let _m=document.getElementById('meth-'+id);te_meth.value=_m?_m.value:'';
 let _p=document.getElementById('path-'+id);te_path.value=_p?_p.value:'';
 let _t=document.getElementById('tokdlg-title');if(_t)_t.textContent=I[lang].gentoken;
 let _k=te_exp.querySelector('option[value="keep"]');if(_k)_k.style.display='none';
 te_exp.value='90';
 document.getElementById('tokdlg').showModal();te_name.focus()}
function showTokResult(x,tk){let _n=newTok[x.id];if(!_n)return;let _h='';if(_n.status=='pending')_h+='<div class="empty">'+I[lang].pendingnote+'</div>';_h+='<div class="tokrhead"><b>'+esc(x.key_name)+'</b><button class="ghost" id="tokrcopy" onclick="copyText(this)" data-t="'+esc(_n.token)+'">'+I[lang].copy+'</button></div>';_h+='<div class="tokrplain" id="tokrplain">'+esc(_n.token)+'</div>'+exampleHtml(x,_n.token,_n.methods,_n.paths);document.getElementById('tokrbody').innerHTML=_h;let _d=document.getElementById('tokrdlg');if(!_d.open)_d.showModal();let _c=document.getElementById('tokrcopy');if(_c)_c.focus()}
async function createTokSave(){let id=genTokId;if(id==null)return;let b=document.getElementById('te_save');if(b.disabled)return;b.disabled=true;
 let _b={name:te_name.value.trim()};
 let _ev=te_exp.value;if(_ev=='never')_b.expires_in_days=null;else if(_ev)_b.expires_in_days=parseInt(_ev,10);
 let _mv=te_meth.value.trim();if(_mv)_b.allowed_methods=_mv;
 let _pv=te_path.value.trim();if(_pv)_b.allowed_paths=_pv;
 let _sx=secrets.find(v=>v.id==id);let _sexp=_ev=='never'?I[lang].expNever:(I[lang][_ev=='7'?'exp7':_ev=='30'?'exp30':'exp90']||I[lang].exp90);let _sscope=I[lang].domains+': '+(_sx?(_sx.allowed_domains||I[lang].scopeUnlimited):I[lang].scopeUnlimited)+' · '+I[lang].methodsLabel+': '+(_mv||I[lang].scopeMethodsNone)+' · '+I[lang].pathsLabel+': '+(_pv||I[lang].scopePathsNone)+' · '+I[lang].expires+': '+_sexp+' · '+(I[lang].fetchoff||'');if(!await cfAsk(I[lang].cfgen.replace('{name}',_b.name||'').replace('{scope}',_sscope),_sx?_sx.key_name:'',I[lang].gentoken)){b.disabled=false;return}
 try{let d=await api('POST',`/api/secrets/${id}/tokens`,_b);
 newTok[id]={token:d.token,status:d.status,token_id:d.token_id,methods:d.allowed_methods||'',paths:d.allowed_paths||''};openTok=id;toast(I[lang].tokengot);
 document.getElementById('tokdlg').close();
 renderSecrets();try{let _x=secrets.find(v=>v.id==id);if(_x)showTokResult(_x,newTok[id])}catch(e){console.error(e)}
 try{await load()}catch(e){toast(I[lang].loadfail)}}
 catch(e){toast(errorText(e))}finally{b.disabled=false}}
async function renameSave(){let b=document.getElementById('te_save');if(b.disabled)return;let v=te_name.value.trim();if(!v){toast(I[lang].requestfail);return}b.disabled=true;
 try{await api('PATCH','/api/tokens/'+editingTok,{name:v});document.getElementById('tokdlg').close();toast(I[lang].saved);await refreshAfterSuccess(load)}catch(e){toast(errorText(e))}finally{b.disabled=false}}
function toggleValVis(b){let i=document.getElementById('sval');let show=i.type=='password';i.type=show?'text':'password';b.textContent=show?I[lang].hideval:I[lang].showval;b.setAttribute('aria-label',show?I[lang].hideval:I[lang].showval)}
function tokScopeText(t){if(!t)return I[lang].scopeUnlimited;
 let dom=t.allowed_domains||'';let meth=(t.allowed_methods||'').trim();let paths=(t.allowed_paths||'').trim();
 let exp=t.expires_at?fmtAbs(t.expires_at):I[lang].expNever;
 let fetchTxt=t.allow_fetch?I[lang].fetchon:I[lang].fetchoff;
 return I[lang].domains+': '+(dom||I[lang].scopeUnlimited)+' · '+I[lang].methodsLabel+': '+(meth||I[lang].scopeMethodsNone)+' · '+I[lang].pathsLabel+': '+(paths||I[lang].scopePathsNone)+' · '+I[lang].expires+': '+exp+' · '+fetchTxt}
async function decideTok(id,btn,action,okmsg){if(btn&&btn.disabled)return;
 let _f=findTok(id);let _t=_f?{..._f.t,key_name:_f.x.key_name,allowed_domains:_f.x.allowed_domains,allow_fetch:_f.x.allow_fetch}:null;let _scope=_t?tokScopeText(_t):'';
 if(action=='approve'){if(!await cfAsk(I[lang].cfapprove,_scope,I[lang].approve))return}
 else{if(!await cfAsk(I[lang].cfreject,_t?('#'+id+' '+(_t.key_name||'')):'#'+id,I[lang].reject))return}
 let btns=btn?[...btn.parentElement.querySelectorAll('button')]:[];btns.forEach(b=>b.disabled=true);
 try{await api('POST',`/api/tokens/${id}/${action}`)}
 catch(e){toast(errorText(e));btns.forEach(b=>b.disabled=false);return}
 toast(okmsg);
 try{await load()}catch(e){toast(I[lang].refreshfail);btns.forEach(b=>b.disabled=false)}}
async function approveTok(id,btn){return decideTok(id,btn,'approve',I[lang].approved)}
async function rejectTok(id,btn){return decideTok(id,btn,'reject',I[lang].rejected)}
function findTok(id){for(const x of secrets){let t=(x.tokens||[]).find(t=>t.id===id);if(t)return {x,t}}return null}
function openEditTok(id){let f=findTok(id);if(!f)return;editingTok=id;tokDlgMode='edit';tokDlgLimits(true);let _t=document.getElementById('tokdlg-title');if(_t)_t.textContent=I[lang].editToken;let _k=te_exp.querySelector('option[value="keep"]');if(_k)_k.style.display='';
 te_name.value=purposeOf(f.t);te_exp.value='keep';te_meth.value=f.t.allowed_methods||'';te_path.value=f.t.allowed_paths||'';
 document.getElementById('tokdlg').showModal();te_name.focus()}
let editingTok=null;
async function saveTok(){if(!editingTok)return;let b=document.getElementById('te_save');if(b.disabled)return;b.disabled=true;
 let _b={name:te_name.value.trim(),allowed_methods:te_meth.value.trim(),allowed_paths:te_path.value.trim()};
 let ev=te_exp.value;if(ev==='never')_b.expires_in_days=0;else if(ev!=='keep')_b.expires_in_days=parseInt(ev,10);
 let _f=findTok(editingTok);if(!_f){b.disabled=false;return}
 let _old=_f.t.expires_at,_newExp=null,_newDays=null,_shorten=false;
 if('expires_in_days' in _b){
  if(_b.expires_in_days){_newDays=parseInt(_b.expires_in_days,10);_newExp=Date.now()/1000+_newDays*86400}
  if(_old===null&&_newExp!==null)_shorten=true;else if(_old!==null&&_newExp!==null&&_newExp<_old)_shorten=true;
  if(_shorten){let _oldTxt=_old===null?I[lang].expNeverShort:fmtAbs(_old);let _newTxt=_newExp===null?I[lang].expNeverShort:fmtAbs(_newExp);let _oldDays=_old===null?I[lang].expNeverShort:String(Math.max(0,Math.ceil((_old*1000-Date.now())/86400000)));let _newDaysTxt=_newExp===null?I[lang].expNeverShort:String(_newDays);
   let _msg=I[lang].cfshorten.replace('{old}',_oldTxt).replace('{new}',_newTxt).replace('{oldDays}',_oldDays).replace('{newDays}',_newDaysTxt);
   if(!await cfAsk(_msg,(purposeOf(_f.t)||'')+' #'+editingTok,I[lang].save)){b.disabled=false;return}
   _b.confirm_shorten=true}}
 if(!_shorten){let _x2=_f.t;let _dom2=_x2.allowed_domains||'';let _meth2=(_b.allowed_methods||'').trim();let _paths2=(_b.allowed_paths||'').trim();let _exp2=_b.expires_in_days===0?I[lang].expNeverShort:(_x2.expires_at?fmtAbs(_x2.expires_at):I[lang].expNeverShort);if(_newExp!==null)_exp2=fmtAbs(_newExp);let _scope2=I[lang].domains+': '+(_dom2||I[lang].scopeUnlimited)+' · '+I[lang].methodsLabel+': '+(_meth2||I[lang].scopeMethodsNone)+' · '+I[lang].pathsLabel+': '+(_paths2||I[lang].scopePathsNone)+' · '+I[lang].expires+': '+_exp2;
  if(!await cfAsk(I[lang].cfedittok.replace('{name}',_b.name||'').replace('{scope}',_scope2),(purposeOf(_x2)||'')+' #'+editingTok,I[lang].save)){b.disabled=false;return}}
 try{await api('PATCH','/api/tokens/'+editingTok,_b);document.getElementById('tokdlg').close();toast(I[lang].saved);await refreshAfterSuccess(load)}
 catch(e){toast(errorText(e))}finally{b.disabled=false}}
async function renewTok(id,btn){if(btn&&btn.disabled)return;let _f=findTok(id),_l=_f?daysLeft(_f.t):null;if(_l===null)return;/* extend, never shorten */let _nd=Math.min(3650,Math.max(0,_l)+30);let _nt=_f.t.expires_at?fmtAbs(Date.now()/1000+_nd*86400):I[lang].expNeverShort;if(!await cfAsk(I[lang].cfrenew.replace('{new}',_nt).replace('{left}',String(Math.max(0,_l))),(purposeOf(_f.t)||'')+' #'+id,I[lang].renew))return;if(btn)btn.disabled=true;
 try{await api('PATCH','/api/tokens/'+id,{expires_in_days:_nd});toast(I[lang].saved);await refreshAfterSuccess(load)}catch(e){toast(errorText(e));if(btn)btn.disabled=false}}
async function purgeStale(btn){if(btn&&btn.disabled)return;if(!await cfAsk(I[lang].cfdelete,'',I[lang].purgeExpired))return;if(btn)btn.disabled=true;
 try{let d=await api('POST','/api/tokens/purge-expired');toast(I[lang].deletedn.replace('{n}',d.deleted));await refreshAfterSuccess(load)}catch(e){toast(errorText(e));if(btn)btn.disabled=false}}
async function renameTok(id,btn){if(btn&&btn.disabled)return;let f=findTok(id);if(!f)return;editingTok=id;tokDlgMode='rename';tokDlgLimits(false);
 te_name.value=purposeOf(f.t);
 let _t=document.getElementById('tokdlg-title');if(_t)_t.textContent=I[lang].rename;
 let _k=te_exp.querySelector('option[value="keep"]');if(_k)_k.style.display='none';
 te_exp.value='never';te_meth.value=f.t.allowed_methods||'';te_path.value=f.t.allowed_paths||'';
 document.getElementById('tokdlg').showModal();te_name.focus();te_name.select()}
async function revoke(id,btn){if(btn&&btn.disabled)return;let _f=findTok(id);let _tn=_f?((purposeOf(_f.t)||('#'+id))+' #'+id):('#'+id);if(!await cfAsk(I[lang].cfrevoke,_tn,I[lang].revoke))return;if(btn)btn.disabled=true;
 try{await api('DELETE',`/api/tokens/${id}`);toast(I[lang].revoked);await refreshAfterSuccess(load)}catch(e){toast(errorText(e));if(btn)btn.disabled=false}}
async function purgeTok(id,btn){if(btn&&btn.disabled)return;let _f=findTok(id);let _tn=_f?((purposeOf(_f.t)||('#'+id))+' #'+id):('#'+id);if(!await cfAsk(I[lang].cfdelete,_tn,I[lang].del))return;if(btn)btn.disabled=true;
 try{await api('DELETE',`/api/tokens/${id}/purge`);toast(I[lang].deleted);await refreshAfterSuccess(load)}catch(e){toast(errorText(e));if(btn)btn.disabled=false}}
async function openUsers(btn){if(btn&&btn.disabled)return;if(btn)btn.disabled=true;
 try{await loadUsers();let _cbx=document.getElementById('createsubbox');if(_cbx)_cbx.classList.remove('open');document.getElementById('mainview').style.display='none';document.getElementById('logview').style.display='none';document.getElementById('usersview').style.display='block';scrollTo({top:0})}catch(e){toast(errorText(e))}finally{if(btn)btn.disabled=false}}
function applyStatus(a){if(a.revoked)return 'revoked';if(a.expires_at&&a.expires_at*1000<=Date.now())return 'expired';return 'active'}
function applyExpBadge(a){let _st=applyStatus(a);if(_st=='revoked')return '';if(_st=='expired')return ' <span class="expbadge bad">'+I[lang].expired+'</span>';if(!a.expires_at)return '';let d=Math.ceil((a.expires_at*1000-Date.now())/86400000);if(d<=0||d>90)return '';let txt=I[lang].expSoon.replace('{n}',d);return ' <span class="expbadge '+(d<=30?'soon':'warn')+'">'+txt+'</span>'}
function applyHeadBadge(list){let best=null;for(const a of (list||[])){if(applyStatus(a)!='active'||!a.expires_at)continue;let d=Math.ceil((a.expires_at*1000-Date.now())/86400000);if(d<=0||d>90)continue;if(best===null||d<best)best=d}if(best===null)return '';let txt=I[lang].expSoon.replace('{n}',best);return ' <span class="expbadge '+(best<=30?'soon':'warn')+'">'+txt+'</span>'}
function toggleSub(btn){let blk=btn.closest('.subblock');if(!blk)return;let was=blk.classList.contains('open');document.querySelectorAll('.subblock.open').forEach(b=>{b.classList.remove('open');let bb=b.querySelector('.subeditbtn');if(bb)bb.setAttribute('aria-expanded','false')});document.querySelectorAll('.subeditbtn .subeditlabel').forEach(sp=>{sp.textContent=I[lang].subedit});btn.setAttribute('aria-expanded',was?'false':'true');if(!was){blk.classList.add('open');let t=btn.querySelector('.subeditlabel');if(t)t.textContent=I[lang].subcollapse}}
function toggleNewSub(btn){let box=document.getElementById('createsubbox');if(box)box.classList.toggle('open')}
async function loadUsers(){let us=await api('GET','/api/users');let aks=null,akerr=null;
 try{aks=await api('GET','/api/apply-keys')}catch(e){akerr=e}
 if(akerr)toast(I[lang].applyloadfail+' ('+errorText(akerr)+')');
 ulist.innerHTML=us.length?us.map(x=>{let mine=aks?aks.filter(a=>a.username==x.username&&!a.revoked):[];
  let rows=akerr?`<div class="empty">${I[lang].applyloadfail}</div>`:mine.length?mine.map(a=>{let _ast=applyStatus(a);let _st=_ast=='revoked'?I[lang].revokedst:_ast=='expired'?I[lang].expired:I[lang].active;let _exp=a.expires_at?fmtAbs(a.expires_at):I[lang].expNever;return `<div class="applyrow"><span class="applyinfo">#${a.id} ${esc(a.name||I[lang].applykey)} · ${_st} · ${I[lang].expires} ${_exp}${a.allowed_secrets?' · '+esc(a.allowed_secrets):''} · ${I[lang].calls} ${a.calls}</span>${applyExpBadge(a)}<button class="danger" onclick="revokeApply(${a.id},this)">${I[lang].revoke}</button></div>`}).join(""):`<div class="empty">${I[lang].applykey} · 0</div>`;
  let _cnt=akerr?'':I[lang].applycount.replace('{n}',mine.length);
  let _subbadge=applyHeadBadge(mine);
  return `<div class="subblock"><div class="subhead"><span class="subname"><b>${esc(x.username)}</b></span><span class="submeta">${_cnt}</span>${_subbadge}<button type="button" class="secondary subeditbtn" aria-expanded="false" data-name="${esc(x.username)}" onclick="toggleSub(this)"><span class="subeditlabel">${I[lang].subedit}</span> <span class="subeditarr">▾</span></button></div><div class="subbody"><div class="applyform"><label class="aklabel">${esc(I[lang].applyname)}</label><input class="ak-name" placeholder="${esc(I[lang].applyname)}" aria-label="${esc(I[lang].applyname)}"><label class="aklabel">${esc(I[lang].applyallowlabel)}</label><input class="ak-allow" placeholder="${esc(I[lang].applyallowph)}" aria-label="${esc(I[lang].applyallowph)}"><label class="aklabel">${esc(I[lang].applydayslabel)}</label><input class="ak-days" type="number" min="1" max="3650" value="90" aria-label="${esc(I[lang].applydayslabel)}"></div><button type="button" class="primary issuebtn" ${akerr?'disabled':''} data-name="${esc(x.username)}" onclick="issueApply(this.dataset.name,this)">${I[lang].issueapply}</button><div class="applyhead">${I[lang].applykey}</div><div class="applylist">${rows}</div><div class="subdanger"><button type="button" class="danger" data-name="${esc(x.username)}" onclick="delUser(this.dataset.name,this)">${I[lang].del}</button></div></div></div>`}).join(''):`<div class="empty">${I[lang].nosub}</div>`}
async function issueApply(name,btn){if(btn&&btn.disabled)return;
 let _blk=btn?btn.closest('.subblock'):null;
 let _name=_blk?_blk.querySelector('.ak-name').value.trim():'';
 let _allow=_blk?_blk.querySelector('.ak-allow').value.trim():'';
 let _days=_blk?parseInt(_blk.querySelector('.ak-days').value,10):90;
 if(!Number.isInteger(_days)||_days<1||_days>3650){toast(I[lang].requestfail);return}
 let _scope=_allow||I[lang].applyScopeAll;
 if(!await cfAsk(I[lang].cfissueapply.replace('{scope}',_scope).replace('{days}',_days),name,I[lang].issueapply))return;
 btn.disabled=true;
 let _body={expires_in_days:_days};if(_name)_body.name=_name;if(_allow)_body.allowed_secrets=_allow;
 try{let d=await api('POST','/api/users/'+encodeURIComponent(name)+'/apply-keys',_body);
  applyresult.innerHTML=`<div class="tokrhead"><b>${esc(name)} · ${I[lang].applykey}</b><button class="ghost" onclick="copyText(this)" data-t="${esc(d.apply_key)}">${I[lang].copy}</button></div><div class="tokrplain">${esc(d.apply_key)}</div><p class="sub">${I[lang].applygot}</p>`;
  toast(I[lang].applygot);await loadUsers();applyresult.scrollIntoView({block:'nearest'})}catch(e){toast(errorText(e))}finally{btn.disabled=false}}
async function revokeApply(id,btn){if(btn&&btn.disabled)return;if(!await cfAsk(I[lang].cfrevokeapply,'#'+id,I[lang].revoke))return;btn.disabled=true;
 try{await api('DELETE','/api/apply-keys/'+id);toast(I[lang].applyrevoked);await loadUsers()}catch(e){toast(errorText(e));btn.disabled=false}}
async function addUser(){let b=document.getElementById('usersave');if(b.disabled)return;b.disabled=true;
 try{await api('POST','/api/users',{username:newu.value.trim(),password:newp.value});newu.value='';newp.value='';toast(I[lang].subcreated);let _cb=document.getElementById('createsubbox');if(_cb)_cb.classList.remove('open');await refreshAfterSuccess(loadUsers)}catch(e){toast(errorText(e))}finally{b.disabled=false}}
async function delUser(name,btn){if(btn&&btn.disabled)return;if(!await cfAsk(I[lang].cfdelete,name,I[lang].del))return;if(btn)btn.disabled=true;
 try{await api('DELETE','/api/users/'+encodeURIComponent(name));toast(I[lang].subdeleted);await refreshAfterSuccess(loadUsers,load)}catch(e){toast(errorText(e));if(btn)btn.disabled=false}}
function startupFail(e){lerr.textContent=I[lang].startupfail;document.getElementById('retrybtn').style.display='block'}
async function retryShow(){document.getElementById('retrybtn').style.display='none';lerr.textContent='';try{await show()}catch(e){startupFail(e)}}
let cfResolve=null;
function cfAsk(msg,target,oklabel){return new Promise(res=>{cfResolve=res;
 document.getElementById('cf-title').textContent=I[lang].confirmTitle;
 let m=document.getElementById('cfmsg');m.textContent=msg;
 if(target){let b=document.createElement('b');b.textContent=' '+target;m.appendChild(b)}
 let ok=document.getElementById('cfok');ok.textContent=oklabel||I[lang].del;
 let _cf=document.getElementById('cfdlg');if(!_cf.open)_cf.showModal();document.getElementById('cfcancel').focus()})}
function cfDone(v){let d=document.getElementById('cfdlg');if(d.open)d.close();if(cfResolve){let r=cfResolve;cfResolve=null;r(v)}}
document.getElementById('cfok').addEventListener('click',()=>cfDone(true));
document.getElementById('cfcancel').addEventListener('click',()=>cfDone(false));
document.getElementById('cfdlg').addEventListener('cancel',()=>{if(cfResolve){let r=cfResolve;cfResolve=null;r(false)}});
document.getElementById('cfdlg').addEventListener('click',e=>{if(e.target.id=='cfdlg')cfDone(false)});
applyLang();show().catch(startupFail)
</script></body></html>"""

def _secure_db_perms():
    for p in (DB_PATH, DB_PATH + "-wal", DB_PATH + "-shm"):
        try: os.chmod(p, 0o600)
        except OSError: pass

_PRE_IMPORT_RE = re.compile(r"^okey\.db\.pre-import-\d{8}-\d{6}-[0-9a-f]{6}\.db$")
def _prune_pre_import_snapshots(keep=5):
    # Keep only the newest N auto rollback snapshots; never touch manual
    # backups or any file not matching the exact generated name pattern.
    try:
        names = [n for n in os.listdir(DATA_DIR) if _PRE_IMPORT_RE.fullmatch(n)]
        def _key(n):
            try: st = os.stat(os.path.join(DATA_DIR, n))
            except OSError: return (0, n)
            return (st.st_mtime, n)
        names.sort(key=_key, reverse=True)
        for n in names[keep:]:
            for suf in ("", "-wal", "-shm"):
                try: os.unlink(os.path.join(DATA_DIR, n + suf))
                except OSError: pass
    except OSError:
        pass

init_db()
_secure_db_perms()
_prune_pre_import_snapshots(5)

def _verify_master_key():
    # A wrong master.key must not start silently: new secrets would be
    # encrypted under it while old ones become orphans (mixed-key DB).
    # Exception: no users yet (first-run setup may still adopt the old
    # key for a restored backup), so only refuse once an account exists.
    c = db()
    try:
        if not c.execute("SELECT 1 FROM users LIMIT 1").fetchone(): return
        rows = c.execute("""SELECT s.*, p.name AS _project_name FROM secrets s
          LEFT JOIN projects p ON p.id=s.project_id""").fetchall()
    finally: c.close()
    for row in rows:
        try: decrypt(row["_project_name"] or "", row)
        except Exception:
            raise RuntimeError(
                "master key cannot decrypt existing secrets; refusing to "
                "start (restore the correct secrets/master.key)")
_verify_master_key()

if __name__ == "__main__":
    from waitress import serve
    serve(app, host=os.environ.get("HOST","0.0.0.0"), port=int(os.environ.get("PORT","8210")), threads=int(os.environ.get("THREADS","32")))
