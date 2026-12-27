import os, json, time, hmac, hashlib, secrets as pysecrets, sqlite3, ipaddress, socket, re, base64, threading, tempfile
from collections import OrderedDict
from urllib.parse import quote as urlquote, quote_plus
import shlex
from urllib.parse import urlparse, parse_qsl, urlencode, urlunparse
from flask import Flask, request, jsonify, Response, redirect, make_response, abort, g
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import httpx

DATA_DIR = os.environ.get("DATA_DIR", "/data")
DB_PATH = os.path.join(DATA_DIR, "okey.db")
_OLD_DB = os.path.join(DATA_DIR, "kksecret.db")
if not os.path.exists(DB_PATH) and os.path.exists(_OLD_DB):
    DB_PATH = _OLD_DB
MASTER_KEY_FILE = os.environ.get("MASTER_KEY_FILE", "/run/secrets/master.key")
UPSTREAM_PROXY = os.environ.get("UPSTREAM_PROXY", "")
NTFY_URL = os.environ.get("NTFY_URL", "").rstrip("/")  # empty = notifications off
NTFY_TOPIC = os.environ.get("NTFY_TOPIC", "alerts")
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
      key_name TEXT NOT NULL, ciphertext BLOB NOT NULL, nonce BLOB NOT NULL, last4 TEXT NOT NULL,
      allowed_domains TEXT NOT NULL DEFAULT '', inject_type TEXT NOT NULL DEFAULT 'bearer',
      inject_name TEXT NOT NULL DEFAULT 'Authorization', created INTEGER NOT NULL, updated INTEGER NOT NULL,
      allow_fetch INTEGER NOT NULL DEFAULT 0, last_used INTEGER, aad_scope TEXT NOT NULL DEFAULT '',
      aad_key TEXT NOT NULL DEFAULT '');
    CREATE TABLE IF NOT EXISTS tokens(id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
      secret_id INTEGER REFERENCES secrets(id) ON DELETE CASCADE,
      token_hash TEXT UNIQUE NOT NULL, name TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
      created_by TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active');
    CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL,
      action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '', prev_hash TEXT NOT NULL DEFAULT '', hash TEXT NOT NULL DEFAULT '');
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
          key_name TEXT NOT NULL, ciphertext BLOB NOT NULL, nonce BLOB NOT NULL, last4 TEXT NOT NULL,
          allowed_domains TEXT NOT NULL DEFAULT '', inject_type TEXT NOT NULL DEFAULT 'bearer',
          inject_name TEXT NOT NULL DEFAULT 'Authorization', created INTEGER NOT NULL, updated INTEGER NOT NULL,
          allow_fetch INTEGER NOT NULL DEFAULT 0, last_used INTEGER, aad_scope TEXT NOT NULL DEFAULT '',
          aad_key TEXT NOT NULL DEFAULT '');
        INSERT INTO secrets_new SELECT id,project_id,key_name,ciphertext,nonce,last4,allowed_domains,
          inject_type,inject_name,created,updated,allow_fetch,last_used,aad_scope,aad_key FROM secrets;
        DROP TABLE secrets; ALTER TABLE secrets_new RENAME TO secrets;
        CREATE TABLE tokens_new(id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
          secret_id INTEGER REFERENCES secrets(id) ON DELETE CASCADE,
          token_hash TEXT UNIQUE NOT NULL, name TEXT NOT NULL DEFAULT '', created INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
          created_by TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'active');
        INSERT INTO tokens_new SELECT id,project_id,secret_id,token_hash,name,created,revoked,created_by,status FROM tokens;
        DROP TABLE tokens; ALTER TABLE tokens_new RENAME TO tokens;
        """)
        c.execute("PRAGMA foreign_keys=ON")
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

def _notify_send(message):
    # ntfy push to the admin; any failure is swallowed (never blocks the op)
    if not NTFY_URL: return
    try:
        headers = {"Title": "🔑 Okey 待审批", "Priority": "4", "Tags": "approval",
                   "Click": "http://<your-server-ip>:8210/"}
        if NTFY_AUTH:
            headers["Authorization"] = "Basic " + base64.b64encode(NTFY_AUTH.encode()).decode()
        httpx.post(f"{NTFY_URL}/{NTFY_TOPIC}", content=message.encode(),
                   headers=headers, timeout=5.0)
    except Exception:
        pass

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
            if lst: _rl_put(key, lst, now)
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
    v = request.cookies.get("session", "")
    parts = v.rsplit(".", 3)
    if len(parts) != 4: return None
    username, ver, exp, sig = parts
    payload = f"{username}.{ver}.{exp}"
    good = hmac.new(SIGN_KEY, payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, good): return None
    try: expires = int(exp)
    except (TypeError, ValueError, OverflowError): return None
    if expires < time.time(): return None
    c=db(); r=c.execute("SELECT session_version FROM users WHERE username=?",(username,)).fetchone(); c.close()
    if not r or str(r[0]) != ver: return None
    return username

def require_user():
    u = current_user()
    if not u: abort(401)
    if request.method in ("POST","PUT","DELETE"):
        csrf = request.headers.get("X-CSRF-Token","")
        cookie = request.cookies.get("csrf","")
        if not cookie or not hmac.compare_digest(csrf, cookie): abort(403)
    return u

def require_admin():
    u = require_user()
    if user_role(u) != "admin": abort(403)
    return u

def err(msg, code=400):
    return jsonify({"error": msg}), code

@app.errorhandler(413)
def too_large(e): return err("body too large", 413)
@app.errorhandler(401)
def unauth(e): return err("unauthorized", 401)
@app.errorhandler(403)
def forb(e): return err("forbidden", 403)
@app.errorhandler(404)
def nf(e): return err("not found", 404)

@app.after_request
def sec_headers(resp):
    resp.headers["X-Content-Type-Options"]="nosniff"
    resp.headers["X-Frame-Options"]="DENY"
    resp.headers["Referrer-Policy"]="no-referrer"
    resp.headers["Content-Security-Policy"]="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'"
    resp.headers["Cache-Control"]="no-store"
    return resp

@app.route("/healthz")
def healthz(): return jsonify({"ok": True})

def auth_response(username, extra=None, ver=None):
    body = {"ok": True, "user": username}
    if extra: body.update(extra)
    resp = make_response(jsonify(body))
    resp.set_cookie("session", sign_session(username, ver), httponly=True, samesite="Strict", max_age=SESSION_TTL, path="/")
    resp.set_cookie("csrf", pysecrets.token_urlsafe(24), httponly=False, samesite="Strict", max_age=SESSION_TTL, path="/")
    return resp

@app.route("/api/setup", methods=["POST"])
def setup():
    # First-run only: whoever registers first becomes the admin.
    # Once any user exists this endpoint is closed for good.
    if not rate_ok("setup:"+request.remote_addr, 10, 300): return err("too many attempts", 429)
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
            c.commit()
        finally:
            c.close()
        audit_ok = audit(username, "admin_create")
        if supplied_mk is not None:
            # User supplied the old key themselves: never echo it back.
            audit_ok = audit(username, "master_key_imported") and audit_ok
            return auth_response(username,
                None if audit_ok else {"warning": "audit unavailable"})
        # Show the master key exactly once, in this setup response only, so
        # the admin can store it separately for backup decryption. No
        # endpoint ever returns it again; the audit records that it was
        # shown, never the value. If the audit write fails, still show it
        # (this is the only chance) but warn explicitly instead of silently
        # returning no key.
        extra = {"master_key": MK.hex()}
        if not audit(username, "master_key_shown") or not audit_ok:
            extra["warning"] = "master key shown but audit unavailable"
        return auth_response(username, extra)

@app.route("/api/login", methods=["POST"])
def login():
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict) or not isinstance(d.get("username"), str) or not isinstance(d.get("password"), str):
        return err("invalid credentials", 401)
    username = d["username"].strip()
    ip_key = "login-ip:" + (request.remote_addr or "")
    acct_key = "login:" + (request.remote_addr or "") + ":" + username[:64]
    # Reserve atomically before verifying; success un-records, so only
    # failures count but concurrent failures cannot overshoot the limit.
    reservation = rate_reserve([(acct_key, 10), (ip_key, 30)], 300)
    if not reservation:
        return err("too many attempts", 429)
    if len(d["password"]) > MAX_PW_LEN:
        audit(username[:64] or "unknown", "login_failed")
        return err("invalid credentials", 401)
    c = db(); row = c.execute("SELECT pw_hash,session_version FROM users WHERE username=?", (username,)).fetchone(); c.close()
    try:
        argon_verify(row["pw_hash"] if row else DUMMY_HASH, d["password"])
        if not row: raise VerifyMismatchError()
    except Exception:
        audit(username[:64] or "unknown", "login_failed")
        return err("invalid credentials", 401)
    rate_unrecord(acct_key, reservation); rate_unrecord(ip_key, reservation)
    if not audit(username, "login"):
        return err("audit unavailable", 503)
    # Sign with the version captured before verify: if the password was
    # changed (version bumped) while verifying, this session is born
    # invalid instead of silently surviving the revocation.
    return auth_response(username, ver=row["session_version"])

@app.route("/api/logout", methods=["POST"])
def logout():
    u = require_user()
    c=db(); c.execute("UPDATE users SET session_version=session_version+1 WHERE username=?",(u,)); c.commit(); c.close()
    resp = make_response(jsonify({"ok": True}))
    resp.delete_cookie("session"); resp.delete_cookie("csrf")
    return resp

@app.route("/api/me")
def me():
    u = current_user()
    return jsonify({"user": u, "role": user_role(u), "needs_setup": not has_any_user()})

@app.route("/api/password", methods=["POST"])
def change_pw():
    u = require_user()
    d = request.get_json(silent=True) or {}
    if not isinstance(d, dict) or not isinstance(d.get("old_password"), str) or not isinstance(d.get("new_password"), str):
        return err("invalid password")
    if len(d["new_password"]) < 8: return err("password too short")
    if len(d["new_password"]) > MAX_PW_LEN or len(d["old_password"]) > MAX_PW_LEN: return err("password too long")
    # failed old-password guesses are rate-limited per user+IP and audited
    rl_key = "pwchange:" + (request.remote_addr or "") + ":" + u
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
        c.execute("""INSERT INTO secrets(project_id,key_name,ciphertext,nonce,last4,allowed_domains,inject_type,inject_name,created,updated,aad_scope,aad_key)
          VALUES(NULL,?,?,?,?,?,?,?,?,?,'',?) ON CONFLICT(key_name) DO UPDATE SET ciphertext=excluded.ciphertext,
          nonce=excluded.nonce,last4=excluded.last4,allowed_domains=excluded.allowed_domains,
          inject_type=excluded.inject_type,inject_name=excluded.inject_name,updated=excluded.updated,
          aad_scope='',aad_key=excluded.aad_key""",
          (key,ct,nonce,(val[-4:] if len(val)>8 else '****'),domains,d.get("inject_type","bearer"),
           inject_name,now,now,key))
        if not _audit_or_rollback(c, u, "secret_upsert", key):
            return err("audit unavailable", 503)
        c.commit(); c.close()
        return jsonify({"ok": True})
    admin = user_role(u) == "admin"
    rows = c.execute("SELECT id,key_name,last4,allowed_domains,inject_type,inject_name,updated,allow_fetch,last_used FROM secrets ORDER BY key_name").fetchall()
    toks = c.execute("SELECT id,secret_id,name,created,revoked,created_by,status FROM tokens WHERE secret_id IS NOT NULL ORDER BY id DESC").fetchall()
    c.close()
    by_secret = {}
    for t in toks:
        if not admin and t["created_by"] != u: continue  # sub-accounts see only own tokens
        by_secret.setdefault(t["secret_id"], []).append(dict(t))
    out = []
    for r in rows:
        d = dict(r)
        if not admin: d.pop("last4", None)  # sub-accounts never see value hints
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
    cur = c.execute("INSERT INTO tokens(project_id,secret_id,token_hash,name,created,created_by,status) VALUES(NULL,?,?,?,?,?,?)",
              (sid, hashlib.sha256(tok.encode()).hexdigest(), note, int(time.time()), u, status))
    tid_new = cur.lastrowid
    if not _audit_or_rollback(c, u, "token_create",
                              f"{row['key_name']} ({note})" if note else row["key_name"]):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    if sub: notify_token_created(u, row["key_name"], note)
    return jsonify({"token": tok, "token_id": tid_new, "key_name": row["key_name"], "allowed_domains": row["allowed_domains"], "status": status})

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
    u = require_admin(); c = db()
    row = c.execute("SELECT t.status,t.created_by,s.key_name FROM tokens t LEFT JOIN secrets s ON s.id=t.secret_id WHERE t.id=?",(tid,)).fetchone()
    if not row: c.close(); return err("not found",404)
    if row["status"] != "pending": c.close(); return err("not pending",409)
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
    u = require_admin(); c = db()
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
    u = require_user(); c = db()
    row = c.execute("""SELECT t.id,t.name,t.created,t.revoked,t.created_by,t.status,s.key_name
      FROM tokens t LEFT JOIN secrets s ON s.id=t.secret_id WHERE t.id=?""",(tid,)).fetchone(); c.close()
    if not row: return err("not found",404)
    if user_role(u) != "admin" and row["created_by"] != u: abort(403)
    return jsonify(dict(row))

@app.route("/api/my/tokens")
def my_tokens():
    u = require_user(); c = db()
    rows = c.execute("""SELECT t.id,t.name,t.created,t.revoked,t.created_by,t.status,s.key_name
      FROM tokens t LEFT JOIN secrets s ON s.id=t.secret_id
      WHERE t.created_by=? ORDER BY t.id DESC""",(u,)).fetchall(); c.close()
    return jsonify([dict(r) for r in rows])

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
    resp = Response(HELP_TEXT_ZH if lang == "zh" else HELP_TEXT_EN,
                    mimetype="text/plain; charset=utf-8")
    resp.headers["Content-Language"] = "zh-CN" if lang == "zh" else "en"
    resp.headers["Vary"] = "Accept-Language"
    return resp

HELP_TEXT_EN = """Okey - AI integration guide
============================
Base: http://<your-server-ip>:8210 (LAN) or http://<your-tailnet-ip>:8210 (tailnet)
Language: English by default; send "Accept-Language: zh" or ?lang=zh for Chinese.

1. Log in (sub-account or admin)
   POST /api/login  {"username":"<name>","password":"<pw>"}
   Response sets cookies: session (HttpOnly) + csrf (readable).
   Keep cookies; send header X-CSRF-Token: <csrf cookie value> on all POST/PUT/DELETE.
   Session lasts 3h. GET /api/me -> {"user":..,"role":"admin"|"sub","needs_setup":false}

2. List secrets
   GET /api/secrets -> [{id,key_name,allowed_domains,inject_type,last_used,tokens:[...]}]
   Sub-accounts do not see secret values or last4.

3. Create a token (per secret)
   POST /api/secrets/<secret_id>/tokens  {"name":"note: who for"}
   -> {"token":"kks_...","key_name":..,"allowed_domains":..,"status":"pending"|"active"}
   Token is shown ONCE; save it. Admin tokens are active immediately.
   Sub-account tokens are "pending" until the admin approves (ntfy notified).
   A pending/rejected token cannot call anything yet.

4. Check approval status (poll every ~30s, do not spam)
   GET /api/my/tokens -> your tokens with status: pending | active | rejected
   GET /api/tokens/<token_id> -> single token status
   Only status=active (and revoked=0) can call. If rejected, stop and tell the human.

5. Proxy call (secret never leaves Okey)
   POST /v1/proxy
   Header: Authorization: Bearer <token>
   Body: {"secret":"<key_name>","url":"https://<allowed-domain>/path",
          "method":"GET"|"POST"|"PUT"|"PATCH"|"DELETE"|"HEAD",
          "headers":{...optional}, "body":{...} or "string" (optional)}
   Okey checks the domain allowlist, injects the real secret, forwards,
   and redacts the secret from the response. Response = upstream response.
   Errors: 400 bad request (url must be https:// - http:// is rejected), 401 bad/inactive token,
   403 domain not allowed or token bound to another secret, 404 secret not found.
   Sub-account tokens are proxy-only: GET /v1/secrets (plaintext fetch) is admin-token only.

6. Revoke your own token
   DELETE /api/tokens/<token_id>  (with session cookie + X-CSRF-Token)

Rules for AI: never print tokens or secrets into logs/chat beyond the one
creation response; one token per secret; if status stays pending, wait for
the human admin to approve in the Okey UI.
"""

HELP_TEXT_ZH = """Okey - AI 调用说明
============================
地址: http://<your-server-ip>:8210 (局域网) 或 http://<your-tailnet-ip>:8210 (尾网)
语言: 默认英文; 带请求头 "Accept-Language: zh" 或 ?lang=zh 返回中文, ?lang=en 返回英文。

1. 登录 (分账号或主账号)
   POST /api/login  {"username":"<账号>","password":"<密码>"}
   响应设置 cookie: session (HttpOnly) + csrf (可读)。
   保存 cookie; 所有 POST/PUT/DELETE 带请求头 X-CSRF-Token: <csrf cookie 值>。
   会话有效期 3 小时。GET /api/me -> {"user":..,"role":"admin"|"sub","needs_setup":false}

2. 看密钥列表
   GET /api/secrets -> [{id,key_name,allowed_domains,inject_type,last_used,tokens:[...]}]
   分账号看不到密钥值和末 4 位。

3. 建令牌 (一把密钥一个令牌)
   POST /api/secrets/<secret_id>/tokens  {"name":"备注: 给谁用"}
   -> {"token":"kks_...","key_name":..,"allowed_domains":..,"status":"pending"|"active"}
   令牌只显示一次, 请保存。主账号令牌立即生效。
   分账号令牌先是 pending 待审批, 主账号会收到 ntfy 通知, 批准后才生效。
   pending/rejected 的令牌不能调用。

4. 查审批状态 (约 30 秒查一次, 不要刷)
   GET /api/my/tokens -> 自己的令牌和状态: pending | active | rejected
   GET /api/tokens/<token_id> -> 单个令牌状态
   只有 status=active 且 revoked=0 能调用。被拒绝就停下告诉管理员。

5. 代理调用 (密钥不出 Okey)
   POST /v1/proxy
   请求头: Authorization: Bearer <token>
   请求体: {"secret":"<key_name>","url":"https://<白名单域名>/path",
          "method":"GET"|"POST"|"PUT"|"PATCH"|"DELETE"|"HEAD",
          "headers":{...可选}, "body":{...} 或 "字符串" (可选)}
   Okey 检查域名白名单, 注入真密钥, 转发请求, 并把响应里出现的密钥打码。
   响应就是上游响应。
   错误: 400 请求不合法 (url 必须是 https://, http:// 会被拒绝), 401 令牌无效或未生效,
   403 域名不在白名单或令牌绑的是别的密钥, 404 密钥不存在。
   分账号令牌只能代理调用: GET /v1/secrets (明文取用) 只有主账号令牌能用。

6. 吊销自己的令牌
   DELETE /api/tokens/<token_id>  (带 session cookie + X-CSRF-Token)

AI 规矩: 除建令牌那一次响应外, 不要把令牌或密钥打印到日志/聊天里;
一把密钥一个令牌; 状态一直 pending 就等管理员在 Okey 界面批准。
"""

HELP_TEXT = HELP_TEXT_EN

_BACKUP_TABLES = ("users", "projects", "secrets", "tokens", "audit")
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
        if fh.read(16) != b"SQLite format 3\x00":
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
            allowed = {"users", "projects", "secrets", "tokens", "audit", "okey_meta"}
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
                           "revoked": "INTEGER", "created_by": "TEXT", "status": "TEXT"},
                "audit": {"id": "INTEGER", "ts": "INTEGER", "actor": "TEXT", "action": "TEXT",
                          "detail": "TEXT", "prev_hash": "TEXT", "hash": "TEXT"},
                "okey_meta": {"key": "TEXT", "value": "TEXT"},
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
                "secrets": {"id", "key_name", "ciphertext", "nonce", "last4",
                            "allowed_domains", "inject_type", "inject_name",
                            "created", "updated"},
                "tokens": {"id", "token_hash", "name", "created", "revoked"},
                "audit": {"id", "ts", "actor", "action", "detail",
                          "prev_hash", "hash"},
            }
            if "projects" in tables:
                required["projects"] = {"id", "name", "allow_fetch", "created"}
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
            # secrets: types, domains, key-name shape (legacy hyphen names
            # allowed; whitespace/control/'=' would break env export)
            scols = cols("secrets"); secret_ids = set(); seen_keys = set()
            rows = c.execute("SELECT * FROM secrets").fetchall()
            for row in rows:
                if not is_int(row["id"]) or row["id"] in secret_ids: bad()
                secret_ids.add(row["id"])
                if not isinstance(row["key_name"], str) or len(row["key_name"]) > 128 \
                        or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]*", row["key_name"]) \
                        or row["key_name"] in seen_keys: bad()
                seen_keys.add(row["key_name"])
                if not isinstance(row["nonce"], bytes) or len(row["nonce"]) != 12 \
                        or not isinstance(row["ciphertext"], bytes) or len(row["ciphertext"]) < 16 \
                        or not isinstance(row["last4"], str) or len(row["last4"]) > 4 \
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
            dst.close(); dst = None; src.close(); src = None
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
    c.execute("DELETE FROM users WHERE username=? AND role='sub'", (username,))
    if not _audit_or_rollback(c, u, "subaccount_delete",
                              f"{username} (revoked {n} tokens)"):
        return err("audit unavailable", 503)
    c.commit(); c.close()
    return jsonify({"ok": True, "revoked_tokens": n})

@app.route("/api/audit")
def audit_list():
    require_admin(); c = db()
    if "page" not in request.args and "per_page" not in request.args:
        rows = c.execute("SELECT id,ts,actor,action,detail FROM audit ORDER BY id DESC LIMIT 100").fetchall(); c.close()
        return jsonify([dict(r) for r in rows])
    try:
        page = int(request.args.get("page", "1")); per_page = int(request.args.get("per_page", "50"))
    except ValueError:
        c.close(); return err("invalid page")
    page = max(1, page); per_page = min(100, max(10, per_page))
    total = c.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
    pages = max(1, (total + per_page - 1) // per_page); page = min(page, pages)
    rows = c.execute("SELECT id,ts,actor,action,detail FROM audit ORDER BY id DESC LIMIT ? OFFSET ?",
                     (per_page, (page - 1) * per_page)).fetchall(); c.close()
    return jsonify({"items": [dict(r) for r in rows], "total": total,
                    "page": page, "per_page": per_page, "pages": pages})

def csv_safe(value):
    # Neutralize spreadsheet formula injection: actor/detail are attacker-
    # influenced (failed-login usernames, token notes) and the export is
    # opened in Excel/LibreOffice. csv quoting alone does not stop formulas.
    s = "" if value is None else str(value)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s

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
          p.name AS project_name, p.allow_fetch AS project_allow_fetch
          FROM tokens t LEFT JOIN projects p ON p.id=t.project_id
          WHERE t.token_hash=? AND t.revoked=0 AND t.status='active' AND t.secret_id IS NOT NULL""", (hashlib.sha256(tok.encode()).hexdigest(),)).fetchone()
        c.close()
    if not row:
        if not rate_ok("v1fail:" + (request.remote_addr or ""), 60, 60): abort(429)
        return None
    if not rate_ok("tok:"+hashlib.sha256(tok.encode()).hexdigest()[:16], 600, 60): abort(429)
    return row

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

_HTTP_CLIENT = None
def http_client():
    # module-level singleton: reuse connection pool across proxy requests
    # (httpx.Client is thread-safe); never closed per-request
    global _HTTP_CLIENT
    if _HTTP_CLIENT is None:
        _HTTP_CLIENT = httpx.Client(proxy=UPSTREAM_PROXY or None, trust_env=False,
            timeout=httpx.Timeout(120.0, connect=15.0), follow_redirects=False)
    return _HTTP_CLIENT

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
            not re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", k)
            for k, v in raw_headers.items()):
        return err("invalid headers")
    body = d.get("body")
    if body is not None and not isinstance(body, (dict,list,str)):
        return err("invalid body")
    if method not in ("GET","POST","PUT","PATCH","DELETE","HEAD"): return err("invalid method")
    parsed = urlparse(url)
    # https only: an http target would send the injected secret in plaintext
    if parsed.scheme != "https" or not parsed.hostname: return err("https url required")
    if parsed.username or parsed.password: return err("invalid url")
    try: port = parsed.port
    except ValueError: return err("invalid url")
    if port not in (None,443): return err("port not allowed",403)
    try:
        ip = ipaddress.ip_address(parsed.hostname)
        if not _ip_is_public(ip):
            return err("private target denied",403)
    except ValueError: pass
    if parsed.hostname in ("localhost",): return err("private target denied",403)
    row = token_secret(tok, key)
    if not row: return err("secret not found",404)
    if key and key != row["key_name"]: return err("secret not allowed for this token",403)
    key = row["key_name"]
    if not domain_allowed(parsed.hostname, row["allowed_domains"]):
        audit(token_actor(tok,row),"proxy_denied",f"{key} -> {parsed.hostname}")
        return err("domain not allowed",403)
    # Take the concurrency slots BEFORE DNS: getaddrinfo has no timeout,
    # so resolving first let 32 slow lookups occupy every waitress
    # thread, bypassing the per-token/global caps entirely.
    if not _PROXY_SEM.acquire(blocking=False):
        return err("too many concurrent proxy requests", 429)
    sem = _token_semaphore(tok["tid"])
    if not sem.acquire(blocking=False):
        _PROXY_SEM.release()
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
            infos = socket.getaddrinfo(parsed.hostname, port or 443, proto=socket.IPPROTO_TCP)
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
        headers = {k:v for k,v in raw_headers.items() if k.lower() not in HOP}
        inj_name = _inj if row["inject_type"] in ("bearer","header") else None
        if inj_name:
            headers = {k:v for k,v in headers.items() if k.lower() != inj_name.lower()}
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
            body = json.dumps(body).encode(); headers.setdefault("Content-Type","application/json")
        elif isinstance(body, str): body = body.encode()
        try: host_ascii = parsed.hostname.encode("idna").decode("ascii")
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
            client = http_client()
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
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Okey</title>
<style>
:root{color-scheme:light dark;--bg:#fafafa;--card:#fff;--text:#171717;--muted:#6b6b6b;--border:#e8e8e8;--input:#fff;--subtle:#f7f7f7;--hover:#fbfbfb;--accent:#171717;--accent-h:#333;--on-accent:#fff;--danger:#b42318;--danger-bg:#fff5f4;--ok:#287a4b;--radius:14px}
@media(prefers-color-scheme:dark){:root{--bg:#0a0a0a;--card:#111;--text:#f5f5f5;--muted:#a3a3a3;--border:#262626;--input:#0d0d0d;--subtle:#161616;--hover:#141414;--accent:#f5f5f5;--accent-h:#d4d4d4;--on-accent:#111;--danger:#f97066;--danger-bg:#241514;--ok:#6fbf8f}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{font-family:Inter,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;margin:0;background:var(--bg);color:var(--text);font-size:15px;line-height:1.6;letter-spacing:-.01em;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
::selection{background:var(--text);color:var(--bg)}
header{position:sticky;top:0;z-index:5;display:flex;justify-content:space-between;align-items:center;gap:16px;padding:16px max(32px,calc((100vw - 1040px)/2));background:color-mix(in srgb,var(--bg) 88%,transparent);border-bottom:1px solid var(--border);backdrop-filter:blur(14px);-webkit-backdrop-filter:blur(14px)}
header .brand{font-weight:650;font-size:18px;letter-spacing:-.035em}
header .actions{display:flex;gap:2px}
.iconbtn{background:transparent;color:var(--muted);border:0;border-radius:999px;padding:8px;cursor:pointer;display:inline-flex;transition:background .15s,color .15s}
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
dialog#keydlg,dialog#pwdlg,dialog#userdlg,dialog#mkdlg,dialog#importdlg{border:1px solid var(--border);border-radius:16px;background:var(--card);color:var(--text);padding:32px;width:min(480px,calc(100vw - 32px));max-height:min(760px,calc(100dvh - 32px));overflow-y:auto;overscroll-behavior:contain;scrollbar-width:thin;box-shadow:0 24px 64px rgba(0,0,0,.12)}
dialog#keydlg::backdrop,dialog#pwdlg::backdrop,dialog#userdlg::backdrop,dialog#mkdlg::backdrop,dialog#importdlg::backdrop{background:rgba(0,0,0,.32);backdrop-filter:blur(3px);-webkit-backdrop-filter:blur(3px)}
dialog#keydlg h3,dialog#pwdlg h3,dialog#userdlg h3,dialog#mkdlg h3,dialog#importdlg h3{font-size:17px;margin:0 0 8px}
.dlgbtns{display:flex;justify-content:flex-end;gap:8px;margin-top:28px;position:sticky;bottom:-32px;background:var(--card);padding:16px 0 2px}
.warn{color:var(--danger);font-size:14px;line-height:1.6;margin:0 0 18px}.warn p{margin:0 0 8px}.warn p:first-child{font-weight:600}.warn p:last-child{margin-bottom:0}
.logerror{color:var(--danger);padding:24px 2px;text-align:center}
#search{margin:0 0 8px;padding:10px 2px;background:transparent;border:0;border-bottom:1px solid var(--border);border-radius:0}
#search:focus{border-bottom-color:var(--text)}
.empty{color:var(--muted);font-size:14px;padding:52px 12px;text-align:center;line-height:1.8}
.tblwrap{overflow-x:auto;margin:0 -2px;padding:0 2px;scrollbar-width:thin}
table{width:100%;border-collapse:collapse;font-size:14px}
th{color:var(--muted);font-weight:550;font-size:11px;text-transform:uppercase;letter-spacing:.08em}
td,th{padding:16px 12px;border-bottom:1px solid var(--border);text-align:left;vertical-align:middle}
tbody tr:not(.tokrow):hover{background:var(--hover)}
th:last-child,tbody tr:not(.tokrow)>td:last-child{text-align:right;white-space:nowrap}
td.mono,code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;letter-spacing:-.02em;word-break:break-all}
td .ops,.item .ops{display:inline-flex;gap:6px;flex-wrap:wrap;justify-content:flex-end}
.tokrow td{background:var(--subtle);padding:20px 22px}
.item{display:flex;justify-content:space-between;align-items:center;gap:14px;padding:12px 2px;border-bottom:1px solid var(--border);font-size:14px}
.item small{color:var(--muted)}
.item .st-ok{color:var(--ok)}.item .st-no{color:var(--muted)}
.row{display:flex;gap:10px;align-items:center;margin-top:16px;flex-wrap:wrap}
.row input{flex:1;min-width:180px;margin:0}.row button{flex:none}
.toggle{display:flex;gap:10px;align-items:flex-start;font-size:13px;color:var(--muted);cursor:pointer;margin-top:18px}
.toggle input{width:auto;margin-top:3px;flex:none;accent-color:var(--text)}
.example{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:16px 18px;margin-top:16px}
.example pre{margin:8px 0;overflow-x:auto;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;line-height:1.65;white-space:pre-wrap;word-break:break-all}
.example .exhead{display:flex;justify-content:space-between;align-items:center;font-size:12px;color:var(--muted);margin-top:14px}
.example .exhead:first-child{margin-top:0}
.loghead{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:16px}
#alist{font-size:13px;color:var(--muted)}
#alist div{padding:11px 2px;border-bottom:1px solid var(--border);word-break:break-all}
#login{max-width:400px;margin:13vh auto 0;background:var(--card);border:1px solid var(--border);padding:40px;border-radius:16px}
#login .mainbtn{width:100%;padding:11px;margin-top:24px}
.mkrow{display:flex;gap:8px;align-items:center;margin:6px 0}.mkrow input{flex:1;min-width:0;margin:0}.mkrow label.mkpick{flex:none;cursor:pointer;border:1px solid var(--border);border-radius:999px;padding:8px 14px;font-size:13px;font-weight:550;color:var(--muted);white-space:nowrap;transition:border-color .15s,color .15s}.mkrow label.mkpick:hover{border-color:var(--muted);color:var(--text)}#smkfile{display:none}
#lerr{color:var(--danger);font-size:13px;min-height:20px;margin:12px 0 0}
#toast{position:fixed;inset:auto;left:50%;bottom:28px;margin:0;border:0;transform:translateX(-50%) translateY(12px);background:var(--text);color:var(--bg);padding:9px 16px;border-radius:999px;font-size:13px;opacity:0;pointer-events:none;transition:opacity .2s,transform .2s;z-index:2147483647;max-width:calc(100vw - 32px);text-align:center;box-shadow:0 12px 32px rgba(0,0,0,.14)}
#toast.show{opacity:1;transform:translateX(-50%) translateY(0)}
@media(max-width:640px){header{padding:12px 16px}header .brand{font-size:17px}.iconbtn{padding:8px}main{padding:28px 14px 56px}.card{padding:24px 18px;border-radius:12px;margin-bottom:14px}.cardhead{margin-bottom:18px}
.tblwrap{overflow:visible}table{min-width:0}thead{display:none}tbody tr:not(.tokrow){display:block;border:1px solid var(--border);border-radius:12px;padding:6px 14px;margin-bottom:12px;background:var(--card)}tbody tr:not(.tokrow)>td{display:grid;grid-template-columns:88px minmax(0,1fr);gap:12px;align-items:center;padding:10px 0;border-bottom:1px solid var(--border);text-align:left;word-break:break-word}tbody tr:not(.tokrow)>td::before{content:attr(data-label);color:var(--muted);font-size:11px;font-weight:550;text-transform:uppercase;letter-spacing:.06em}tbody tr:not(.tokrow)>td:last-child{display:block;border-bottom:0;padding:12px 0}tbody tr:not(.tokrow)>td:last-child::before{content:none}td .ops{display:flex;justify-content:flex-start}td .ops button{min-height:40px;padding:8px 14px}
tbody tr.tokrow{display:block;border:1px solid var(--border);border-radius:12px;margin:-4px 0 12px;overflow:hidden}.tokrow td{display:block;padding:16px}.item{align-items:flex-start;flex-wrap:wrap}.item .ops{margin-left:auto}.item .ops button{min-height:40px}.row{align-items:stretch}.row input{min-width:0}.row button{padding-inline:14px;min-height:42px}dialog#keydlg,dialog#pwdlg,dialog#userdlg,dialog#mkdlg,dialog#importdlg{padding:26px 22px;border-radius:14px;max-height:calc(100dvh - 24px)}.dlgbtns{bottom:-26px;flex-wrap:wrap}.dlgbtns button{min-height:42px}#login{margin:9vh 16px 0;padding:32px 24px}input,select{font-size:16px}#search{font-size:16px}}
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
<div id="app" style="display:none"><header><span class="brand">Okey</span>
<span class="actions">
<button class="iconbtn" id="usersbtn" onclick="openUsers(this)" title="" style="display:none">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg></button>
<button class="iconbtn" id="logbtn" onclick="showLog()" title="">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg></button>
<button class="iconbtn" id="exportbtn" onclick="exportBackup()" title="">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg></button>
<button class="iconbtn" id="importbtn" onclick="openImport()" title="" style="display:none">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg></button>
<button class="iconbtn" id="pwbtn" onclick="changePw()" title="">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21 2-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4"/></svg></button>
<button class="iconbtn" id="logoutbtn" onclick="logout()" title="">
<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg></button>
</span></header>
<main>
<div id="mainview">
<section class="card" id="pendingcard" style="display:none"><div class="cardhead"><h3 data-i="pendinglist"></h3></div><div id="plist"></div></section>
<section class="card"><div class="cardhead"><h3 data-i="secrets"></h3>
<button id="addbtn" onclick="openAdd()" data-i="addkey"></button></div>
<label class="sr-only" for="search" data-i="search"></label>
<input id="search" oninput="renderSecrets()" placeholder="">
<div class="tblwrap"><table><thead><tr><th data-i="key"></th><th data-i="value"></th><th data-i="domains"></th><th data-i="inject"></th><th data-i="lastused"></th><th></th></tr></thead>
<tbody id="slist"></tbody></table></div>
<div id="sempty" class="empty" style="display:none"></div>
</section>
</div>
<div id="logview" style="display:none">
<section class="card"><div class="loghead"><h3 data-i="audit" style="margin:0"></h3><span class="ops"><button class="ghost" onclick="exportAudit()" data-i="exportlog"></button><button class="ghost" onclick="showMain()" data-i="back"></button></span></div><div id="auditstatus" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></div><div id="alist" aria-busy="false"></div><div class="loghead" style="margin:16px 0 0"><button class="ghost" id="aprev" onclick="loadAudit(auditPage-1)" data-i="prevpage"></button><span id="apageinfo"></span><button class="ghost" id="anext" onclick="loadAudit(auditPage+1)" data-i="nextpage"></button></div></section>
</div>
</main></div>
<dialog id="keydlg" aria-labelledby="dlgtitle">
<h3 id="dlgtitle"></h3>
<label class="fl" for="skey" data-i="key"></label><input id="skey" placeholder="OPENROUTER_KEY" oninput="syncEdit()">
<label class="fl" for="sval" data-i="value"></label><input id="sval" type="password" placeholder="sk-..." autocomplete="off">
<label class="fl" for="sdom" data-i="domains"></label><input id="sdom" placeholder="api.openrouter.ai">
<label class="fl" for="sinj" data-i="inject"></label>
<select id="sinj" onchange="syncInjName()"><option value="bearer" selected>Bearer</option><option value="header">Header</option><option value="query">Query</option></select>
<label class="fl" for="sinjname" data-i="injectname"></label><input id="sinjname" value="Authorization" placeholder="Authorization / X-API-Key / api_key">
<div class="dlgbtns"><button class="ghost" onclick="closeDlg()" data-i="cancel"></button>
<button id="keysave" onclick="addSecret()" data-i="save"></button></div>
</dialog>
<dialog id="pwdlg" aria-labelledby="pwdlg-title">
<h3 id="pwdlg-title" data-i="changepw"></h3>
<label class="fl" for="pwold" data-i="oldpw"></label><input id="pwold" type="password" autocomplete="current-password">
<label class="fl" for="pwnew" data-i="newpw"></label><input id="pwnew" type="password" autocomplete="new-password" onkeydown="if(event.key=='Enter')submitPw()">
<div class="dlgbtns"><button class="ghost" onclick="document.getElementById('pwdlg').close()" data-i="cancel"></button>
<button id="pwsave" onclick="submitPw()" data-i="save"></button></div>
</dialog>
<dialog id="userdlg" aria-labelledby="userdlg-title">
<h3 id="userdlg-title" data-i="subaccounts"></h3>
<div id="ulist"></div>
<label class="fl" for="newu" data-i="username"></label><input id="newu" autocomplete="off">
<label class="fl" for="newp" data-i="password"></label><input id="newp" type="password" autocomplete="new-password" onkeydown="if(event.key=='Enter')addUser()">
<div class="dlgbtns"><button class="ghost" onclick="document.getElementById('userdlg').close()" data-i="cancel"></button>
<button id="usersave" onclick="addUser()" data-i="createsub"></button></div>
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
<div id="toast" popover="manual" role="status" aria-live="polite" aria-atomic="true"></div>
<script>
let lang=(navigator.language||'').toLowerCase().startsWith('zh')?'zh':'en',secrets=[],needsSetup=false,authKnown=false,openTok=null,newTok={},autoFill=false,filledDom=null,role=null,auditPage=1,auditPages=1;function isAdmin(){return role=='admin'}
const I={zh:{subtitle:'程序拿令牌调用，密钥不出软件',setupsub:'首次创建管理员',confirmpw:'确认密码',createadmin:'创建管理员',pwshort:'密码至少 8 位',pwmismatch:'两次密码不一致',needuser:'请填写用户名',username:'用户名',password:'密码',login:'登录',logout:'退出登录',changepw:'改密码',export:'导出备份',secrets:'密钥',search:'搜索键名…',key:'键名',value:'值',domains:'允许域名',inject:'注入方式',injectname:'自定义注入字段名',backupfile:'备份文件',loading:'加载中…',auditloaded:'审计日志已加载',networkfail:'网络请求失败，请检查网络后重试',requestfail:'请求失败，请重试',startupfail:'无法加载 Okey，请检查网络后刷新页面',lastused:'最近使用',never:'从未',addsecret:'添加 / 更新',addkey:'添加 Key',edit:'编辑',cancel:'取消',editvalue:'留空不改',save:'保存',tokens:'令牌',gentoken:'生成令牌',noteph:'备注：给谁用',audit:'审计日志',back:'返回',revoke:'吊销',del:'删除',newpw:'新密码（至少8位）',oldpw:'旧密码',nosecret:'还没有密钥，点「添加 Key」。',nomatch:'没有匹配的密钥',notoken:'还没有令牌',noaudit:'暂无日志',saved:'已保存',deleted:'已删除',revoked:'已吊销',tokengot:'令牌只显示一次，请复制',pwok:'密码已修改',confirmdel:'确定删除？',active:'有效',revokedst:'已吊销',allowfetch:'允许取用（默认关）',copy:'复制',copied:'已复制',exportnote:'备份含元数据，按敏感文件保管。主密钥单独保管，恢复需两者齐全。',callcurl:'curl 调用',callpy:'Python 调用',subaccounts:'分账号',createsub:'创建分账号',nosub:'还没有分账号',subcreated:'分账号已创建',subdeleted:'分账号已删除，令牌已吊销',pendinglist:'待审批令牌',approve:'批准',reject:'拒绝',pending:'待审批',rejected:'已拒绝',approved:'已批准',fetchon:'允许取用',fetchoff:'不取用',pendingnote:'待审批，批准后才能调用',applied:'申请',exportlog:'导出日志',prevpage:'上一页',nextpage:'下一页',mktitle:'主密钥（只显示这一次）',mkwarn1:'这是解密备份用的主密钥，只显示这一次。',mkwarn2:'请单独保管，不要和备份放一起。丢了无法恢复备份，泄露等于所有密钥泄露。',mkwarn3:'恢复时把这串 64 位十六进制存为 secrets/master.key。',mksaved:'我已保存',mkold:'旧主密钥（选填，恢复备份用）',mkbad:'旧主密钥须为 64 位十六进制，或选 .key 文件',mkfile:'选 .key 文件',import:'导入备份',importwarn1:'导入会覆盖当前密钥、令牌和日志。',importwarn2:'备份里的已吊销令牌可能复活；创建者不是当前账号的令牌会被吊销。',importwarn3:'当前账号、密码和登录状态保留，备份里的账号不导入。恢复前会自动备份当前库。',importwarn4:'当前主密钥必须能解密备份，否则拒绝导入。',importgo:'导入恢复',importpick:'请选择备份文件',importok:'导入成功，正在刷新',importauditwarn:'导入成功，但审计日志写入失败，正在刷新',auditwarn:'审计日志写入失败',loadfail:'刷新失败，新令牌已显示在下方请先复制',tokoverwrite:'已有未复制的新令牌，生成新的会覆盖它，确定？',exportfail:'导出失败',logfail:'日志加载失败，请重试',refreshfail:'操作成功，但刷新失败，请手动刷新',retry:'重试',tokexpire:'登录已失效：新令牌未复制前请勿刷新页面，复制后重新登录'},
en:{subtitle:'Apps call with tokens; secrets stay here',setupsub:'Create the admin account',confirmpw:'Confirm password',createadmin:'Create admin',pwshort:'Password must be at least 8 characters',pwmismatch:'Passwords do not match',needuser:'Enter a username',username:'Username',password:'Password',login:'Login',logout:'Log out',changepw:'Change password',export:'Export backup',secrets:'Secrets',search:'Search keys…',key:'Key',value:'Value',domains:'Allowed domains',inject:'Inject via',injectname:'Custom header/query name',backupfile:'Backup file',loading:'Loading…',auditloaded:'Audit log loaded',networkfail:'Network request failed. Check your connection and try again.',requestfail:'Request failed. Please try again.',startupfail:'Could not load Okey. Check your connection, then refresh the page.',lastused:'Last used',never:'Never',addsecret:'Add / update',addkey:'Add Key',edit:'Edit',cancel:'Cancel',editvalue:'Leave blank to keep',save:'Save',tokens:'Tokens',gentoken:'Generate token',noteph:'Note: who for',audit:'Audit log',back:'Back',revoke:'Revoke',del:'Delete',newpw:'New password (8+)',oldpw:'Old password',nosecret:'No secrets yet. Click Add Key.',nomatch:'No matching secrets',notoken:'No tokens yet',noaudit:'No log entries',saved:'Saved',deleted:'Deleted',revoked:'Revoked',tokengot:'Shown once — copy it now',pwok:'Password changed',confirmdel:'Delete for sure?',active:'active',revokedst:'revoked',allowfetch:'Allow fetch (off by default)',copy:'Copy',copied:'Copied',exportnote:'Backup contains metadata; treat as sensitive. Keep the master key separately; restore needs both.',callcurl:'curl',callpy:'Python',subaccounts:'Sub-accounts',createsub:'Create sub-account',nosub:'No sub-accounts yet',subcreated:'Sub-account created',subdeleted:'Sub-account deleted, tokens revoked',pendinglist:'Pending tokens',approve:'Approve',reject:'Reject',pending:'pending',rejected:'rejected',approved:'Approved',fetchon:'fetch on',fetchoff:'fetch off',pendingnote:'Pending approval — usable after admin approves',applied:'applied',exportlog:'Export log',prevpage:'Previous',nextpage:'Next',mktitle:'Master key (shown only once)',mkwarn1:'This master key decrypts your backups. It is shown only once.',mkwarn2:'Store it separately from the backup. Losing it makes backups unrecoverable; leaking it exposes every secret.',mkwarn3:'To restore, save this 64-char hex string as secrets/master.key.',mksaved:'I saved it',mkold:'Old master key (optional, for restore)',mkbad:'Old master key must be 64 hex chars, or pick a .key file',mkfile:'Pick .key file',import:'Import backup',importwarn1:'Importing overwrites current secrets, tokens and log.',importwarn2:'Revoked tokens in the backup may come back; tokens whose creator is not a current account are revoked.',importwarn3:'Current accounts, passwords and login session are kept. Backup accounts are not imported, and the current database is auto-backed-up first.',importwarn4:'The current master key must decrypt the backup or the import is refused.',importgo:'Import & restore',importpick:'Choose a backup file',importok:'Imported, refreshing',importauditwarn:'Imported, but audit log write failed; refreshing',auditwarn:'Audit log write failed',loadfail:'Refresh failed — the new token is shown below, copy it first',tokoverwrite:'An uncopied new token is shown; generating another replaces it. Continue?',exportfail:'Export failed',logfail:'Could not load the log. Please retry.',refreshfail:'Done, but refresh failed. Please refresh manually.',retry:'Retry',tokexpire:'Session expired: copy the new token before refreshing, then log in again'}};
const ERROR_ZH={
  'allow_fetch must be boolean':'取用开关设置无效','audit unavailable':'审计日志暂不可用','backup file required':'请选择备份文件','backup file is corrupt':'备份文件已损坏','backup has no admin account':'备份中没有管理员账号','backup signature invalid':'备份签名无效','unsigned backup refused; re-export with the current version':'拒绝无签名备份，请用当前版本重新导出','invalid backup file':'备份文件无效','master key cannot decrypt this backup':'当前主密钥无法解密此备份','invalid allowed_domains':'允许域名格式无效','wildcard too broad':'通配域名范围过宽','invalid inject_name':'注入字段名无效','inject_name not allowed':'注入字段名不允许','body too large':'请求内容超过大小限制','cannot create pre-import snapshot':'无法创建导入前快照','cannot store master key':'无法保存主密钥','creator no longer exists':'令牌创建者已不存在','dns failed':'域名解析失败','domain not allowed':'域名不在允许列表中','fetch disabled for sub-account tokens':'分账号令牌禁止明文取用','fetch disabled for this project':'此项目未启用明文取用','fetch disabled for this secret':'此密钥未启用明文取用','forbidden':'无权限执行此操作','https url required':'仅允许 HTTPS 地址','import failed, current data restored':'导入失败，已恢复原数据','import in progress':'备份导入进行中','invalid body':'请求数据格式无效','invalid credentials':'用户名或密码错误','invalid headers':'请求头无效','invalid inject_name configured for this secret':'此密钥的注入字段配置无效','invalid inject_type':'注入方式无效','invalid key name':'密钥名无效','invalid master key':'主密钥格式无效','invalid method':'请求方法不允许','invalid page':'页码无效','invalid password':'密码格式无效','invalid request':'请求无效','invalid secret':'密钥无效','invalid token':'令牌无效','invalid url':'URL 无效','invalid username':'用户名无效','invalid username or password':'用户名或密码无效','key and value required':'请填写密钥名和值','maintenance in progress':'系统维护中，请稍后重试','master key does not decrypt existing secrets':'主密钥无法解密现有密钥','master key file and pasted key differ':'文件与输入的主密钥不一致','not found':'内容不存在','not pending':'该令牌不在待审批状态','other requests still in progress, try again':'仍有请求进行中，请稍后重试','password too long':'密码过长','password too short':'密码至少 8 位','passwords do not match':'两次密码不一致','port not allowed':'端口不允许','private target denied':'不允许访问私有网络目标','secret not allowed for this token':'此令牌未获准访问该密钥','secret not found':'密钥不存在','secret value too long':'密钥值过长（上限 16KB）','setup already completed':'已完成初始化设置','too many attempts':'操作过于频繁，请稍后重试','too many concurrent proxy requests':'代理请求过多，请稍后重试','too many concurrent requests for this token':'此令牌请求过多，请稍后重试','too many token requests':'令牌创建过于频繁，请稍后重试','unauthorized':'登录已失效，请重新登录','upstream error':'上游服务请求失败','upstream response timeout':'上游响应超时','username already exists':'用户名已存在','wrong old password':'旧密码错误'
};
function errorText(e){const s=String(e??'');if(lang==='zh'&&ERROR_ZH[s])return ERROR_ZH[s];if(/failed to fetch|network|connection/i.test(s))return I[lang].networkfail;if(/^\d{3}$/.test(s))return I[lang].requestfail+' (HTTP '+s+')';if(lang==='zh')return I[lang].requestfail;return s||I[lang].requestfail}
const AUDIT_ACTIONS={
zh:{admin_create:'创建管理员',audit_export:'导出审计日志',backup_export:'导出备份',backup_import:'导入备份',backup_import_start:'开始导入备份',fetch:'取用密钥',fetch_denied:'密钥取用被拒绝',login:'登录成功',login_failed:'登录失败',master_key_imported:'导入主密钥',master_key_shown:'显示主密钥',password_change:'修改密码',password_change_failed:'密码修改失败',proxy:'代理请求',proxy_denied:'代理请求被拒绝',secret_delete:'删除密钥',secret_update:'更新密钥',secret_upsert:'添加或更新密钥',subaccount_create:'创建分账号',subaccount_delete:'删除分账号',token_approve:'批准令牌',token_create:'创建令牌',token_reject:'拒绝令牌',token_revoke:'吊销令牌'},
en:{admin_create:'Admin account created',audit_export:'Audit log exported',backup_export:'Backup exported',backup_import:'Backup imported',backup_import_start:'Backup import started',fetch:'Secret fetched',fetch_denied:'Secret fetch denied',login:'Logged in',login_failed:'Login failed',master_key_imported:'Master key imported',master_key_shown:'Master key displayed',password_change:'Password changed',password_change_failed:'Password change failed',proxy:'Proxy request',proxy_denied:'Proxy request denied',secret_delete:'Secret deleted',secret_update:'Secret updated',secret_upsert:'Secret added or updated',subaccount_create:'Sub-account created',subaccount_delete:'Sub-account deleted',token_approve:'Token approved',token_create:'Token created',token_reject:'Token rejected',token_revoke:'Token revoked'}
};
function auditAction(action){return (AUDIT_ACTIONS[lang]||AUDIT_ACTIONS.en)[action]||action}
function applyLang(){document.documentElement.lang=lang=='zh'?'zh':'en';
 document.querySelectorAll('[data-i]').forEach(e=>e.textContent=I[lang][e.dataset.i]);
 document.getElementById('search').placeholder=I[lang].search;
 document.getElementById('logbtn').title=I[lang].audit;
 document.getElementById('usersbtn').title=I[lang].subaccounts;
 document.getElementById('exportbtn').title=I[lang].export;
 document.getElementById('importbtn').title=I[lang].import;
 document.getElementById('pwbtn').title=I[lang].changepw;
 document.getElementById('logoutbtn').title=I[lang].logout;
 for(const [id,key] of [['logbtn','audit'],['usersbtn','subaccounts'],['exportbtn','export'],['importbtn','import'],['pwbtn','changepw'],['logoutbtn','logout']]){let b=document.getElementById(id);b.setAttribute('aria-label',I[lang][key])}
 applyAuth();renderSecrets()}
function applyAuth(){document.getElementById('setupform').style.display=authKnown&&needsSetup?'block':'none';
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
function csrf(){return document.cookie.split('; ').find(x=>x.startsWith('csrf='))?.split('=')[1]||''}
function hasUncopiedTok(){return Object.values(newTok).some(t=>t.token&&!t.copied)}
window.addEventListener('beforeunload',e=>{if(hasUncopiedTok()){e.preventDefault();e.returnValue=''}});
async function api(m,path,body){let r=await fetch(path,{method:m,headers:{'Content-Type':'application/json','X-CSRF-Token':csrf()},body:body?JSON.stringify(body):undefined});
 if(r.status==401&&path!='/api/login'&&path!='/api/setup'&&path!='/api/password'){
  if(hasUncopiedTok())toast(I[lang].tokexpire);else location.reload()}
 let d=await r.json().catch(()=>({})); if(!r.ok)throw d.error||r.status; return d}
let authBusy=false;
async function login(){if(authBusy)return;authBusy=true;let b=document.getElementById('loginbtn');b.disabled=true;lerr.textContent='';
 try{await api('POST','/api/login',{username:u.value,password:p.value});await show()}catch(e){lerr.textContent=errorText(e)}finally{b.disabled=false;authBusy=false}}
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
async function show(){let m=await api('GET','/api/me');needsSetup=!!m.needs_setup;authKnown=true;role=m.role||null;applyAuth();if(!m.user)return;
 await load();
 document.getElementById('login').style.display='none';document.getElementById('app').style.display='block';
 document.getElementById('addbtn').style.display=isAdmin()?'':'none';
 document.getElementById('exportbtn').style.display=isAdmin()?'':'none';
 document.getElementById('importbtn').style.display=isAdmin()?'':'none';
 document.getElementById('logbtn').style.display=isAdmin()?'':'none';
 document.getElementById('usersbtn').style.display=isAdmin()?'':'none';
 startPoll()}
async function load(){secrets=await api('GET','/api/secrets');
 for(let sid in newTok){let x=secrets.find(v=>v.id==sid);let t=x&&x.tokens.find(v=>v.id==newTok[sid].token_id);if(t)newTok[sid].status=t.revoked?'revoked':t.status}
 renderSecrets()}
async function refreshAfterSuccess(...loaders){let results=await Promise.allSettled(loaders.map(fn=>fn()));if(results.some(r=>r.status==='rejected'))toast(I[lang].refreshfail)}
let pollTimer=null;
function startPoll(){if(pollTimer)return;pollTimer=setInterval(async()=>{
 if(document.hidden||document.querySelector('dialog[open]'))return;
 let ae=document.activeElement;if(ae&&/INPUT|TEXTAREA|SELECT/.test(ae.tagName))return;
 let pend=isAdmin()||secrets.some(x=>x.tokens.some(t=>t.status=='pending'&&!t.revoked))||Object.values(newTok).some(t=>t.status=='pending');
 if(pend)try{await load()}catch(e){}},30000)}
async function showLog(){document.getElementById('mainview').style.display='none';document.getElementById('logview').style.display='block';await loadAudit(1)}
async function loadAudit(page){aprev.disabled=true;anext.disabled=true;document.getElementById('auditstatus').textContent=I[lang].loading;alist.setAttribute('aria-busy','true');alist.innerHTML=`<div class="empty">${I[lang].loading}</div>`;
 try{let a=await api('GET','/api/audit?page='+Math.max(1,page)+'&per_page=50');
 auditPage=a.page;auditPages=a.pages;
 alist.innerHTML=a.items.length?a.items.map(x=>`<div>${new Date(x.ts*1000).toLocaleString()} · ${esc(x.actor)} · ${esc(auditAction(x.action))} ${esc(x.detail)}</div>`).join(''):`<div class="empty">${I[lang].noaudit}</div>`;
 apageinfo.textContent=a.page+' / '+a.pages+' · '+a.total;
 aprev.disabled=a.page<=1;anext.disabled=a.page>=a.pages;document.getElementById('auditstatus').textContent=I[lang].auditloaded}
 catch(e){alist.innerHTML=`<div class="logerror">${esc(I[lang].logfail)}<br><small>${esc(errorText(e))}</small></div>`;
 apageinfo.textContent='';aprev.disabled=true;anext.disabled=false;toast(I[lang].logfail)}finally{alist.setAttribute('aria-busy','false')}}
async function exportAudit(){try{await downloadFile('/api/audit/export','okey-audit.csv')}catch(e){toast(I[lang].exportfail+': '+errorText(e))}}
function showMain(){document.getElementById('logview').style.display='none';document.getElementById('mainview').style.display='block'}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function fmtUsed(ts){return ts?new Date(ts*1000).toLocaleString():I[lang].never}
function renderPending(){let card=document.getElementById('pendingcard');if(!card)return;
 let pend=isAdmin()?secrets.flatMap(x=>x.tokens.filter(t=>t.status=='pending'&&!t.revoked).map(t=>({...t,key_name:x.key_name,allowed_domains:x.allowed_domains,inject_type:x.inject_type,allow_fetch:x.allow_fetch}))):[];
 card.style.display=pend.length?'block':'none';
 document.getElementById('plist').innerHTML=pend.map(t=>`<div class="item"><span>#${t.id} ${esc(t.key_name)} · ${esc(t.created_by)} ${esc(t.name)}<br><small>${esc(t.allowed_domains)} · ${esc(t.inject_type)} · ${t.allow_fetch?I[lang].fetchon:I[lang].fetchoff} · ${I[lang].applied} ${new Date(t.created*1000).toLocaleString()}</small></span><span class="ops"><button onclick="approveTok(${t.id},this)">${I[lang].approve}</button> <button class="danger bordered" onclick="rejectTok(${t.id},this)">${I[lang].reject}</button></span></div>`).join('')}
function renderSecrets(){renderPending();let q=(document.getElementById('search').value||'').toLowerCase();
 let list=secrets.filter(x=>x.key_name.toLowerCase().includes(q));
 slist.innerHTML=list.map(x=>`<tr><td class="mono" data-label="${I[lang].key}">${esc(x.key_name)}</td><td class="mono" data-label="${I[lang].value}">${x.last4?'••••'+esc(x.last4):'••••'}</td><td data-label="${I[lang].domains}">${esc(x.allowed_domains)}</td><td data-label="${I[lang].inject}">${esc(x.inject_type)}</td><td data-label="${I[lang].lastused}">${fmtUsed(x.last_used)}</td>
 <td><span class="ops">${isAdmin()?`<button class="ghost" onclick="openEdit(${x.id})">${I[lang].edit}</button>`:''}
 <button class="secondary" onclick="toggleTok(${x.id})">${I[lang].tokens}${x.tokens.filter(t=>!t.revoked&&t.status=='active').length?' ('+x.tokens.filter(t=>!t.revoked&&t.status=='active').length+')':''}</button>
 ${isAdmin()?`<button class="danger" data-name="${esc(x.key_name)}" onclick="delSecret(${x.id},this.dataset.name,this)">${I[lang].del}</button>`:''}</span></td></tr>`+
 (openTok==x.id?tokRow(x):'')).join('');
 let em=document.getElementById('sempty');
 if(!secrets.length){em.innerHTML=I[lang].nosecret;em.style.display='block'}
 else if(!list.length){em.textContent=I[lang].nomatch;em.style.display='block'}
 else em.style.display='none'}
function tokRow(x){let vis=x.tokens.filter(t=>!t.revoked&&t.status!='rejected');let toks=vis.length?vis.map(t=>`<div class="item"><span>#${t.id} ${esc(t.name)}${isAdmin()&&t.created_by?' · '+esc(t.created_by):''} <span class="${t.status=='active'&&!t.revoked?'st-ok':'st-no'}">${t.status=='pending'?I[lang].pending:t.status=='rejected'?I[lang].rejected:t.revoked?I[lang].revokedst:I[lang].active}</span></span>${t.revoked||t.status=='rejected'?'':`<button class="danger" onclick="revoke(${t.id},this)">${I[lang].revoke}</button>`}</div>`).join(''):`<div class="empty">${I[lang].notoken}</div>`;
 return `<tr class="tokrow"><td colspan="6">${toks}
 <div class="row"><label class="sr-only" for="note-${x.id}">${I[lang].noteph}</label><input id="note-${x.id}" placeholder="${I[lang].noteph}"><button onclick="addToken(${x.id},this)">${I[lang].gentoken}</button></div>
 ${isAdmin()?`<label class="toggle"><input type="checkbox" ${x.allow_fetch?'checked':''} onchange="toggleFetch(${x.id},this)"> <span>${I[lang].allowfetch}</span></label>`:''}
 ${newTok[x.id]&&newTok[x.id].status!='revoked'&&newTok[x.id].status!='rejected'?(newTok[x.id].status=='pending'?`<div class="empty">${I[lang].pendingnote}</div>`:'')+exampleHtml(x,newTok[x.id].token):''}</td></tr>`}
function exampleHtml(x,tok){let dom=(x.allowed_domains.split(',')[0]||'api.example.com').trim().replace(/^\*\./,'api.');
 let origin=location.origin;
 let curl=`curl -X POST ${origin}/v1/proxy \\\n  -H "Authorization: Bearer ${tok}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"secret":"${x.key_name}","url":"https://${dom}/v1/...","method":"GET"}'`;
 let py=`import httpx\nr = httpx.post("${origin}/v1/proxy",\n    headers={"Authorization": "Bearer ${tok}"},\n    json={"secret": "${x.key_name}",\n          "url": "https://${dom}/v1/...", "method": "GET"})\nprint(r.text)`;
 return `<div class="example"><div class="exhead"><span>${I[lang].callcurl}</span><button class="ghost" onclick="copyText(this)" data-t="${esc(curl)}">${I[lang].copy}</button></div><pre>${esc(curl)}</pre>
 <div class="exhead"><span>${I[lang].callpy}</span><button class="ghost" onclick="copyText(this)" data-t="${esc(py)}">${I[lang].copy}</button></div><pre>${esc(py)}</pre></div>`}
async function copyText(btn){try{await navigator.clipboard.writeText(btn.dataset.t);for(let k in newTok)if(btn.dataset.t.includes(newTok[k].token))newTok[k].copied=true;toast(I[lang].copied)}catch(e){prompt(I[lang].copy,btn.dataset.t)}}
function toggleTok(id){openTok=openTok==id?null:id;renderSecrets()}
function syncInjName(){let d={bearer:'Authorization',header:'X-API-Key',query:'api_key'};
 if(['Authorization','X-API-Key','api_key',''].includes(sinjname.value.trim()))sinjname.value=d[sinj.value]}
function syncEdit(){let x=secrets.find(s=>s.key_name==skey.value.trim());
 if(x){sinj.value=x.inject_type||'bearer';sinjname.value=x.inject_name||'Authorization';
  if(!sdom.value||sdom.value==filledDom){sdom.value=x.allowed_domains||'';filledDom=sdom.value}
  autoFill=true}
 else if(autoFill){sinj.value='bearer';sinjname.value='Authorization';
  if(sdom.value==filledDom)sdom.value='';filledDom=null;autoFill=false}}
function openAdd(){dlgtitle.textContent=I[lang].addkey;skey.value='';skey.readOnly=false;sval.value='';sval.placeholder='sk-...';
 sdom.value='';sinj.value='bearer';sinjname.value='Authorization';filledDom=null;autoFill=false;
 document.getElementById('keydlg').showModal();skey.focus()}
function openEdit(id){let x=secrets.find(s=>s.id==id);if(!x)return;
 dlgtitle.textContent=I[lang].edit;skey.value=x.key_name;skey.readOnly=true;sval.value='';sval.placeholder=I[lang].editvalue;
 sdom.value=x.allowed_domains||'';filledDom=sdom.value;autoFill=true;sinj.value=x.inject_type||'bearer';sinjname.value=x.inject_name||'Authorization';
 document.getElementById('keydlg').showModal();sval.focus()}
function closeDlg(){document.getElementById('keydlg').close()}
document.getElementById('keydlg').addEventListener('click',e=>{if(e.target.id=='keydlg')closeDlg()});
async function addSecret(){let b=document.getElementById('keysave');if(b.disabled)return;b.disabled=true;
 try{await api('POST','/api/secrets',{key_name:skey.value,value:sval.value,allowed_domains:sdom.value,inject_type:sinj.value,inject_name:sinjname.value});sval.value='';closeDlg();toast(I[lang].saved);await refreshAfterSuccess(load)}catch(e){toast(errorText(e))}finally{b.disabled=false}}
async function delSecret(id,name,btn){if(btn&&btn.disabled)return;if(!confirm(I[lang].confirmdel+' '+(name||'')))return;if(btn)btn.disabled=true;
 try{await api('DELETE',`/api/secrets/${id}`);delete newTok[id];toast(I[lang].deleted);await refreshAfterSuccess(load)}catch(e){toast(errorText(e));if(btn)btn.disabled=false}}
async function toggleFetch(id,box){let on=box.checked;box.disabled=true;
 try{await api('PUT',`/api/secrets/${id}`,{allow_fetch:on});
 let x=secrets.find(v=>v.id==id);if(x)x.allow_fetch=on?1:0;renderPending();toast(I[lang].saved)}
 catch(e){box.checked=!on;toast(errorText(e))}finally{box.disabled=false}}
async function addToken(id,btn){if(btn&&btn.disabled)return;
 if(newTok[id]&&!confirm(I[lang].tokoverwrite))return;
 if(btn)btn.disabled=true;let note=document.getElementById('note-'+id).value;
 try{let d=await api('POST',`/api/secrets/${id}/tokens`,{name:note});
 newTok[id]={token:d.token,status:d.status,token_id:d.token_id};openTok=id;toast(I[lang].tokengot);
 renderSecrets();  /* show the once-only token before any refresh can fail */
 try{await load()}catch(e){toast(I[lang].loadfail)}}
 catch(e){toast(errorText(e))}finally{if(btn)btn.disabled=false}}
async function decideTok(id,btn,action,okmsg){if(btn&&btn.disabled)return;
 let btns=btn?[...btn.parentElement.querySelectorAll('button')]:[];btns.forEach(b=>b.disabled=true);
 try{await api('POST',`/api/tokens/${id}/${action}`)}
 catch(e){toast(errorText(e));btns.forEach(b=>b.disabled=false);return}
 toast(okmsg);
 try{await load()}catch(e){toast(I[lang].refreshfail);btns.forEach(b=>b.disabled=false)}}
async function approveTok(id,btn){return decideTok(id,btn,'approve',I[lang].approved)}
async function rejectTok(id,btn){return decideTok(id,btn,'reject',I[lang].rejected)}
async function revoke(id,btn){if(btn&&btn.disabled)return;if(!confirm(I[lang].confirmdel))return;if(btn)btn.disabled=true;
 try{await api('DELETE',`/api/tokens/${id}`);toast(I[lang].revoked);await refreshAfterSuccess(load)}catch(e){toast(errorText(e));if(btn)btn.disabled=false}}
async function openUsers(btn){if(btn&&btn.disabled)return;if(btn)btn.disabled=true;
 try{await loadUsers();document.getElementById('userdlg').showModal()}catch(e){toast(errorText(e))}finally{if(btn)btn.disabled=false}}
async function loadUsers(){let us=await api('GET','/api/users');
 ulist.innerHTML=us.length?us.map(x=>`<div class="item"><span>${esc(x.username)}</span><button class="danger" data-name="${esc(x.username)}" onclick="delUser(this.dataset.name,this)">${I[lang].del}</button></div>`).join(''):`<div class="empty">${I[lang].nosub}</div>`}
async function addUser(){let b=document.getElementById('usersave');if(b.disabled)return;b.disabled=true;
 try{await api('POST','/api/users',{username:newu.value.trim(),password:newp.value});newu.value='';newp.value='';toast(I[lang].subcreated);await refreshAfterSuccess(loadUsers)}catch(e){toast(errorText(e))}finally{b.disabled=false}}
async function delUser(name,btn){if(btn&&btn.disabled)return;if(!confirm(I[lang].confirmdel+' '+name))return;if(btn)btn.disabled=true;
 try{await api('DELETE','/api/users/'+encodeURIComponent(name));toast(I[lang].subdeleted);await refreshAfterSuccess(loadUsers,load)}catch(e){toast(errorText(e));if(btn)btn.disabled=false}}
function startupFail(e){lerr.textContent=I[lang].startupfail;document.getElementById('retrybtn').style.display='block'}
async function retryShow(){document.getElementById('retrybtn').style.display='none';lerr.textContent='';try{await show()}catch(e){startupFail(e)}}
applyLang();show().catch(startupFail)
</script></body></html>"""

init_db()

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
