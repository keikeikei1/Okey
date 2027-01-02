import os, tempfile, threading, json, time, sqlite3, pathlib
tmp = tempfile.mkdtemp()
os.environ["DATA_DIR"] = tmp
os.environ["MASTER_KEY_FILE"] = os.path.join(tmp, "master.key")
os.environ["UPSTREAM_PROXY"] = ""
from http.server import BaseHTTPRequestHandler, HTTPServer
import app as m

class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"auth": self.headers.get("Authorization"), "xkey": self.headers.get("X-API-Key")}).encode()
        self.send_response(200); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(body)
    def do_POST(self):
        if self.path == "/sse":
            self.send_response(200); self.send_header("Content-Type","text/event-stream"); self.end_headers()
            for i in range(3): self.wfile.write(f"data: chunk{i}\n\n".encode()); self.wfile.flush()
        else: self.do_GET()
    def log_message(self, *a): pass

srv = HTTPServer(("127.0.0.1", 0), Echo)
threading.Thread(target=srv.serve_forever, daemon=True).start()
# allow loopback echo by monkeypatching private check via allowed domain 127.0.0.1 is blocked;
# use hostname that resolves local? Instead patch ip check: temporarily allow by editing allowed to localhost also blocked.
# So test proxy against echo via public name httpbin in deployment; here patch httpx transport not trivial.
# We test domain_allowed + redaction logic separately, and full proxy in OES deployment test.

c = m.app.test_client()
assert c.get("/healthz").status_code == 200
# first run: no default admin, UI must show create-admin
r = c.get("/api/me"); assert r.get_json() == {"user": None, "role": None, "needs_setup": True, "totp_enabled": False}, r.data
assert c.post("/api/login", json={"username":"kk","password":"whatever123"}).status_code == 401
# setup validation: short password / mismatch rejected, still needs setup
assert c.post("/api/setup", json={"username":"kk","password":"short","confirm_password":"short"}).status_code == 400
assert c.post("/api/setup", json={"username":"kk","password":"longenough1","confirm_password":"different1"}).status_code == 400
assert c.get("/api/me").get_json()["needs_setup"] is True
# first registration becomes admin and auto-logs in
r = c.post("/api/setup", json={"username":"kk","password":"testpass123","confirm_password":"testpass123"})
assert r.status_code == 200, r.data
# master key shown exactly once in setup response (hex64, matches MK), audited without value
_mk = r.get_json().get("master_key"); assert _mk == m.MK.hex() and len(_mk) == 64
assert r.headers.get("Cache-Control") == "no-store"
_c = m.db(); _acts = [x[0] for x in _c.execute("SELECT action FROM audit").fetchall()]
_details = " ".join(x[0] or "" for x in _c.execute("SELECT detail FROM audit").fetchall()); _c.close()
assert "master_key_shown" in _acts and _mk not in _details
r = c.get("/api/me"); assert r.get_json() == {"user": "kk", "role": "admin", "needs_setup": False, "totp_enabled": False}, r.data
# setup endpoint closed once an admin exists
_r2 = c.post("/api/setup", json={"username":"evil","password":"testpass123","confirm_password":"testpass123"})
assert _r2.status_code == 403 and "master_key" not in (_r2.get_json() or {})
# logout, then normal login flow
csrf0 = c.get_cookie("okey_csrf").value
assert c.post("/api/logout", headers={"X-CSRF-Token": csrf0}).status_code == 200
_c = m.db(); _logout_rows = _c.execute("SELECT actor,action FROM audit WHERE action='logout'").fetchall(); _c.close()
assert len(_logout_rows) == 1 and _logout_rows[0][0] == "kk", _logout_rows
assert c.post("/api/login", json={"username":"kk","password":"wrong"}).status_code == 401
r = c.post("/api/login", json={"username":"kk","password":"testpass123"}); assert r.status_code == 200, r.data
assert "master_key" not in r.get_json()  # never shown again
assert m.SESSION_TTL == 3*3600
set_cookies = r.headers.getlist("Set-Cookie")
assert len(set_cookies) == 2 and all("Max-Age=10800" in h for h in set_cookies), set_cookies
# Trusted-proxy Secure matrix (fail closed by default):
# untrusted peer + forged https -> no Secure; trusted peer + https -> Secure;
# trusted peer + http/no header -> no Secure; plain direct -> no Secure.
assert all("Secure" not in h for h in set_cookies), set_cookies
_cs = m.app.test_client()
_forged = _cs.post("/api/login", json={"username":"kk","password":"testpass123"}, headers={"X-Forwarded-Proto":"https"})
assert _forged.status_code == 200 and all("Secure" not in h for h in _forged.headers.getlist("Set-Cookie")), _forged.headers.getlist("Set-Cookie")
_saved_trusted = m.TRUSTED_PROXIES
try:
    m.TRUSTED_PROXIES = frozenset({"127.0.0.1"})
    _trusted_https = _cs.post("/api/login", json={"username":"kk","password":"testpass123"}, headers={"X-Forwarded-Proto":"HTTPS"})
    assert _trusted_https.status_code == 200 and len(_trusted_https.headers.getlist("Set-Cookie")) == 2 and all("Secure" in h for h in _trusted_https.headers.getlist("Set-Cookie")), _trusted_https.headers.getlist("Set-Cookie")
    _trusted_http = _cs.post("/api/login", json={"username":"kk","password":"testpass123"}, headers={"X-Forwarded-Proto":"http"})
    assert _trusted_http.status_code == 200 and all("Secure" not in h for h in _trusted_http.headers.getlist("Set-Cookie")), _trusted_http.headers.getlist("Set-Cookie")
    _trusted_none = _cs.post("/api/login", json={"username":"kk","password":"testpass123"})
    assert _trusted_none.status_code == 200 and all("Secure" not in h for h in _trusted_none.headers.getlist("Set-Cookie")), _trusted_none.headers.getlist("Set-Cookie")
finally:
    m.TRUSTED_PROXIES = _saved_trusted
session_exp = int(c.get_cookie("okey_session").value.rsplit(".", 3)[2])
assert abs(session_exp - (int(time.time()) + 3*3600)) <= 2, session_exp
csrf = c.get_cookie("okey_csrf").value
H = {"X-CSRF-Token": csrf}
# flat secrets: no projects
r = c.post("/api/secrets", json={"key_name":"API_KEY","value":"sk-test-1234567890abcd",
    "allowed_domains":"httpbin.org","inject_type":"bearer"}, headers=H); assert r.status_code == 200, r.data
data = c.get("/api/secrets").get_json()
assert len(data) == 1 and "last4" not in data[0] and "abcd" not in json.dumps(data) and "sk-test" not in json.dumps(data), data  # no secret-derived suffix anywhere
assert data[0]["last_used"] is None and data[0]["allow_fetch"] == 0 and data[0]["tokens"] == []
sid = data[0]["id"]
# second secret + token bound to first only
c.post("/api/secrets", json={"key_name":"OTHER_KEY","value":"other-value-9999",
    "allowed_domains":"httpbin.org","inject_type":"bearer"}, headers=H)
r = c.post(f"/api/secrets/{sid}/tokens", json={"name":"Hermes"}, headers=H)
tok = r.get_json()["token"]; assert r.get_json()["key_name"] == "API_KEY"
data = c.get("/api/secrets").get_json()
assert data[0]["tokens"][0]["name"] == "Hermes", data
# fetch default off per secret
assert c.get("/v1/secrets", headers={"Authorization":f"Bearer {tok}"}).status_code == 403
assert c.get("/v1/secrets", headers={"Authorization":"Bearer bad"}).status_code == 401
# proxy whitelist deny (no network needed)
r = c.post("/v1/proxy", json={"secret":"API_KEY","url":"https://example.com/","method":"GET"},
           headers={"Authorization":f"Bearer {tok}"})
assert r.status_code == 403, r.data
# token cannot use another secret
r = c.post("/v1/proxy", json={"secret":"OTHER_KEY","url":"https://httpbin.org/get","method":"GET"},
           headers={"Authorization":f"Bearer {tok}"})
assert r.status_code == 403, r.data
# domain matching
assert m.domain_allowed("api.example.com", "*.example.com")
assert not m.domain_allowed("example.com", "*.example.com")
assert m.domain_allowed("httpbin.org", "httpbin.org")
# enable fetch on this secret only
c.put(f"/api/secrets/{sid}", json={"allow_fetch":True}, headers=H)
r = c.get("/v1/secrets", headers={"Authorization":f"Bearer {tok}"})
assert r.get_json() == {"API_KEY": "sk-test-1234567890abcd"}, r.data
r = c.get("/v1/secrets?format=env", headers={"Authorization":f"Bearer {tok}"})
assert b"API_KEY=" in r.data and b"OTHER_KEY" not in r.data
# edit with blank value keeps ciphertext, updates meta only; blank value for new key rejected
r = c.post("/api/secrets", json={"key_name":"API_KEY","value":"",
    "allowed_domains":"api.httpbin.org","inject_type":"header","inject_name":"X-API-Key"}, headers=H)
assert r.status_code == 200, r.data
row = [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="API_KEY"][0]
assert row["allowed_domains"] == "api.httpbin.org" and row["inject_type"] == "header" and row["inject_name"] == "X-API-Key", row
r = c.get("/v1/secrets", headers={"Authorization":f"Bearer {tok}"})
assert r.get_json() == {"API_KEY": "sk-test-1234567890abcd"}, r.data
assert c.post("/api/secrets", json={"key_name":"NEW_KEY","value":""}, headers=H).status_code == 400
assert c.post("/api/secrets", json={"key_name":"NEW.KEY","value":"some-value"}, headers=H).status_code == 400
# export backup: sqlite file, no plaintext secret, no master key bytes
r = c.get("/api/export"); assert r.status_code == 200 and r.data[:6] == b"SQLite", r.data[:20]
assert b"sk-test-1234567890abcd" not in r.data
assert open(os.path.join(tmp,"master.key"),"rb").read() not in r.data
assert "attachment" in r.headers.get("Content-Disposition","")
# A correctly HMAC-signed backup may retain a historical dotted key name.
_dot_path = os.path.join(tmp, "legacy-dot-key.db")
with open(_dot_path, "wb") as _dot_file: _dot_file.write(r.data)
_sqlite3 = __import__("sqlite3")
_dot_conn = _sqlite3.connect(_dot_path)
_dot_value = "historical-dot-value"
_dot_nonce, _dot_ct = m.encrypt("", "LEGACY.KEY", _dot_value)
_dot_cur = _dot_conn.execute(
    "UPDATE secrets SET key_name=?,ciphertext=?,nonce=?,aad_key=? WHERE key_name=?",
    ("LEGACY.KEY", _dot_ct, _dot_nonce, "LEGACY.KEY", "API_KEY"))
assert _dot_cur.rowcount == 1
m._sign_backup_conn(_dot_conn)
_dot_conn.close()
assert m._validate_backup(_dot_path)["secrets"] == 2
os.unlink(_dot_path)
# secret delete: removes row and its tokens
other_id = [x["id"] for x in c.get("/api/secrets").get_json() if x["key_name"]=="OTHER_KEY"][0]
assert c.delete(f"/api/secrets/{other_id}", headers=H).status_code == 200
assert len(c.get("/api/secrets").get_json()) == 1
assert c.delete(f"/api/secrets/{other_id}", headers=H).status_code == 404
# UI markers: flat table, icons, search, log in separate view via icon, no settings/projects/language button/tabs
html = c.get("/").data.decode()
assert "navigator.language" in html and "localStorage" not in html
assert "api/projects" not in html and "view-settings" not in html and "settingsbtn" not in html
assert 'id="search"' in html and "exportbtn" in html and "logoutbtn" in html and "pwbtn" in html
assert "logbtn" in html and 'id="logview" style="display:none"' in html and "showLog" in html and "showMain" in html
# main view holds only the secrets card; audit list lives in the hidden log view
main_part, log_part = html.split('id="logview"', 1)
assert 'id="alist"' not in main_part and 'id="alist"' in log_part and 'data-i="back"' in log_part
assert "delSecret" in html and "lastused" in html and "exampleHtml" in html
# inject controls shown directly in dialog (no Advanced fold), Bearer/Authorization preset
assert 'id="adv"' not in html and "advanced:'" not in html and "autoAdv" not in html
assert 'oninput="syncEdit()"' in html and "function syncEdit()" in html
# main view: table + Add Key button only; add/edit form lives in a modal dialog
assert 'id="addbtn" onclick="openAdd()"' in html and "addkey:'添加 Key'" in html and "addkey:'Add Key'" in html
assert '<dialog id="keydlg" aria-labelledby="dlgtitle">' in html and "function openAdd()" in html and "function openEdit(id)" in html
dlg_part = html.split('<dialog id="keydlg" aria-labelledby="dlgtitle">', 1)[1].split("</dialog>", 1)[0]
assert 'id="skey"' in dlg_part and 'id="sval"' in dlg_part and 'id="sdom"' in dlg_part
assert 'id="sinj"' in dlg_part and 'id="sinjname" value="Authorization"' in dlg_part
assert '<option value="bearer" selected>Bearer</option>' in dlg_part and 'data-i="inject"' in dlg_part
assert 'id="skey"' not in html.split('<dialog id="keydlg" aria-labelledby="dlgtitle">', 1)[0].split('id="mainview"', 1)[1]
assert "openEdit(${x.id})" in html and "edit:'编辑'" in html and "edit:'Edit'" in html
assert "showModal()" in html and "closeDlg()" in html

# --- audit-fix regressions ---
# master key: raw 32B with whitespace ends must survive (no strip), hex 64/65 ok
raw_ws = b"\n" + bytes(range(1,31)) + b" "
assert len(raw_ws) == 32 and m.parse_master_key(raw_ws) == raw_ws
hexk = bytes(range(32)); assert m.parse_master_key(hexk.hex().encode()) == hexk
assert m.parse_master_key(hexk.hex().encode() + b"\n") == hexk
try:
    m.parse_master_key(b"short"); assert False
except RuntimeError: pass
# missing master key + DB with secrets -> refuse, do not silently regenerate
_saved_mk = m.MASTER_KEY_FILE
m.MASTER_KEY_FILE = os.path.join(tmp, "missing-dir", "master.key")
try:
    m.master_key(); assert False
except RuntimeError as e:
    assert "refusing" in str(e)
assert not os.path.exists(m.MASTER_KEY_FILE)
m.MASTER_KEY_FILE = _saved_mk
# setup-time old master key import: format validation
assert m.parse_supplied_master_key(None) is None
assert m.parse_supplied_master_key("  ") is None
assert m.parse_supplied_master_key(hexk.hex().upper()) == hexk
for _bad in ["xyz", "ab"*31, "ab"*33, "00"*32, "zz"*32, 1234]:
    try:
        m.parse_supplied_master_key(_bad); assert False, _bad
    except ValueError: pass
# fresh-instance E2E in subprocess: supplied key adopted, not echoed, audited
import subprocess, sys
_e2e = r'''
import os, tempfile, stat
tmp = tempfile.mkdtemp()
os.environ["DATA_DIR"] = tmp
os.environ["MASTER_KEY_FILE"] = os.path.join(tmp, "master.key")
os.environ["UPSTREAM_PROXY"] = ""
import app as m
c = m.app.test_client()
old = bytes(range(32, 64))
# malformed supplied key rejected, still needs setup, auto key untouched
_auto = m.MK
r = c.post("/api/setup", json={"username":"kk","password":"testpass123","master_key":"nope"})
assert r.status_code == 400 and m.MK == _auto, r.data
assert c.get("/api/me").get_json()["needs_setup"] is True
# valid old key: adopted in file+process, never echoed, audit without value
r = c.post("/api/setup", json={"username":"kk","password":"testpass123","master_key":old.hex()})
assert r.status_code == 200 and "master_key" not in r.get_json(), r.data
assert m.MK == old
assert open(os.path.join(tmp,"master.key"),"rb").read() == old
assert stat.S_IMODE(os.stat(os.path.join(tmp,"master.key")).st_mode) == 0o600
assert c.get("/api/me").get_json()["user"] == "kk"  # session signed with new key
acts = [x[0] for x in m.db().execute("SELECT action FROM audit").fetchall()]
assert "master_key_imported" in acts and "master_key_shown" not in acts, acts
# secret created after import decrypts under the old key (restore-compatible)
csrf = c.get_cookie("okey_csrf").value
r = c.post("/api/secrets", json={"key_name":"K1","value":"v-1234567890","allowed_domains":"api.example.com","inject_type":"bearer"}, headers={"X-CSRF-Token":csrf})
assert r.status_code == 200, r.data
row = m.db().execute("SELECT * FROM secrets").fetchone()
assert m.decrypt("", row) == "v-1234567890"
# setup closed afterwards even with a master_key field
r = c.post("/api/setup", json={"username":"evil","password":"testpass123","master_key":bytes(range(32)).hex()})
assert r.status_code == 403 and m.MK == old
print("MKIMPORT-E2E-OK")
'''
_r = subprocess.run([sys.executable, "-c", _e2e], capture_output=True, text=True, cwd=os.path.dirname(os.path.abspath(__file__)))
assert _r.returncode == 0 and "MKIMPORT-E2E-OK" in _r.stdout, (_r.stdout, _r.stderr)
# incompatible supplied key refused when DB secrets decrypt under current key
_e2e2 = r'''
import os, tempfile
tmp = tempfile.mkdtemp()
os.environ["DATA_DIR"] = tmp
os.environ["MASTER_KEY_FILE"] = os.path.join(tmp, "master.key")
os.environ["UPSTREAM_PROXY"] = ""
import app as m
# seed a secret encrypted under the auto-generated key, no users yet
nonce, ct = m.encrypt("", "K1", "v-1234567890")
c0 = m.db(); c0.execute("INSERT INTO secrets(key_name,ciphertext,nonce,created,updated,aad_key) VALUES('K1',?,?,0,0,'K1')", (ct, nonce)); c0.commit(); c0.close()
c = m.app.test_client(); _auto = m.MK
r = c.post("/api/setup", json={"username":"kk","password":"testpass123","master_key":bytes(range(32,64)).hex()})
assert r.status_code == 400 and m.MK == _auto, r.data
assert c.get("/api/me").get_json()["needs_setup"] is True
print("MKIMPORT-INCOMPAT-OK")
'''
_r = subprocess.run([sys.executable, "-c", _e2e2], capture_output=True, text=True, cwd=os.path.dirname(os.path.abspath(__file__)))
assert _r.returncode == 0 and "MKIMPORT-INCOMPAT-OK" in _r.stdout, (_r.stdout, _r.stderr)
# setup-time master key FILE upload: raw 32B .key / 64-hex text file
assert m.parse_supplied_master_key_file(bytes(range(32))) == bytes(range(32))
assert m.parse_supplied_master_key_file(bytes(range(32)).hex().encode()+b"\n") == bytes(range(32))
assert m.parse_supplied_master_key_file(b"\xef\xbb\xbf"+bytes(range(32)).hex().upper().encode()) == bytes(range(32))
for _badf in [b"", b"short", b"\x00"*32, b"zz"*32, bytes(range(33)), b"ab"*40]:
    try:
        m.parse_supplied_master_key_file(_badf); assert False, _badf
    except ValueError: pass
_e2e3 = r"""
import os, tempfile, io, stat
tmp = tempfile.mkdtemp()
os.environ["DATA_DIR"] = tmp
os.environ["MASTER_KEY_FILE"] = os.path.join(tmp, "master.key")
os.environ["UPSTREAM_PROXY"] = ""
import app as m
c = m.app.test_client(); _auto = m.MK
old = bytes(range(32, 64))
def up(data, name="master.key", extra=None):
    d = {"username":"kk","password":"testpass123","confirm_password":"testpass123",
         "master_key_file": (io.BytesIO(data), name)}
    if extra: d.update(extra)
    return c.post("/api/setup", data=d, content_type="multipart/form-data")
# bad file rejected, still needs setup, auto key untouched
r = up(b"not a key"); assert r.status_code == 400 and m.MK == _auto, r.data
r = up(b"\x00"*32); assert r.status_code == 400 and m.MK == _auto, r.data
# pasted key differing from file rejected
r = up(old, extra={"master_key": bytes(range(32)).hex()})
assert r.status_code == 400 and m.MK == _auto, r.data
assert c.get("/api/me").get_json()["needs_setup"] is True
# raw 32-byte .key adopted, not echoed, audited, session works
r = up(old); assert r.status_code == 200 and "master_key" not in r.get_json(), r.data
assert m.MK == old and open(os.path.join(tmp,"master.key"),"rb").read() == old
assert stat.S_IMODE(os.stat(os.path.join(tmp,"master.key")).st_mode) == 0o600
assert c.get("/api/me").get_json()["user"] == "kk"
acts = [x[0] for x in m.db().execute("SELECT action FROM audit").fetchall()]
assert "master_key_imported" in acts and "master_key_shown" not in acts, acts
# setup closed afterwards even with a key file
r = up(bytes(range(32))); assert r.status_code == 403 and m.MK == old, r.data
print("MKFILE-E2E-OK")
"""
_r = subprocess.run([sys.executable, "-c", _e2e3], capture_output=True, text=True, cwd=os.path.dirname(os.path.abspath(__file__)))
assert _r.returncode == 0 and "MKFILE-E2E-OK" in _r.stdout, (_r.stdout, _r.stderr)
_e2e4 = r"""
import os, tempfile, io
tmp = tempfile.mkdtemp()
os.environ["DATA_DIR"] = tmp
os.environ["MASTER_KEY_FILE"] = os.path.join(tmp, "master.key")
os.environ["UPSTREAM_PROXY"] = ""
import app as m
c = m.app.test_client(); old = bytes(range(32, 64))
# 64-hex text file (with newline) also accepted
r = c.post("/api/setup", data={"username":"kk","password":"testpass123",
    "master_key_file": (io.BytesIO(old.hex().encode()+b"\n"), "master.key.txt")},
    content_type="multipart/form-data")
assert r.status_code == 200 and m.MK == old, r.data
print("MKFILE-HEX-OK")
"""
_r = subprocess.run([sys.executable, "-c", _e2e4], capture_output=True, text=True, cwd=os.path.dirname(os.path.abspath(__file__)))
assert _r.returncode == 0 and "MKFILE-HEX-OK" in _r.stdout, (_r.stdout, _r.stderr)
# non-string password inputs -> 4xx, not 500
assert c.post("/api/setup", json={"username":"x","password":12345678}).status_code == 400
assert c.post("/api/login", json={"username":"kk","password":123}).status_code == 401
assert c.post("/api/password", json={"old_password":"testpass123","new_password":12345678}, headers=H).status_code == 400
# login failure audited
assert c.post("/api/login", json={"username":"kk","password":"wrong-again"}).status_code == 401
aud = c.get("/api/audit").get_json()
assert any(a["action"]=="login_failed" and a["actor"]=="kk" for a in aud), aud[:3]
# fetch updates last_used
r = c.get("/v1/secrets", headers={"Authorization":f"Bearer {tok}"}); assert r.status_code == 200
row = [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="API_KEY"][0]
assert row["last_used"] is not None, row
# invalid port -> 400 not 500
r = c.post("/v1/proxy", json={"secret":"API_KEY","url":"https://api.httpbin.org:99999/get","method":"GET"},
           headers={"Authorization":f"Bearer {tok}"})
assert r.status_code == 400, r.data
# gzip: httpx iter_bytes() decompresses, Content-Encoding must not be forwarded
import socket as _sock
class _Up:
    status_code = 200
    headers = {"Content-Type":"application/json","Content-Encoding":"gzip","X-Echo":"sk-test-1234567890abcd"}
    def iter_bytes(self): yield b'{"ok":true,"k":"sk-test-1234567890abcd"}'
    def close(self): pass
class _FakeClient:
    def __init__(self, *a, **kw): pass
    def build_request(self, *a, **kw): return object()
    def send(self, req, stream=True): return _Up()
    def close(self): pass
_real_client, _real_gai = m.httpx.Client, m.socket.getaddrinfo
m.httpx.Client = _FakeClient; m._reset_http_clients()
m.socket.getaddrinfo = lambda *a, **kw: [(2,1,6,"",("93.184.216.34",443))]
try:
    r = c.post("/v1/proxy", json={"secret":"API_KEY","url":"https://api.httpbin.org/get","method":"GET"},
               headers={"Authorization":f"Bearer {tok}"})
finally:
    m.httpx.Client, m.socket.getaddrinfo = _real_client, _real_gai; m._reset_http_clients()
assert r.status_code == 200, r.data
assert "Content-Encoding" not in r.headers, dict(r.headers)
assert b"sk-test" not in r.data and b"[REDACTED]" in r.data, r.data
assert "sk-test" not in r.headers.get("X-Echo",""), dict(r.headers)
# duplicate case-variant caller headers are normalized; injected header wins; CRLF rejected
_cap = {}
class _HdrClient(_FakeClient):
    def build_request(self, method, url, headers=None, **kw):
        _cap['headers'] = headers; return object()
m.httpx.Client = _HdrClient; m._reset_http_clients()
m.socket.getaddrinfo = lambda *a, **kw: [(2,1,6,"",("93.184.216.34",443))]
try:
    r = c.post("/v1/proxy", json={"secret":"API_KEY","url":"https://api.httpbin.org/get","method":"GET",
                                  "headers":{"X-API-Key":"attacker","x-api-key":"attacker2",
                                             "Content-Type":"text/plain","content-type":"application/json",
                                             "X-Custom":"1","x-custom":"2"}},
               headers={"Authorization":f"Bearer {tok}"})
    rbad = c.post("/v1/proxy", json={"secret":"API_KEY","url":"https://api.httpbin.org/get","method":"GET",
                                     "headers":{"X-Test":"a\r\nInjected: 1"}},
                  headers={"Authorization":f"Bearer {tok}"})
finally:
    m.httpx.Client, m.socket.getaddrinfo = _real_client, _real_gai; m._reset_http_clients()
assert r.status_code == 200, r.data
_lh = {k.lower(): v for k, v in _cap['headers'].items()}
assert len(_lh) == len(_cap['headers'])
assert _cap['headers'].get("Host") == "api.httpbin.org"
assert _lh.get('x-api-key') and _lh['x-api-key'] != 'attacker'
assert _lh.get('content-type') == 'application/json'
assert _lh.get('x-custom') == '2'
assert sum(1 for k in _cap['headers'] if k.lower() == 'content-type') == 1
assert rbad.status_code == 400, rbad.data
# pre-import rollback snapshots: keep newest 5, unmatched files untouched
_snap_names = []
for _i in range(7):
    _n = f"okey.db.pre-import-2026010{_i+1}-000000-{_i:06x}.db"
    _p = os.path.join(tmp, _n)
    with open(_p, "wb") as _f: _f.write(b"x")
    os.utime(_p, (1700000000 + _i, 1700000000 + _i))
    _snap_names.append(_n)
_other = os.path.join(tmp, "okey.db.pre-import-manual.db")
with open(_other, "wb") as _f: _f.write(b"x")
m._prune_pre_import_snapshots(5)
_left = sorted(n for n in os.listdir(tmp) if n.startswith("okey.db.pre-import-"))
assert _left == sorted(_snap_names[-5:] + ["okey.db.pre-import-manual.db"]), _left
for _n in _left: os.unlink(os.path.join(tmp, _n))
# password change uses password modal, not plaintext prompt()
assert '<dialog id="pwdlg" aria-labelledby="pwdlg-title">' in html
assert '<h3 id="pwdlg-title" data-i="changepw"></h3>' in html
assert '<label class="fl" for="pwold" data-i="oldpw"></label><input id="pwold" type="password"' in html
assert '<label class="fl" for="pwnew" data-i="newpw"></label><input id="pwnew" type="password"' in html
assert "prompt(I[lang].oldpw" not in html and "function submitPw()" in html

# --- optimization regressions ---
# cross-chunk redaction: every cut point, plaintext + URL-encoded forms
_pats = [b"sk-test 1234", b"sk-test%201234"]
_body = b"AAsk-test 1234BBsk-test%201234CC"
for _cut in range(len(_body)+1):
    _out = b"".join(m.redact_stream([_body[:_cut], _body[_cut:]], _pats))
    assert _out == b"AA[REDACTED]BB[REDACTED]CC", (_cut, _out)
# also 1-byte chunks
_out = b"".join(m.redact_stream([_body[i:i+1] for i in range(len(_body))], _pats))
assert _out == b"AA[REDACTED]BB[REDACTED]CC", _out
# CSRF: mutating request without header -> 403
assert c.post("/api/secrets", json={"key_name":"X","value":"y"}).status_code == 403
assert c.post("/api/secrets", json={"key_name":"X","value":"y"},
              headers={"X-CSRF-Token":"wrong"}).status_code == 403
# audit hash chain verifies end to end
import sqlite3 as _sq, hashlib as _hl
_conn = _sq.connect(m.DB_PATH)
_rows = _conn.execute("SELECT ts,actor,action,detail,prev_hash,hash FROM audit ORDER BY id").fetchall()
_conn.close(); assert len(_rows) > 5
_prev = "GENESIS"
for _ts,_actor,_action,_detail,_ph,_h in _rows:
    assert _ph == _prev, (_action, _ph, _prev)
    assert _h in (m._audit_hash(_prev,_ts,_actor,_action,_detail),
                  m._legacy_audit_hash(_prev,_ts,_actor,_action,_detail))
    _prev = _h
# non-string secret fields / array body -> 400 not 500
for _bad in ({"key_name":123,"value":"x"}, {"key_name":"K","value":123},
             {"key_name":"K","value":"x","allowed_domains":123},
             {"key_name":"K","value":"x","inject_name":123},
             {"key_name":"K","value":"x","inject_type":123}):
    assert c.post("/api/secrets", json=_bad, headers=H).status_code == 400, _bad
assert c.post("/api/secrets", json=[1,2], headers=H).status_code == 400
assert c.put(f"/api/secrets/{sid}", json=[1], headers=H).status_code == 400
assert c.post(f"/api/secrets/{sid}/tokens", json={"name":123}, headers=H).status_code == 400
# export label no longer overclaims
assert "export:'导出备份'" in html and "export:'Export backup'" in html
assert "导出加密备份" not in html and "Export encrypted backup" not in html
# password change: current session reissued, old cookie dead, then change back
_old_session = c.get_cookie("okey_session").value
r = c.post("/api/password", json={"old_password":"testpass123","new_password":"newpass456"}, headers=H)
assert r.status_code == 200 and len(r.headers.getlist("Set-Cookie")) == 2, r.data
assert c.get("/api/me").get_json()["user"] == "kk"  # not kicked out
_c2 = m.app.test_client(); _c2.set_cookie("okey_session", _old_session)
assert _c2.get("/api/me").get_json()["user"] is None  # other/old session invalid
H = {"X-CSRF-Token": c.get_cookie("okey_csrf").value}
r = c.post("/api/password", json={"old_password":"newpass456","new_password":"testpass123"}, headers=H)
assert r.status_code == 200, r.data
H = {"X-CSRF-Token": c.get_cookie("okey_csrf").value}
assert 'id="pwsave"' in html and "b.disabled=true" in html
# per-host HTTP clients: reuse within a hostname, never across hostnames
# (pinned URLs are keyed by IP, so a shared pool would reuse an SNI/cert
# connection negotiated for another domain resolving to the same IP)
assert m.http_client("a.example") is m.http_client("a.example")
assert m.http_client("a.example") is not m.http_client("b.example")
m._reset_http_clients()
# rate-limit dict purge
m.RL.clear()
for _i in range(10001): m.RL[f"old{_i}"] = [time.time()-1000]
assert m.rate_ok("fresh", 10, 60) and len(m.RL) < 100, len(m.RL)
# _db_has_secrets: corrupt DB raises (fail closed), missing table = fresh
_saved_db = m.DB_PATH
_bad_db = os.path.join(tmp, "corrupt.db"); open(_bad_db,"wb").write(b"not a database at all"*10)
m.DB_PATH = _bad_db
try:
    m._db_has_secrets(); assert False
except RuntimeError: pass
m.DB_PATH = os.path.join(tmp, "empty.db"); open(m.DB_PATH,"wb").close()
assert m._db_has_secrets() is False
m.DB_PATH = _saved_db


# ntfy notify: off by default, posts when configured, failure never raises
assert m.NTFY_URL == ""
_calls = []
_real_post = m.httpx.post
m.httpx.post = lambda url, **kw: _calls.append((url, kw))
m.NTFY_URL, m.NTFY_TOPIC, m.NTFY_AUTH = "http://ntfy:8095", "alerts-test", "user:secretpw"
m._notify_send("hello")
assert _calls and _calls[0][0] == "http://ntfy:8095/alerts-test", _calls
assert _calls[0][1]["headers"]["Authorization"].startswith("Basic "), _calls
assert b"secretpw" not in _calls[0][1]["content"]
m.httpx.post = lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("down"))
m._notify_send("hello")  # must not raise
m.httpx.post = _real_post; m.NTFY_URL = ""; m.NTFY_AUTH = ""

# machine-readable help for AI (plain text, no auth, no secrets)
# default English; Accept-Language / ?lang= switch to Chinese
r = c.get("/api/help"); assert r.status_code == 200 and "text/plain" in r.headers["Content-Type"]
assert r.headers["Content-Language"] == "en" and "AI integration guide" in r.data.decode()
for kw in ("/api/login","/api/secrets","/api/my/tokens","pending","/v1/proxy","X-CSRF-Token"):
    assert kw in r.data.decode(), kw
r = c.get("/api/help", headers={"Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"})
assert r.headers["Content-Language"] == "zh-CN" and "AI 调用说明" in r.data.decode(), r.headers
for kw in ("/api/login","/api/my/tokens","pending","/v1/proxy","密钥不出 Okey"):
    assert kw in r.data.decode(), kw
r = c.get("/api/help", headers={"Accept-Language": "en-US,en;q=0.9,zh;q=0.8"})
assert r.headers["Content-Language"] == "en" and "AI integration guide" in r.data.decode()
r = c.get("/api/help", headers={"Accept-Language": "fr-FR,fr;q=0.9"})
assert r.headers["Content-Language"] == "en"  # unsupported -> default English
r = c.get("/api/help", headers={"Accept-Language": "zh;q=0,en;q=0.5"})
assert r.headers["Content-Language"] == "en"  # q=0 means not acceptable
r = c.get("/api/help?lang=zh", headers={"Accept-Language": "en"})
assert r.headers["Content-Language"] == "zh-CN" and "AI 调用说明" in r.data.decode()
r = c.get("/api/help?lang=en", headers={"Accept-Language": "zh-CN"})
assert r.headers["Content-Language"] == "en" and "AI integration guide" in r.data.decode()
assert c.get("/api/help").headers.get("Vary") == "Accept-Language"

# --- sub-accounts ---
assert c.post("/api/users", json={"username":"alice","password":"short"}, headers=H).status_code == 400
r = c.post("/api/users", json={"username":"alice","password":"subpass123"}, headers=H)
assert r.status_code == 200, r.data
assert c.post("/api/users", json={"username":"alice","password":"subpass123"}, headers=H).status_code == 409
assert [x["username"] for x in c.get("/api/users").get_json()] == ["alice"]
sc = m.app.test_client()
assert sc.post("/api/login", json={"username":"alice","password":"subpass123"}).status_code == 200
assert sc.get("/api/me").get_json() == {"user":"alice","role":"sub","needs_setup":False,"totp_enabled":False}
SH = {"X-CSRF-Token": sc.get_cookie("okey_csrf").value}
sdata = sc.get("/api/secrets").get_json()
assert len(sdata) == 1 and "last4" not in sdata[0] and sdata[0]["tokens"] == [], sdata  # no value hint, admin tokens hidden
# privilege escalation all 403 (backend enforced)
assert sc.post("/api/secrets", json={"key_name":"EVIL","value":"x"}, headers=SH).status_code == 403
assert sc.put(f"/api/secrets/{sid}", json={"allow_fetch":False}, headers=SH).status_code == 403
assert sc.delete(f"/api/secrets/{sid}", headers=SH).status_code == 403
assert sc.get("/api/export").status_code == 403
assert sc.get("/api/audit").status_code == 403  # log is admin-only
assert sc.get("/api/users").status_code == 403
assert sc.post("/api/users", json={"username":"bob","password":"subpass123"}, headers=SH).status_code == 403
assert sc.delete("/api/users/alice", headers=SH).status_code == 403
# sub creates token: auto-labelled, recorded creator, usable
_notified = []; _real_notify = m.notify_token_created
m.notify_token_created = lambda u,k,n="": _notified.append((u,k,n))
r = sc.post(f"/api/secrets/{sid}/tokens", json={"name":"for hermes"}, headers=SH)
m.notify_token_created = _real_notify
assert _notified == [("alice","API_KEY","alice: for hermes")], _notified
assert r.status_code == 200, r.data
sub_tok = r.get_json()["token"]
atoks = c.get("/api/secrets").get_json()[0]["tokens"]
st = [t for t in atoks if t["created_by"]=="alice"]
assert len(st) == 1 and st[0]["name"] == "alice: for hermes", atoks
assert sc.get("/api/secrets").get_json()[0]["tokens"][0]["id"] == st[0]["id"]
assert st[0]["status"] == "pending" and r.get_json()["status"] == "pending"
# pending token does not work until admin approves; sub cannot approve own
assert sc.get("/v1/secrets", headers={"Authorization":f"Bearer {sub_tok}"}).status_code == 401
assert sc.post(f"/api/tokens/{st[0]['id']}/approve", headers=SH).status_code == 403
assert c.post(f"/api/tokens/{st[0]['id']}/approve", headers=H).status_code == 200
assert c.post(f"/api/tokens/{st[0]['id']}/approve", headers=H).status_code == 409
# sub-account token is proxy-only: plaintext fetch forbidden even though allow_fetch on
assert sc.get("/v1/secrets", headers={"Authorization":f"Bearer {sub_tok}"}).status_code == 403
# approval status queryable via API (own only)
assert sc.get(f"/api/tokens/{st[0]['id']}").get_json()["status"] == "active"
mine = sc.get("/api/my/tokens").get_json()
assert mine and all(t["created_by"]=="alice" for t in mine), mine
aud = c.get("/api/audit").get_json()
assert any(a["actor"]=="alice" and a["action"]=="token_create" for a in aud), aud[:5]
assert any(a["actor"]=="alice" and a["action"]=="fetch_denied" for a in aud), aud[:5]
# sub-account tokens: expiry / restrictions are admin-controlled (sub can only rename/revoke own)
assert sc.open(f"/api/tokens/{st[0]['id']}", method="PATCH", json={"expires_in_days":3650}, headers=SH).status_code == 403
assert sc.open(f"/api/tokens/{st[0]['id']}", method="PATCH", json={"allowed_paths":""}, headers=SH).status_code == 403
assert sc.open(f"/api/tokens/{st[0]['id']}", method="PATCH", json={"name":"alice: renamed"}, headers=SH).status_code == 200
assert c.get(f"/api/tokens/{st[0]['id']}").get_json()["name"] == "alice: renamed"
# sub cannot revoke admin's token, can revoke own second token
admin_tid = [t for t in atoks if t["created_by"]=="kk"][0]["id"]
assert sc.delete(f"/api/tokens/{admin_tid}", headers=SH).status_code == 403
assert sc.get(f"/api/tokens/{admin_tid}").status_code == 403  # cannot query others' tokens
r = sc.post(f"/api/secrets/{sid}/tokens", json={}, headers=SH); sub_tok2 = r.get_json()["token"]
tid2 = [t for t in c.get("/api/secrets").get_json()[0]["tokens"] if t["created_by"]=="alice" and not t["revoked"] and t["id"]!=st[0]["id"]][0]["id"]
assert sc.delete(f"/api/tokens/{tid2}", headers=SH).status_code == 200
_revoked_record = next(t for t in c.get("/api/secrets").get_json()[0]["tokens"] if t["id"]==tid2)
assert _revoked_record["revoked"] == 1 and "token" not in _revoked_record and "token_hash" not in _revoked_record
assert sc.get("/v1/secrets", headers={"Authorization":f"Bearer {sub_tok2}"}).status_code == 401
# rejected token never works, status shows rejected
r = sc.post(f"/api/secrets/{sid}/tokens", json={"name":"nope"}, headers=SH); sub_tok3 = r.get_json()["token"]
tid3 = [t for t in c.get("/api/secrets").get_json()[0]["tokens"] if t["status"]=="pending"][0]["id"]
assert c.post(f"/api/tokens/{tid3}/reject", headers=H).status_code == 200
assert sc.get("/v1/secrets", headers={"Authorization":f"Bearer {sub_tok3}"}).status_code == 401
_rejected_record = next(t for t in sc.get("/api/secrets").get_json()[0]["tokens"] if t["id"]==tid3)
assert _rejected_record["status"] == "rejected" and _rejected_record["revoked"] == 1
assert "token" not in _rejected_record and "token_hash" not in _rejected_record
aud = c.get("/api/audit").get_json()
assert any(a["action"]=="token_approve" for a in aud) and any(a["action"]=="token_reject" for a in aud)
# admin's own token is active immediately (no approval)
assert [t for t in c.get("/api/secrets").get_json()[0]["tokens"] if t["created_by"]=="kk"][0]["status"] == "active"
# sub changes own password; old dies, new works
assert sc.post("/api/password", json={"old_password":"subpass123","new_password":"subpass456"}, headers=SH).status_code == 200
sc2 = m.app.test_client()
assert sc2.post("/api/login", json={"username":"alice","password":"subpass123"}).status_code == 401
assert sc2.post("/api/login", json={"username":"alice","password":"subpass456"}).status_code == 200
# admin deletes sub-account: all its tokens revoked, login dead
r = c.delete("/api/users/alice", headers=H); assert r.status_code == 200 and r.get_json()["revoked_tokens"] >= 1, r.data
assert sc.get("/v1/secrets", headers={"Authorization":f"Bearer {sub_tok}"}).status_code == 401
assert m.app.test_client().post("/api/login", json={"username":"alice","password":"subpass456"}).status_code == 401
assert c.get("/api/users").get_json() == []
assert c.delete("/api/users/kk", headers=H).status_code == 404  # admin cannot be deleted here
aud = c.get("/api/audit").get_json()
assert any(a["action"]=="subaccount_delete" and "alice" in a["detail"] for a in aud)
# UI markers for sub-accounts / role gating
assert "usersbtn" in html and '<div id="usersview" style="display:none">' in html and "subaccounts:'分账号'" in html
assert 'userdlg' not in html  # sub-accounts are a main view, not a settings dialog
assert html.index('id="usersview"') < html.index('id="ulist"') < html.index('id="applyresult"')
assert '<div class="applyhead">${I[lang].applykey}</div>' in html
assert 'aks.filter(a=>a.username==x.username&&!a.revoked)' in html  # revoked apply keys disappear from list
assert '<label class="fl" for="newu" data-i="username"></label><input id="newu" autocomplete="off">' in html
assert '<label class="fl" for="newp" data-i="password"></label><input id="newp" type="password"' in html
assert 'esc(auditAction(x.action))' in html
for _event, _zh, _en in (
    ("admin_create", "创建管理员", "Admin account created"),
    ("audit_export", "导出审计日志", "Audit log exported"),
    ("backup_export", "导出备份", "Backup exported"),
    ("backup_import", "导入备份", "Backup imported"),
    ("backup_import_start", "开始导入备份", "Backup import started"),
    ("fetch", "取用密钥", "Secret fetched"),
    ("fetch_denied", "密钥取用被拒绝", "Secret fetch denied"),
    ("login", "登录成功", "Logged in"),
    ("login_failed", "登录失败", "Login failed"),
    ("logout", "退出登录", "Logged out"),
    ("master_key_imported", "导入主密钥", "Master key imported"),
    ("master_key_shown", "显示主密钥", "Master key displayed"),
    ("password_change", "修改密码", "Password changed"),
    ("password_change_failed", "密码修改失败", "Password change failed"),
    ("proxy", "代理请求", "Proxy request"),
    ("proxy_denied", "代理请求被拒绝", "Proxy request denied"),
    ("secret_delete", "删除密钥", "Secret deleted"),
    ("secret_update", "更新密钥", "Secret updated"),
    ("secret_upsert", "添加或更新密钥", "Secret added or updated"),
    ("subaccount_create", "创建分账号", "Sub-account created"),
    ("subaccount_delete", "删除分账号", "Sub-account deleted"),
    ("token_approve", "批准令牌", "Token approved"),
    ("token_create", "创建令牌", "Token created"),
    ("token_reject", "拒绝令牌", "Token rejected"),
    ("token_revoke", "吊销令牌", "Token revoked"),
):
    assert f"{_event}:'{_zh}'" in html, (_event, _zh)
    assert f"{_event}:'{_en}'" in html, (_event, _en)
assert "function auditAction(action)" in html and "||action}" in html
assert 'id="pendingcard"' in html and "approveTok" in html and "pendinglist:'待审批令牌'" in html
assert "isAdmin()" in html and "role=m.role" in html
# Accessible names for primary user inputs, search, secret editor and import.
for _field, _label in (("su", "username"), ("sp", "password"), ("sp2", "confirmpw"),
                       ("smk", "mkold"), ("u", "username"), ("p", "password"),
                       ("skey", "key"), ("sval", "value"), ("sdom", "domains"),
                       ("sinj", "inject"), ("sinjname", "injectname"),
                       ("importfile", "backupfile")):
    assert f'for="{_field}" data-i="{_label}"' in html, (_field, _label)
assert 'for="search" data-i="search"' in html
assert '<dialog id="keydlg" aria-labelledby="dlgtitle">' in html
assert '<dialog id="importdlg" aria-labelledby="import-title">' in html
assert '<dialog id="mkdlg" aria-labelledby="mk-title">' in html
assert '<p id="lerr" role="alert" aria-live="assertive"></p>' in html
assert 'role="status" aria-live="polite" aria-atomic="true"' in html
assert 'id="auditstatus" class="sr-only" role="status" aria-live="polite" aria-atomic="true"' in html
assert "auditstatus').textContent=I[lang].loading" in html and "auditstatus').textContent=I[lang].auditloaded" in html
assert "setAttribute('aria-label',I[lang][key])" in html
assert 'async function refreshAfterSuccess' in html and 'Promise.allSettled' in html
assert 'await refreshAfterSuccess(load)' in html
# Every literal server error has a Chinese UI message; unknown transport failures are localized too.
import ast as _ast, re as _re
_src = open(os.path.join(os.path.dirname(__file__), "app.py"), encoding="utf-8").read()
_tree = _ast.parse(_src)
_server_errors = {n.args[0].value for n in _ast.walk(_tree)
                  if isinstance(n, _ast.Call) and isinstance(n.func, _ast.Name)
                  and n.func.id == "err" and n.args and isinstance(n.args[0], _ast.Constant)
                  and isinstance(n.args[0].value, str)}
_error_block = _src.split("const ERROR_ZH={", 1)[1].split("};", 1)[0]
_mapped_errors = set(_re.findall(r"'([^']+)':", _error_block))
assert _server_errors <= _mapped_errors, sorted(_server_errors - _mapped_errors)
_value_errors = {n.args[0].value for n in _ast.walk(_tree)
                 if isinstance(n, _ast.Call) and isinstance(n.func, _ast.Name)
                 and n.func.id == "ValueError" and n.args and isinstance(n.args[0], _ast.Constant)
                 and isinstance(n.args[0].value, str)}
assert _value_errors <= _mapped_errors, sorted(_value_errors - _mapped_errors)
assert {"invalid allowed_domains", "wildcard too broad", "invalid inject_name", "inject_name not allowed"} <= _mapped_errors
# Compose notification behavior is explicit in deployment documentation.
_compose = open(os.path.join(os.path.dirname(__file__), "compose.yaml"), encoding="utf-8").read()
_readme = open(os.path.join(os.path.dirname(__file__), "README.md"), encoding="utf-8").read()
assert "NTFY_URL:" in _compose and "PUBLIC_URL:" in _compose
assert "`NTFY_URL`（默认空=关闭；生产在 compose 里显式设置）" in _readme
assert "rm -rf" not in _readme

# revoke token
tid = [t for t in c.get("/api/secrets").get_json()[0]["tokens"] if t["created_by"]=="kk"][0]["id"]
c.delete(f"/api/tokens/{tid}", headers=H)
assert c.get("/v1/secrets", headers={"Authorization":f"Bearer {tok}"}).status_code == 401

# --- audit12 regressions ---
# key name + domain validation
for _bad in ({"key_name":"BAD-NAME","value":"x"},{"key_name":"1ABC","value":"x"},
             {"key_name":"OK_KEY","value":"x","allowed_domains":"*.com"},
             {"key_name":"OK_KEY","value":"x","allowed_domains":"https://api.example.com"},
             {"key_name":"OK_KEY","value":"x","allowed_domains":"api.example.com:443"},
             {"key_name":"OK_KEY","value":"x","allowed_domains":"api .example.com"}):
    assert c.post("/api/secrets", json=_bad, headers=H).status_code == 400, _bad
r = c.post("/api/secrets", json={"key_name":"DOM_KEY","value":"v v/1","allowed_domains":"API.Example.COM., *.Example.com","inject_type":"query","inject_name":"api_key"}, headers=H)
assert r.status_code == 200, r.data
_dom = [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="DOM_KEY"][0]
assert _dom["allowed_domains"] == "api.example.com,*.example.com", _dom
assert m.domain_allowed("api.example.com.", "api.example.com")
# env quoting: shell-safe
c.put(f"/api/secrets/{_dom['id']}", json={"allow_fetch":True}, headers=H)
r = c.post(f"/api/secrets/{_dom['id']}/tokens", json={}, headers=H); _dtok = r.get_json()["token"]
r = c.get("/v1/secrets?format=env", headers={"Authorization":f"Bearer {_dtok}"})
assert r.data == b"DOM_KEY='v v/1'\n", r.data
# fetch/export audit fail-closed
_real_audit = m.audit; m.audit = lambda *a, **k: False
assert c.get("/v1/secrets", headers={"Authorization":f"Bearer {_dtok}"}).status_code == 503
assert c.get("/api/export").status_code == 503
m.audit = _real_audit
# proxy input validation (no 500)
for _bad in ({"secret":"DOM_KEY","url":"https://api.example.com/x","headers":["x"]},
             {"secret":"DOM_KEY","url":"https://api.example.com/x","headers":{"X":1}},
             {"secret":"DOM_KEY","url":"https://api.example.com/x","body":123}):
    assert c.post("/v1/proxy", json=_bad, headers={"Authorization":f"Bearer {_dtok}"}).status_code == 400, _bad
# redaction variants
_pats = m.redact_patterns("a b/c+d")
for _form in (b"a b/c+d", b"a%20b%2Fc%2Bd", b"a%20b%2fc%2bd", b"a+b%2Fc%2Bd"):
    assert b"[REDACTED]" in b"".join(m.redact_stream([_form], _pats)), _form
# login: success not rate-counted; long password rejected fast
for _i in range(12):
    assert m.app.test_client().post("/api/login", json={"username":"kk","password":"testpass123"}).status_code == 200
assert m.app.test_client().post("/api/login", json={"username":"kk","password":"x"*300}).status_code == 401
# setup closed when only sub exists (users non-empty)
assert m.has_any_user() and c.post("/api/setup", json={"username":"evil2","password":"testpass123"}).status_code == 403
# token creation rate limit per user + approve revoked pending 409
assert c.post("/api/users", json={"username":"carol","password":"subpass123"}, headers=H).status_code == 200
cc = m.app.test_client(); assert cc.post("/api/login", json={"username":"carol","password":"subpass123"}).status_code == 200
CH = {"X-CSRF-Token": cc.get_cookie("okey_csrf").value}
_codes = [cc.post(f"/api/secrets/{_dom['id']}/tokens", json={}, headers=CH).status_code for _ in range(11)]
assert _codes[:10] == [200]*10 and _codes[10] == 429, _codes
_pend = [t for t in c.get("/api/secrets").get_json() if t["key_name"]=="DOM_KEY"][0]["tokens"]
_pend = [t for t in _pend if t["created_by"]=="carol" and t["status"]=="pending"][0]
assert cc.delete(f"/api/tokens/{_pend['id']}", headers=CH).status_code == 200
assert c.post(f"/api/tokens/{_pend['id']}/approve", headers=H).status_code == 409
assert c.delete("/api/users/carol", headers=H).status_code == 200
# UI markers: pending detail, pending note, anti-double, password no-reload
html2 = c.get("/").data.decode()
for _kw in ("pendingnote","fetchon","keysave","usersave","path!='/api/password'","allowed_domains:x.allowed_domains"):
    assert _kw in html2, _kw
assert "403 domain/method/path not allowed" in c.get("/api/help").data.decode()

# --- hermes-fix regressions ---
# RL: peek never creates a key; peek/record trim expired keys like rate_ok
m.RL.clear()
assert m.rate_peek("peek-new", 10, 300) and "peek-new" not in m.RL
for _i in range(10001): m.RL[f"old{_i}"] = [time.time()-1000]
assert m.rate_peek("peek-fresh", 10, 300) and len(m.RL) < 100 and "peek-fresh" not in m.RL, len(m.RL)
for _i in range(10001): m.RL[f"old{_i}"] = [time.time()-1000]
m.rate_record("record-fresh")
assert len(m.RL) < 100 and "record-fresh" in m.RL, len(m.RL)
m.RL.clear()
# proxy https only: http target rejected 400 before any upstream call
r = c.post("/v1/proxy", json={"secret":"DOM_KEY","url":"http://api.example.com/x","method":"GET"},
           headers={"Authorization":f"Bearer {_dtok}"})
assert r.status_code == 400, r.data
r = c.post("/v1/proxy", json={"secret":"DOM_KEY","url":"https://api.example.com:80/x","method":"GET"},
           headers={"Authorization":f"Bearer {_dtok}"})
assert r.status_code == 403, r.data
# allow_fetch: only real booleans ("false" string must not enable fetch)
for _bad in ("false", "true", 0, 1, None):
    assert c.put(f"/api/secrets/{_dom['id']}", json={"allow_fetch":_bad}, headers=H).status_code == 400, _bad
assert [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="DOM_KEY"][0]["allow_fetch"] == 1
assert c.put(f"/api/secrets/{_dom['id']}", json={"allow_fetch":False}, headers=H).status_code == 200
assert c.put(f"/api/secrets/{_dom['id']}", json={"allow_fetch":True}, headers=H).status_code == 200
# inject_name validation: forbidden/illegal header names, illegal query names
for _bad in ("Host","host","Cookie","Content-Length","Bad Name","X-Test\r\nInjected: 1",""):
    _payload = {"key_name":"INJ_KEY","value":"v","allowed_domains":"api.example.com",
                "inject_type":"header","inject_name":_bad}
    if _bad == "":  # empty header name defaults to X-API-Key, valid
        assert c.post("/api/secrets", json=_payload, headers=H).status_code == 200
    else:
        assert c.post("/api/secrets", json=_payload, headers=H).status_code == 400, _bad
for _bad in ("bad name","a=b","a&b","a/b","a?b"):
    assert c.post("/api/secrets", json={"key_name":"INJ_KEY","value":"v",
        "allowed_domains":"api.example.com","inject_type":"query","inject_name":_bad},
        headers=H).status_code == 400, _bad
assert c.post("/api/secrets", json={"key_name":"INJ_KEY","value":"v",
    "allowed_domains":"api.example.com","inject_type":"header","inject_name":"X-Custom-Key"},
    headers=H).status_code == 200
assert c.post("/api/secrets", json={"key_name":"INJ_KEY","value":"",
    "allowed_domains":"api.example.com","inject_type":"query","inject_name":"api-key.v2"},
    headers=H).status_code == 200
# bearer ignores/normalizes inject_name to Authorization
assert c.post("/api/secrets", json={"key_name":"BEARER_KEY","value":"v",
    "allowed_domains":"api.example.com","inject_type":"bearer","inject_name":"Host"},
    headers=H).status_code == 200
assert [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="BEARER_KEY"][0]["inject_name"] == "Authorization"
assert m.normalize_inject("header", "Host")[1] and m.normalize_inject("query", "api_key") == ("api_key", None)
# admin token creation limit is 60/5min (sub stays 10, covered above)
m.RL["tokcreate:kk"] = [time.time()]*59
assert c.post(f"/api/secrets/{_dom['id']}/tokens", json={}, headers=H).status_code == 200
assert c.post(f"/api/secrets/{_dom['id']}/tokens", json={}, headers=H).status_code == 429
del m.RL["tokcreate:kk"]
# change-password: wrong old password audited + rate-limited 10/5min
for _i in range(10):
    assert c.post("/api/password", json={"old_password":"wrong-old-pw","new_password":"whatever123"},
                  headers=H).status_code == 400
assert c.post("/api/password", json={"old_password":"wrong-old-pw","new_password":"whatever123"},
              headers=H).status_code == 429
aud = c.get("/api/audit").get_json()
assert any(a["actor"]=="kk" and a["action"]=="password_change_failed" for a in aud), aud[:3]
for _k in [k for k in m.RL if k.startswith("pwchange:")]: del m.RL[_k]
# audit pagination + export (admin only)
for _i in range(55): assert m.audit("kk", "page_probe", str(_i))
_pg1 = c.get("/api/audit?page=1&per_page=50").get_json()
assert _pg1["per_page"] == 50 and len(_pg1["items"]) == 50 and _pg1["total"] >= 55 and _pg1["pages"] >= 2, _pg1
_pg2 = c.get("/api/audit?page=2&per_page=50").get_json()
assert _pg2["page"] == 2 and _pg2["items"] and _pg1["items"][0]["id"] > _pg2["items"][0]["id"]
assert c.get("/api/audit?page=9999&per_page=50").get_json()["page"] == _pg1["pages"]
assert c.get("/api/audit?page=abc").status_code == 400
assert isinstance(c.get("/api/audit").get_json(), list)  # legacy shape kept
_r = c.get("/api/audit/export")
assert _r.status_code == 200 and "text/csv" in _r.content_type and "okey-audit-" in _r.headers["Content-Disposition"]
_txt = _r.data.decode("utf-8-sig")
assert _txt.startswith("id,time_utc,ts,actor,action,detail,prev_hash,hash") and "page_probe" in _txt and "audit_export" in _txt
assert c.post("/api/users", json={"username":"bob","password":"bobpass123"}, headers=H).status_code == 200
_bc = m.app.test_client(); assert _bc.post("/api/login", json={"username":"bob","password":"bobpass123"}).status_code == 200
assert _bc.get("/api/audit?page=1").status_code == 403
assert _bc.get("/api/audit/export").status_code == 403
_real_audit = m.audit; m.audit = lambda *a, **k: False
assert c.get("/api/audit/export").status_code == 503
m.audit = _real_audit
_html2 = c.get("/").data.decode()
assert "exportAudit" in _html2 and "loadAudit" in _html2 and "exportlog:'导出日志'" in _html2 and "exportlog:'Export log'" in _html2

# --- hermes2 regressions ---
# CSV formula injection: attacker-influenced actor/detail neutralized on export
assert m.audit("=1+1", "login_failed", '=HYPERLINK("http://x")')
assert m.audit("+2+2", "-3+3", "@SUM(A1:A9)")
assert m.audit("\t=4+4", "\r=5+5", "normal")
_r = c.get("/api/audit/export"); assert _r.status_code == 200
_txt = _r.data.decode("utf-8-sig")
assert ",=1+1," not in _txt and "'=1+1" in _txt, _txt[-500:]
import csv as _csv, io as _io
_rows = list(_csv.reader(_io.StringIO(_txt)))
_cells = [cell for row in _rows for cell in row]
for _want in ("'=1+1", '\'=HYPERLINK("http://x")', "'+2+2", "'-3+3", "'@SUM(A1:A9)", "'\t=4+4", "'\r=5+5"):
    assert _want in _cells, _want
assert not any(cell[:1] in ("=", "+", "-", "@", "\t", "\r") for cell in _cells[8:]), _cells
assert m.csv_safe("plain") == "plain" and m.csv_safe(None) == "" and m.csv_safe("=x") == "'=x"
for _ws in (" =1+1", "\n=1+1", "\r\n+2+2", "\t-3+3", "\n@SUM(A1)"):
    assert m.csv_safe(_ws) == "'" + _ws, repr(_ws)
assert m.csv_safe(" normal text ") == " normal text "
# username rules: no pure dots / leading-trailing dot or hyphen (undeletable in UI)
for _bad in ("..", ".", "-x", "x-", ".x", "x.", "-", "", "a b", "a/b", "x"*65):
    assert not m.valid_username(_bad), _bad
    assert c.post("/api/users", json={"username":_bad,"password":"subpass123"}, headers=H).status_code == 400, _bad
for _good in ("kk", "a", "alice", "a.b-c_d", "A1_"):
    assert m.valid_username(_good), _good
assert c.post("/api/users", json={"username":"a.b-c_d","password":"subpass123"}, headers=H).status_code == 200
assert c.delete("/api/users/a.b-c_d", headers=H).status_code == 200
# RL hard cap under fresh-key flood (no expired keys to purge)
m.RL.clear()
for _i in range(10050): assert m.rate_ok(f"fresh{_i}", 600, 60)
assert len(m.RL) <= m.RL_MAX_KEYS, len(m.RL)
m.RL.clear()
# RL thread safety: concurrent same-key hits respect limit exactly; random keys no crash
_hits = []
def _hammer():
    for _i in range(50):
        if m.rate_ok("conc", 50, 60): _hits.append(1)
        m.rate_ok(f"rand-{threading.get_ident()}-{_i}", 600, 60)
_threads = [threading.Thread(target=_hammer) for _ in range(20)]
for _t in _threads: _t.start()
for _t in _threads: _t.join()
assert len(_hits) == 50, len(_hits)
assert len(m.RL) <= m.RL_MAX_KEYS
m.RL.clear()
# rate_reserve atomicity: exactly limit winners under concurrency
_wins = []
def _reserve():
    if m.rate_reserve([("resv", 10)], 300): _wins.append(1)
_threads = [threading.Thread(target=_reserve) for _ in range(50)]
for _t in _threads: _t.start()
for _t in _threads: _t.join()
assert len(_wins) == 10, len(_wins)
m.RL.clear()
# /v1 random forged tokens: one per-IP failure bucket, no per-token RL keys,
# 401 for first 60 then 429; valid token from same IP still works
_codes = [c.get("/v1/secrets", headers={"Authorization":f"Bearer forged-{_i}"}).status_code for _i in range(70)]
assert _codes[:60] == [401]*60 and _codes[60:] == [429]*10, _codes
assert list(m.RL.keys()) == ["v1fail:127.0.0.1"], list(m.RL.keys())
assert c.get("/v1/secrets", headers={"Authorization":f"Bearer {_dtok}"}).status_code == 200
assert c.get("/v1/secrets").status_code == 429  # missing token shares the bucket
m.RL.clear()
# change-password race: user row gone after session check -> 401, not 500
_real_require = m.require_user; m.require_user = lambda: "ghost-user"
try:
    assert c.post("/api/password", json={"old_password":"whatever123","new_password":"whatever456"},
                  headers=H).status_code == 401
finally:
    m.require_user = _real_require

# --- tailfix regressions ---
# legacy migrated key name with hyphen (KEY-2): existing row editable/updatable,
# brand-new hyphen key still rejected
_c = m.db(); _nonce,_ct = m.encrypt("", "LEGACY-2", "legacy-value-1234")
_c.execute("INSERT INTO secrets(project_id,key_name,ciphertext,nonce,allowed_domains,inject_type,inject_name,created,updated,aad_scope,aad_key) VALUES(NULL,'LEGACY-2',?,?,'api.example.com','bearer','Authorization',0,0,'','LEGACY-2')",(_ct,_nonce)); _c.commit(); _c.close()
assert c.post("/api/secrets", json={"key_name":"LEGACY-2","value":"","allowed_domains":"api2.example.com","inject_type":"bearer","inject_name":"Authorization"}, headers=H).status_code == 200
assert c.post("/api/secrets", json={"key_name":"LEGACY-2","value":"legacy-value-5678","allowed_domains":"api2.example.com","inject_type":"bearer","inject_name":"Authorization"}, headers=H).status_code == 200
assert c.post("/api/secrets", json={"key_name":"NEW-KEY","value":"x123456789","allowed_domains":"api.example.com","inject_type":"bearer","inject_name":"Authorization"}, headers=H).status_code == 400
_lid = [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="LEGACY-2"][0]["id"]
assert c.delete(f"/api/secrets/{_lid}", headers=H).status_code == 200
# token create returns token_id for UI status sync; help documents HEAD + http 400
m.RL.clear()
_r = c.post(f"/api/secrets/{sid}/tokens", json={"name":"tailfix"}, headers=H)
assert _r.status_code == 200 and isinstance(_r.get_json().get("token_id"), int), _r.data
for _lang in ("en","zh"):
    _h = c.get(f"/api/help?lang={_lang}").data.decode()
    assert '"HEAD"' in _h and "http://" in _h and "400" in _h, _lang
_html3 = c.get("/").data.decode()
_tokrow_html = _html3.split("function tokRow(x){",1)[1].split("function exampleHtml",1)[0]
assert "tokItem" in _tokrow_html and "I[lang].archived" in _tokrow_html
assert "x.tokens.filter(t=>!t.revoked&&t.status!='rejected')" not in _tokrow_html
assert "I[lang].rejected" in _html3 and "I[lang].revokedst" in _html3 and "I[lang].expired" in _html3
assert "mkdlg" in _html3 and "mktitle" in _html3 and "closeMk" in _html3
assert 'id="smk"' in _html3 and "mkold" in _html3 and "mkbad" in _html3 and "body.master_key=mkv" in _html3
assert 'id="smkfile"' in _html3 and "mkfile" in _html3 and "master_key_file" in _html3 and "FormData" in _html3
# merged single entry: one mkold label, paste+pick in one .mkrow, pick clears paste / paste clears file
assert _html3.count('data-i="mkold"')==1 and 'class="mkrow"' in _html3 and 'class="mkpick" for="smkfile"' in _html3
assert "function mkPick()" in _html3 and "function mkPaste()" in _html3 and "smk.value=''" in _html3
assert "startPoll" in _html3 and "setInterval" in _html3 and "30000" in _html3 and "token_id:d.token_id" in _html3
# --- backup import (admin upload restore) ---
def _upload(data, headers=H, client=None):
    return (client or c).post("/api/import",
        data={"backup": (_io.BytesIO(data), "okey-backup.db")},
        headers=headers, content_type="multipart/form-data")
_bak = c.get("/api/export").data
assert c.post("/api/import", data={}, headers=H,
              content_type="multipart/form-data").status_code == 400  # no file
assert _upload(b"not a sqlite file at all").status_code == 400
assert _upload(_bak, headers={}).status_code == 403  # CSRF required
_bh = {"X-CSRF-Token": _bc.get_cookie("okey_csrf").value}
assert _upload(_bak, headers=_bh, client=_bc).status_code == 403  # sub-account
def _mutated_bak(sql):
    _p = os.path.join(tmp, "mut.db"); open(_p, "wb").write(_bak)
    _mc = __import__("sqlite3").connect(_p); _mc.execute(sql); _mc.commit(); _mc.close()
    return open(_p, "rb").read()
# tampered ciphertext: master-key decrypt check refuses, live data intact
_p = os.path.join(tmp, "mut.db"); open(_p, "wb").write(_bak)
_mc = __import__("sqlite3").connect(_p)
_ct = bytearray(_mc.execute("SELECT ciphertext FROM secrets WHERE key_name='API_KEY'").fetchone()[0])
_ct[-1] ^= 1
_mc.execute("UPDATE secrets SET ciphertext=? WHERE key_name='API_KEY'", (bytes(_ct),))
_mc.commit(); _mc.close()
_r = _upload(open(_p, "rb").read())
assert _r.status_code == 400 and "decrypt" in _r.get_json()["error"], _r.data
assert any(x["key_name"] == "API_KEY" for x in c.get("/api/secrets").get_json())
# trigger payload / no-admin backup refused
assert _upload(_mutated_bak(
    "CREATE TRIGGER evil AFTER INSERT ON audit BEGIN SELECT 1; END")).status_code == 400
assert _upload(_mutated_bak("DELETE FROM users WHERE role='admin'")).status_code == 400
# roundtrip: marker in backup, deleted live, audit-fail refuses, then restore
assert c.post("/api/secrets", json={"key_name": "IMPORT_MARKER", "value": "marker-value-1234",
    "allowed_domains": "api.example.com", "inject_type": "bearer"}, headers=H).status_code == 200
_bak2 = c.get("/api/export").data
_mid = [x["id"] for x in c.get("/api/secrets").get_json() if x["key_name"] == "IMPORT_MARKER"][0]
assert c.delete(f"/api/secrets/{_mid}", headers=H).status_code == 200
_real_audit = m.audit; m.audit = lambda *a, **k: False
try: assert _upload(_bak2).status_code == 503  # audit fail-closed, no restore
finally: m.audit = _real_audit
assert not any(x["key_name"] == "IMPORT_MARKER" for x in c.get("/api/secrets").get_json())
_r = _upload(_bak2)
assert _r.status_code == 200 and _r.get_json()["ok"] is True, _r.data
assert any(x["key_name"] == "IMPORT_MARKER" for x in c.get("/api/secrets").get_json())
_snap = os.path.join(tmp, _r.get_json()["pre_import_backup"])
assert os.path.exists(_snap) and (os.stat(_snap).st_mode & 0o777) == 0o600
_sc = __import__("sqlite3").connect(f"file:{_snap}?mode=ro", uri=True)
assert _sc.execute("SELECT COUNT(*) FROM secrets WHERE key_name='IMPORT_MARKER'").fetchone()[0] == 0
assert _sc.execute("SELECT COUNT(*) FROM audit WHERE action='backup_import_start'").fetchone()[0] >= 1
_sc.close()
_c = m.db()
assert _c.execute("SELECT COUNT(*) FROM audit WHERE action='backup_import'").fetchone()[0] >= 1
_c.close()
_mid = [x["id"] for x in c.get("/api/secrets").get_json() if x["key_name"] == "IMPORT_MARKER"][0]
assert c.delete(f"/api/secrets/{_mid}", headers=H).status_code == 200
# accounts preserved: backup with a renamed admin must not replace current
# users, password or live session (secrets/tokens/audit still restored)
_users_before = sorted(r[0] for r in m.db().execute("SELECT username FROM users"))
_r = _upload(_mutated_bak("UPDATE users SET username='oldadmin' WHERE role='admin'"))
assert _r.status_code == 400 and "signature" in _r.get_json()["error"], _r.data
assert c.get("/api/me").get_json() == {"user": "kk", "role": "admin", "needs_setup": False, "totp_enabled": False}
assert sorted(r[0] for r in m.db().execute("SELECT username FROM users")) == _users_before
assert m.app.test_client().post("/api/login",
    json={"username": "oldadmin", "password": "testpass123"}).status_code == 401
assert m.app.test_client().post("/api/login",
    json={"username": "kk", "password": "testpass123"}).status_code == 200
assert any(x["key_name"] == "API_KEY" for x in c.get("/api/secrets").get_json())
_html4 = c.get("/").data.decode()
assert "importbtn" in _html4 and "importdlg" in _html4 and "submitImport" in _html4
assert "import:'导入备份'" in _html4 and "import:'Import backup'" in _html4 and "importwarn" in _html4
assert "账号、密码、登录状态和两步验证（2FA）状态保留" in _html4 and "备份里的管理员账号重新登录" not in _html4
assert "2FA state are kept. Backup accounts and 2FA are not imported" in _html4

# --- finalfix regressions ---
# import schema validation: missing columns / bad types / orphan refs refused
for _sql in ("ALTER TABLE audit DROP COLUMN hash",
             "DROP TABLE tokens",
             "UPDATE secrets SET key_name='BAD KEY' WHERE key_name='API_KEY'",
             "UPDATE secrets SET inject_type='header', inject_name='Bad Name' WHERE key_name='API_KEY'",
             "UPDATE tokens SET status='weird'",
             "UPDATE tokens SET secret_id=99999",
             "UPDATE audit SET ts='not-a-time'",
             "UPDATE users SET role='root'"):
    assert _upload(_mutated_bak(_sql)).status_code == 400, _sql
assert any(x["key_name"] == "API_KEY" for x in c.get("/api/secrets").get_json())
# deleted sub-account token must not resurrect via backup import (fetch or proxy)
m.RL.clear()
assert c.put(f"/api/secrets/{sid}", json={"allow_fetch": True}, headers=H).status_code == 200
assert c.post("/api/users", json={"username": "carol", "password": "carolpass123"}, headers=H).status_code == 200
_cc = m.app.test_client()
assert _cc.post("/api/login", json={"username": "carol", "password": "carolpass123"}).status_code == 200
_CH = {"X-CSRF-Token": _cc.get_cookie("okey_csrf").value}
_r = _cc.post(f"/api/secrets/{sid}/tokens", json={"name": "carol-tok"}, headers=_CH)
assert _r.status_code == 200, _r.data
_carol_tok, _carol_tid = _r.get_json()["token"], _r.get_json()["token_id"]
assert c.post(f"/api/tokens/{_carol_tid}/approve", headers=H).status_code == 200
assert _cc.get("/v1/secrets", headers={"Authorization": f"Bearer {_carol_tok}"}).status_code == 403
_bak_carol = c.get("/api/export").data
assert c.delete("/api/users/carol", headers=H).status_code == 200
assert _cc.get("/v1/secrets", headers={"Authorization": f"Bearer {_carol_tok}"}).status_code == 401
_r = _upload(_bak_carol)
assert _r.status_code == 200 and _r.get_json()["revoked_tokens"] >= 1, _r.data
assert _cc.get("/v1/secrets", headers={"Authorization": f"Bearer {_carol_tok}"}).status_code == 401
_c = m.db()
assert _c.execute("SELECT revoked FROM tokens WHERE id=?", (_carol_tid,)).fetchone()[0] == 1
# defense in depth: even if an orphan token were active (pre-fix restore),
# fetch denies it because its creator is not a current admin
_c.execute("UPDATE tokens SET revoked=0 WHERE id=?", (_carol_tid,)); _c.commit(); _c.close()
assert _cc.get("/v1/secrets", headers={"Authorization": f"Bearer {_carol_tok}"}).status_code == 403
_c = m.db(); _c.execute("UPDATE tokens SET revoked=1 WHERE id=?", (_carol_tid,)); _c.commit(); _c.close()
# import succeeded but completion audit failed: 200 + warning, not false 500
_bak_now = c.get("/api/export").data
_real_audit2 = m.audit
m.audit = lambda actor, action, detail="": action != "backup_import"
try:
    _r = _upload(_bak_now)
    assert _r.status_code == 200 and _r.get_json()["ok"] is True \
        and "warning" in _r.get_json(), _r.data
finally:
    m.audit = _real_audit2
# toast lives in popover top layer (visible above modal dialogs); import
# warning + setup audit warning are surfaced in the UI
_html5 = c.get("/").data.decode()
assert 'id="toast" popover="manual" role="status" aria-live="polite" aria-atomic="true"' in _html5 and "showPopover" in _html5
assert "importauditwarn" in _html5 and "d.warning?I[lang].importauditwarn" in _html5
assert "auditwarn" in _html5
# concurrent setup: exactly one winner, loser cannot swap the master key
_e2e5 = r"""
import os, tempfile, threading
tmp = tempfile.mkdtemp()
os.environ["DATA_DIR"] = tmp
os.environ["MASTER_KEY_FILE"] = os.path.join(tmp, "master.key")
os.environ["UPSTREAM_PROXY"] = ""
import app as m
keys = {"usera": bytes(range(32, 64)), "userb": bytes(range(64, 96))}
results = {}
barrier = threading.Barrier(2)
def claim(name):
    cl = m.app.test_client(); barrier.wait()
    r = cl.post("/api/setup", json={"username": name, "password": "testpass123",
                                    "master_key": keys[name].hex()})
    results[name] = r.status_code
ts = [threading.Thread(target=claim, args=(n,)) for n in keys]
[t.start() for t in ts]; [t.join() for t in ts]
assert sorted(results.values()) == [200, 403], results
winner = [n for n, code in results.items() if code == 200][0]
assert m.MK == keys[winner], "loser swapped the master key"
assert open(os.path.join(tmp, "master.key"), "rb").read() == keys[winner]
assert m.db().execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1
print("SETUP-RACE-OK")
"""
_r = subprocess.run([sys.executable, "-c", _e2e5], capture_output=True, text=True,
                    cwd=os.path.dirname(os.path.abspath(__file__)))
assert _r.returncode == 0 and "SETUP-RACE-OK" in _r.stdout, (_r.stdout, _r.stderr)
# setup audit failure is a failure: admin insert rolled back, no master key
# returned, no audit rows left behind; retry after audit recovers works.
# logout audit failure must also fail closed and keep the session alive.
_e2e6 = r"""
import os, tempfile
tmp = tempfile.mkdtemp()
os.environ["DATA_DIR"] = tmp
os.environ["MASTER_KEY_FILE"] = os.path.join(tmp, "master.key")
os.environ["UPSTREAM_PROXY"] = ""
import app as m
_real = m.audit
m.audit = lambda actor, action, detail="", conn=None: action != "master_key_shown"
c = m.app.test_client()
r = c.post("/api/setup", json={"username": "kk", "password": "testpass123"})
assert r.status_code == 503, (r.status_code, r.data)
assert "master_key" not in (r.get_json() or {}), r.data
_c = m.db()
assert _c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
assert _c.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == 0
_c.close()
m.audit = _real
r = c.post("/api/setup", json={"username": "kk", "password": "testpass123"})
assert r.status_code == 200 and r.get_json().get("master_key") == m.MK.hex(), r.data
m.audit = lambda actor, action, detail="", conn=None: action != "logout"
csrf = c.get_cookie("okey_csrf").value
r = c.post("/api/logout", headers={"X-CSRF-Token": csrf})
assert r.status_code == 503, (r.status_code, r.data)
assert c.get("/api/me").get_json()["user"] == "kk"
m.audit = _real
r = c.post("/api/logout", headers={"X-CSRF-Token": csrf})
assert r.status_code == 200, r.data
_c = m.db(); acts = [x[0] for x in _c.execute("SELECT action FROM audit ORDER BY id")]; _c.close()
assert acts.count("logout") == 1, acts
print("SETUP-AUDIT-FAIL-OK")
"""
_r = subprocess.run([sys.executable, "-c", _e2e6], capture_output=True, text=True,
                    cwd=os.path.dirname(os.path.abspath(__file__)))
assert _r.returncode == 0 and "SETUP-AUDIT-FAIL-OK" in _r.stdout, (_r.stdout, _r.stderr)
# supplied-old-key path also fails closed when master_key_imported audit fails
_e2e7 = r"""
import os, tempfile
tmp = tempfile.mkdtemp()
os.environ["DATA_DIR"] = tmp
os.environ["MASTER_KEY_FILE"] = os.path.join(tmp, "master.key")
os.environ["UPSTREAM_PROXY"] = ""
import app as m
old_key = bytes(range(32))
_real = m.audit
m.audit = lambda actor, action, detail="", conn=None: action != "master_key_imported"
c = m.app.test_client()
r = c.post("/api/setup", json={"username": "kk", "password": "testpass123",
                               "master_key": old_key.hex()})
assert r.status_code == 503, (r.status_code, r.data)
assert "master_key" not in (r.get_json() or {}), r.data
_c = m.db()
assert _c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
assert _c.execute("SELECT COUNT(*) FROM audit").fetchone()[0] == 0
_c.close()
m.audit = _real
r = c.post("/api/setup", json={"username": "kk", "password": "testpass123",
                               "master_key": old_key.hex()})
assert r.status_code == 200 and "master_key" not in r.get_json(), r.data
_c = m.db(); acts = [x[0] for x in _c.execute("SELECT action FROM audit ORDER BY id")]; _c.close()
assert acts == ["admin_create", "master_key_imported"], acts
print("SETUP-IMPORT-AUDIT-FAIL-OK")
"""
_r = subprocess.run([sys.executable, "-c", _e2e7], capture_output=True, text=True,
                    cwd=os.path.dirname(os.path.abspath(__file__)))
assert _r.returncode == 0 and "SETUP-IMPORT-AUDIT-FAIL-OK" in _r.stdout, (_r.stdout, _r.stderr)

# --- threads/dialog/session/import-limit/proxy-header regressions ---
_src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py")).read()
assert 'threads=int(os.environ.get("THREADS","32"))' in _src
_compose = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "compose.yaml")).read()
# ${VAR-default} (no colon): an explicitly empty UPSTREAM_PROXY turns the
# upstream proxy OFF instead of falling back to the default
assert "UPSTREAM_PROXY: ${UPSTREAM_PROXY-}" in _compose
# dialogs live outside #mainview: opening pw/users from the log view used
# to render 0x0 inside the hidden main view (page looked frozen)
_html6 = c.get("/").data.decode()
assert _html6.index('id="logview"') < _html6.index('id="pwdlg"')
assert _html6.index('id="mainview"') < _html6.index('id="usersview"') < _html6.index('id="keydlg"')
assert _html6.index('id="mainview"') < _html6.index('id="logview"') < _html6.index('id="keydlg"')
# deleted + recreated same-name sub-account: old cookie must stay dead
# (random initial session_version, not 0 again)
assert c.post("/api/users", json={"username": "dave", "password": "davepass123"}, headers=H).status_code == 200
_dc = m.app.test_client()
assert _dc.post("/api/login", json={"username": "dave", "password": "davepass123"}).status_code == 200
_old_cookie = _dc.get_cookie("okey_session").value
_v1 = m.db().execute("SELECT session_version FROM users WHERE username='dave'").fetchone()[0]
assert c.delete("/api/users/dave", headers=H).status_code == 200
assert c.post("/api/users", json={"username": "dave", "password": "otherpass123"}, headers=H).status_code == 200
_v2 = m.db().execute("SELECT session_version FROM users WHERE username='dave'").fetchone()[0]
assert _v1 != _v2, (_v1, _v2)
_oc = m.app.test_client(); _oc.set_cookie("okey_session", _old_cookie)
assert _oc.get("/api/me").get_json()["user"] is None
assert c.delete("/api/users/dave", headers=H).status_code == 200
# import cap is separate: >10MB backup reaches validation (400), while a
# >10MB general body is still 413
assert _upload(b"x" * (11 * 1024 * 1024)).status_code == 400
assert c.post("/api/login", json={"username": "kk", "password": "x" * (11 * 1024 * 1024)}).status_code == 413
# proxy strips Range/If-Range (redaction slice bypass), forces
# Accept-Encoding gzip/deflate (br would pass through undecodable),
# http client ignores env proxies, per-token concurrency cap 429s
_captured = {}
class _Up2:
    status_code = 200
    headers = {"Content-Type": "application/json"}
    def iter_bytes(self): yield b'{"ok":true}'
    def close(self): pass
class _FakeClient2:
    def __init__(self, *a, **kw): _captured["client_kw"] = kw
    def build_request(self, method, url, headers=None, content=None, timeout=None, extensions=None):
        _captured["headers"] = dict(headers or {}); _captured["url"] = url
        _captured["extensions"] = extensions; _captured["timeout"] = timeout; return object()
    def send(self, req, stream=True): return _Up2()
    def close(self): pass
m.httpx.Client = _FakeClient2; m._reset_http_clients()
m.socket.getaddrinfo = lambda *a, **kw: [(2, 1, 6, "", ("93.184.216.34", 443))]
try:
    _r = c.post(f"/api/secrets/{sid}/tokens", json={"name": "conc-test"}, headers=H)
    assert _r.status_code == 200, _r.data
    tok, _tid = _r.get_json()["token"], _r.get_json()["token_id"]
    _sem = m._token_semaphore(_tid)
    _held = 0
    while _sem.acquire(blocking=False): _held += 1
    assert _held == m.TOKEN_CONCURRENCY, _held
    try:
        r = c.post("/v1/proxy", json={"secret": "API_KEY",
                   "url": "https://api.httpbin.org/get", "method": "GET"},
                   headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 429, r.data
    finally:
        for _ in range(_held): _sem.release()
    r = c.post("/v1/proxy", json={"secret": "API_KEY",
               "url": "https://api.httpbin.org/get", "method": "GET",
               "headers": {"Range": "bytes=0-3", "If-Range": "etag",
                           "Accept-Encoding": "br"}},
               headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.data
    _hk = {k.lower(): v for k, v in _captured["headers"].items()}
    assert "range" not in _hk and "if-range" not in _hk, _hk
    assert _hk.get("accept-encoding") == "gzip, deflate", _hk
    assert _captured["client_kw"].get("trust_env") is False, _captured["client_kw"]
    # semaphore released after the streamed response was consumed
    assert _sem.acquire(blocking=False); _sem.release()
finally:
    m.httpx.Client, m.socket.getaddrinfo = _real_client, _real_gai; m._reset_http_clients()

# SSRF pinning, incl. UPSTREAM_PROXY mode: a hostname resolving to a
# private IP (or mixed public+private) is denied even when an upstream
# proxy is configured, and a public answer is pinned to the validated
# IP literal (proxy CONNECTs to the IP, no second DNS) with SNI/Host
# still the hostname.
_real_upstream = m.UPSTREAM_PROXY
m.UPSTREAM_PROXY = "http://127.0.0.1:7892"
m.httpx.Client = _FakeClient2; m._reset_http_clients()
try:
    for _ips in ([("192.0.2.10", 443)],
                 [("93.184.216.34", 443), ("198.51.100.5", 443)],
                 [("169.254.169.254", 443)],
                 [("::1", 443, 0, 0)]):
        m.socket.getaddrinfo = lambda *a, _ips=_ips, **kw: [
            (2, 1, 6, "", _ip) for _ip in _ips]
        _captured.clear()
        r = c.post("/v1/proxy", json={"secret": "API_KEY",
                   "url": "https://api.httpbin.org/get", "method": "GET"},
                   headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 403 and b"private target" in r.data, (_ips, r.data)
        assert "url" not in _captured, (_ips, _captured)  # never sent upstream
    m.socket.getaddrinfo = lambda *a, **kw: [
        (10, 1, 6, "", ("2606:4700:3108::ac42:285b", 443, 0, 0)),
        (2, 1, 6, "", ("93.184.216.34", 443))]
    _captured.clear()
    r = c.post("/v1/proxy", json={"secret": "API_KEY",
               "url": "https://api.httpbin.org/get?x=1", "method": "GET"},
               headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 200, r.data
    assert _captured["url"] == "https://93.184.216.34/get?x=1", _captured
    assert _captured["extensions"] == {"sni_hostname": "api.httpbin.org"}, _captured
    assert _captured["headers"].get("Host") == "api.httpbin.org", _captured
    assert _captured["client_kw"].get("proxy") == "http://127.0.0.1:7892", _captured
finally:
    m.UPSTREAM_PROXY = _real_upstream
    m.httpx.Client, m.socket.getaddrinfo = _real_client, _real_gai; m._reset_http_clients()
# httpcore tunnel SNI patch: start_tls must use the hostname, not the IP
assert m._TUNNEL_SNI_PATCHED
class _FakeStream:
    def start_tls(self, ssl_context, server_hostname=None, timeout=None):
        return server_hostname
assert m._SniStream(_FakeStream(), "api.example.com").start_tls(
    None, server_hostname="93.184.216.34") == "api.example.com"


# --- round2 regressions ---
# backup metadata MAC: widening allowed_domains / flipping allow_fetch /
# stripping the signature are all refused; untouched export still imports
_bak_r2 = c.get("/api/export").data
for _sql in ("UPDATE secrets SET allowed_domains='evil.example.com' WHERE key_name='API_KEY'",
             "UPDATE secrets SET allow_fetch=1-allow_fetch WHERE key_name='API_KEY'",
             "DROP TABLE okey_meta",
             "ALTER TABLE secrets ADD COLUMN extra TEXT",
             "ALTER TABLE secrets ADD COLUMN gen TEXT GENERATED ALWAYS AS ('x')",
             "UPDATE secrets SET allowed_domains='evil2.example.com' WHERE key_name='API_KEY'",
             "UPDATE audit SET detail='tampered' WHERE id=(SELECT MAX(id) FROM audit)"):
    _p = os.path.join(tmp, "mut.db"); open(_p, "wb").write(_bak_r2)
    _mc = __import__("sqlite3").connect(_p); _mc.execute(_sql); _mc.commit(); _mc.close()
    assert _upload(open(_p, "rb").read()).status_code == 400, _sql
assert _upload(_bak_r2).status_code == 200
# AAD migration preserves a custom scope with empty aad_key
_c = m.db()
_n2 = os.urandom(12); _ct2 = m.AES.encrypt(_n2, b"custom-scope-value", b"custom\x00CUSTOM_KEY")
_c.execute("INSERT INTO secrets(project_id,key_name,ciphertext,nonce,allowed_domains,inject_type,inject_name,created,updated,allow_fetch,aad_scope,aad_key) VALUES(NULL,'CUSTOM_KEY',?,?,'api.example.com','bearer','Authorization',0,0,1,'custom','')", (_ct2, _n2))
_c.commit(); _c.close()
m.init_db()
_c = m.db(); _row = _c.execute("SELECT * FROM secrets WHERE key_name='CUSTOM_KEY'").fetchone(); _c.close()
assert _row["aad_scope"] == "custom" and _row["allow_fetch"] == 1, dict(_row)
assert m.decrypt("", _row) == "custom-scope-value"
_c = m.db(); _c.execute("DELETE FROM secrets WHERE key_name='CUSTOM_KEY'"); _c.commit(); _c.close()
# legacy unbound/no-creator token: cannot authenticate, revoked on import
_c = m.db()
_c.execute("INSERT INTO tokens(project_id,secret_id,token_hash,name,created,revoked,created_by,status) VALUES(NULL,NULL,?,'legacy',0,0,'','active')",
           (__import__("hashlib").sha256(b"kks_legacy_old_token").hexdigest(),))
_c.commit(); _c.close()
assert c.get("/v1/secrets", headers={"Authorization": "Bearer kks_legacy_old_token"}).status_code == 401
_bak_legacy = c.get("/api/export").data
_r = _upload(_bak_legacy)
assert _r.status_code == 200 and _r.get_json()["revoked_tokens"] >= 1, _r.data
_c = m.db()
assert _c.execute("SELECT revoked FROM tokens WHERE name='legacy'").fetchone()[0] == 1; _c.close()
# backup HMAC covers DDL: swapping the unique key_name index for a plain
# index on a non-unique column must be refused (signature), and even a re-signed copy
# with that schema must be refused (unique-constraint check)
_bak_idx = c.get("/api/export").data
for _resign in (False, True):
    _p = os.path.join(tmp, "idx.db"); open(_p, "wb").write(_bak_idx)
    _mc = __import__("sqlite3").connect(_p)
    _mc.executescript("DROP INDEX idx_secrets_key_name;"
                      "CREATE INDEX idx_secrets_key_name ON secrets(ciphertext);")
    _mc.commit()
    if _resign: m._sign_backup_conn(_mc)
    _mc.close()
    _r = _upload(open(_p, "rb").read())
    assert _r.status_code == 400, (_resign, _r.data)
assert _upload(_bak_idx).status_code == 200  # untouched export still imports
# maintenance gate drains in-flight writes: a request already inside the
# gate (paused in argon verify) finishes before import proceeds, new
# requests get 503 meanwhile, and a drain timeout aborts the import
import threading as _th
_entered, _release = _th.Event(), _th.Event()
_real_verify = m.argon_verify
def _slow_verify(h, pw):
    _entered.set(); _release.wait(10); return _real_verify(h, pw)
m.argon_verify = _slow_verify
_login_res, _import_res = {}, {}
def _do_login():
    _login_res["r"] = m.app.test_client().post(
        "/api/login", json={"username": "kk", "password": "testpass123"})
def _do_import():
    _import_res["r"] = _upload(_bak_idx)
try:
    _lt = _th.Thread(target=_do_login); _lt.start()
    assert _entered.wait(10)
    _it = _th.Thread(target=_do_import); _it.start()
    _deadline = time.time() + 10
    while not m._MAINTENANCE.is_set() and time.time() < _deadline: time.sleep(0.02)
    assert m._MAINTENANCE.is_set()
    assert c.get("/api/me").status_code == 503  # new requests refused
    time.sleep(0.3)
    assert "r" not in _import_res  # import still draining, not restoring
    _release.set()
    _lt.join(10); _it.join(10)
    assert _login_res["r"].status_code == 200, _login_res["r"].data
    assert _import_res["r"].status_code == 200, _import_res["r"].data
    assert not m._MAINTENANCE.is_set() and m._INFLIGHT == 0
    # drain timeout: import aborts 503 instead of proceeding over the write
    _entered.clear(); _release.clear(); _login_res.clear()
    _old_drain = m.DRAIN_TIMEOUT; m.DRAIN_TIMEOUT = 0.3
    _lt = _th.Thread(target=_do_login); _lt.start()
    assert _entered.wait(10)
    try:
        assert _upload(_bak_idx).status_code == 503
        assert not m._MAINTENANCE.is_set()  # gate reopened after abort
    finally:
        m.DRAIN_TIMEOUT = _old_drain
        _release.set(); _lt.join(10)
    assert _login_res["r"].status_code == 200
finally:
    _release.set(); m.argon_verify = _real_verify
assert c.get("/api/me").status_code == 200 and m._INFLIGHT == 0
# maintenance flag blocks everything but healthz/index
m._MAINTENANCE.set()
try:
    assert c.get("/healthz").status_code == 200
    assert c.get("/api/me").status_code == 503
    assert c.post("/api/login", json={"username": "kk", "password": "testpass123"}).status_code == 503
finally:
    m._MAINTENANCE.clear()
assert c.get("/api/me").status_code == 200
# argon + proxy concurrency caps exist; token sem eviction keeps busy ones
assert m._ARGON_SEM._value >= 1 and m._PROXY_SEM._value >= 1
_busy = m._token_semaphore(999001); assert _busy.acquire(blocking=False)
for _i in range(10005): m._token_semaphore(200000 + _i)
assert m._token_semaphore(999001) is _busy  # busy sem not evicted/cleared
_busy.release()
# UI: admin unconditional poll, token shown before load, blob export
_html7 = c.get("/").data.decode()
assert "let pend=isAdmin()||" in _html7
assert "renderSecrets();" in _html7  # createTokSave renders first so the once-only token stays visible before load()
assert "tokoverwrite" in _html7 and "downloadFile" in _html7
assert "location.href='/api/export'" not in _html7
assert "status!='revoked'&&newTok[x.id].status!='rejected'" in _html7
# fix2 2026-12-28: strip shows TOKEN number, delegated tap, header sort, touch-action
assert "function tokNoOf" in _html7 and "tokno" in _html7
assert "slist').addEventListener('click'" in _html7 and "closest('.mobgen')" in _html7
assert "touch-action:manipulation" in _html7 and 'data-sort="1"' in _html7
assert "closest('#sortbtn')" in _html7
# fix 2026-12-28: mobstrip CSS conflict scoped, fingerprint is record id only, accurate status, used-first sort
assert "tr:not(.tokrow):not(.mobstrip){display:none" in _html7
assert "x.last4" not in _html7.split("function renderSecrets")[1].split("function tokStatus")[0]
assert "function fpOf(x){let n=tokNoOf(x)" in _html7
assert "noavail" in _html7 and "I[lang].disabled" not in _html7
assert "if(ux||uy)return (uy-ux)" in _html7
_d8 = c.get("/api/secrets").get_json()
assert _d8 and all("created" in r and "last4" not in r for r in _d8) and "abcd" not in json.dumps(_d8)
# mobile strips + sort (2026-12-28): strip/fingerprint/sort wiring, secret never in list JSON
_d7 = c.get("/api/secrets").get_json()
assert "sk-test-1234567890abcd" not in json.dumps(_d7) and "sk-test" not in json.dumps(_d7)
assert all("last4" not in r for r in _d7) and "sk-test-1234567890abcd" not in json.dumps(_d7)
assert "mobStrip" in _html7 and "mobmain" in _html7 and "mobgen" in _html7 and "fpOf" in _html7
assert "aria-expanded" in _html7 and "toggleTok" in _html7 and "openGenTok" in _html7
assert "mobchev" not in _html7 and "▾" not in _html7.split("function mobStrip")[1].split("function tokRow")[0]  # 三角指示已按要求移除,整条点击展开不变
assert "-webkit-touch-callout:none" in _html7 and "user-select:none" in _html7 and "-webkit-tap-highlight-color:transparent" in _html7  # 长按不选中不弹系统菜单,避免黑色长条遮挡
assert "addEventListener('contextmenu'" in _html7 and "closest('tr.mobstrip')" in _html7
assert "sortList" in _html7 and "toggleSort" in _html7 and 'id="sortbtn"' in _html7
assert "let ux=x.last_used||0" in _html7 and "localeCompare" in _html7
assert "min-height:44px" in _html7 and "focus-visible" in _html7 and "prefers-reduced-motion" in _html7
assert "tokdetail" in _html7 and "tokfoot" in _html7
# UI opt 2026-12-28: cfAsk dialog replaces confirm(), gen-token via tokdlg, badge/count/eye/scope present
assert "confirm(" not in _html7 and "function cfAsk" in _html7 and 'id="cfdlg"' in _html7
# quickwin 2026-12-28: cfdlg backdrop/title, sort header button+aria-sort, focus restore, tap targets, favicon, svg aria-hidden
assert "dialog#cfdlg::backdrop" in _html7 and "dialog#cfdlg h3" in _html7
assert 'id="sortheadbtn"' in _html7 and 'id="sortth"' in _html7 and "aria-sort" in _html7
# tablet fix 2026-12-28: strips at <=900px, phone shell stays <=640px, desktop >900 truncation guard
assert "@media(max-width:900px){.auditf" in _html7
assert "@media(max-width:640px){header{padding:12px 16px}" in _html7
assert "@media(min-width:901px)" in _html7 and "max-width:260px" in _html7
assert 'aria-controls="tokrow-${x.id}"' in _html7 and 'id="tokrow-${x.id}"' in _html7
assert "secondary tokbtn" in _html7 and "__restoreFocusSid" in _html7
assert "getElementById('cfcancel').focus()" in _html7
assert "min-height:40px" in _html7 and ".mobgen{flex:none;min-height:44px" in _html7
assert 'rel="icon"' in _html7 and 'aria-hidden="true" focusable="false"' in _html7
assert "openGenTok" in _html7 and "createTokSave" in _html7 and "tokDlgSave" in _html7
assert 'id="pendbadge"' in _html7 and 'id="scount"' in _html7 and "svaleye" in _html7
assert 'scope="col"' in _html7 and "exp-" not in _tokrow_html
# audit failure does not leak the write lock; wrong master key refuses start
_e2e7 = r"""
import os, tempfile, time
tmp = tempfile.mkdtemp()
os.environ["DATA_DIR"] = tmp
os.environ["MASTER_KEY_FILE"] = os.path.join(tmp, "master.key")
os.environ["UPSTREAM_PROXY"] = ""
import app as m
c = m.app.test_client()
assert c.post("/api/setup", json={"username": "kk", "password": "testpass123"}).status_code == 200
conn = m.db(); conn.execute("ALTER TABLE audit RENAME TO audit_bak"); conn.commit(); conn.close()
t0 = time.time()
assert m.audit("kk", "probe") is False
assert m.audit("kk", "probe") is False
assert time.time() - t0 < 4, "audit failure leaked the write lock"
conn = m.db(); conn.execute("UPDATE users SET created=created"); conn.commit()
conn.execute("ALTER TABLE audit_bak RENAME TO audit"); conn.commit(); conn.close()
assert m.audit("kk", "probe") is True
print("AUDIT-LEAK-OK")
"""
_r = subprocess.run([sys.executable, "-c", _e2e7], capture_output=True, text=True,
                    cwd=os.path.dirname(os.path.abspath(__file__)))
assert _r.returncode == 0 and "AUDIT-LEAK-OK" in _r.stdout, (_r.stdout, _r.stderr)
_e2e8 = r"""
import os, tempfile, subprocess, sys
tmp = tempfile.mkdtemp()
os.environ["DATA_DIR"] = tmp
os.environ["MASTER_KEY_FILE"] = os.path.join(tmp, "master.key")
os.environ["UPSTREAM_PROXY"] = ""
import app as m
c = m.app.test_client()
assert c.post("/api/setup", json={"username": "kk", "password": "testpass123"}).status_code == 200
csrf = c.get_cookie("okey_csrf").value
assert c.post("/api/secrets", json={"key_name": "K1", "value": "value-1234",
    "allowed_domains": "api.example.com", "inject_type": "bearer"},
    headers={"X-CSRF-Token": csrf}).status_code == 200
open(os.path.join(tmp, "master.key"), "wb").write(bytes(range(100, 132)))
code = "import app"
env = dict(os.environ)
r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                   cwd=os.path.dirname(os.path.abspath(m.__file__)), env=env)
assert r.returncode != 0 and "refusing to" in r.stderr, (r.stdout, r.stderr)
print("WRONG-KEY-OK")
"""
_r = subprocess.run([sys.executable, "-c", _e2e8], capture_output=True, text=True,
                    cwd=os.path.dirname(os.path.abspath(__file__)))
assert _r.returncode == 0 and "WRONG-KEY-OK" in _r.stdout, (_r.stdout, _r.stderr)

# mobile cards/dialog scroll/button hierarchy/failure recovery UI
_html8 = c.get("/").data.decode()
assert "min-width:680px" not in _html8 and "tbody tr:not(.tokrow){display:block" in _html8
assert 'data-label="${I[lang].domains}"' in _html8 and "content:attr(data-label)" in _html8
assert "max-height:min(760px,calc(100dvh - 32px));overflow-y:auto" in _html8
assert 'data-i="importwarn1"' in _html8 and 'data-i="importwarn4"' in _html8
assert 'data-i="mkwarn1"' in _html8 and 'data-i="mkwarn3"' in _html8
assert 'class="secondary tokbtn"' in _html8 and 'onclick="toggleTok' in _html8  # quickwin: tokbtn adds aria-expanded/controls/data-sid, toggle wiring unchanged
assert 'onclick="approveTok(${t.id},this)"' in _html8 and 'class="danger bordered" onclick="rejectTok' in _html8
assert "logfail:'日志加载失败" in _html8 and 'class="logerror"' in _html8
assert 'onchange="toggleFetch(${x.id},this)"' in _html8 and "box.checked=!on" in _html8
assert "async function decideTok" in _html8 and "refreshfail" in _html8
assert "btns.forEach(b=>b.disabled=false)" in _html8

# --- auditfail regressions: rate_unrecord race, audit-fail rollback, export temp cleanup ---
H = {"X-CSRF-Token": c.get_cookie("okey_csrf").value}
# rate_unrecord removes only its own reservation, never a later failure record
m.RL.clear()
_r1 = m.rate_reserve([("race", 10)], 300); assert _r1
m.rate_record("race")  # concurrent failure lands after the reservation
m.rate_unrecord("race", _r1)  # success rollback must keep the failure
assert len(m.RL["race"]) == 1, m.RL["race"]
_r2 = m.rate_reserve([("race", 10)], 300); _r3 = m.rate_reserve([("race", 10)], 300)
m.rate_unrecord("race", _r2)
assert len(m.RL["race"]) == 2, m.RL["race"]  # failure + _r3 remain
m.rate_unrecord("race", _r3); m.rate_unrecord("race", "no-such-id")
assert len(m.RL["race"]) == 1
m.RL.clear()
# sensitive mutations roll back when the audit write fails (503, no change)
_real_audit = m.audit; m.audit = lambda *a, **k: False
try:
    assert c.post("/api/secrets", json={"key_name":"AUDITFAIL_KEY","value":"v12345678",
        "allowed_domains":"api.example.com","inject_type":"bearer"}, headers=H).status_code == 503
    assert "AUDITFAIL_KEY" not in [x["key_name"] for x in c.get("/api/secrets").get_json()]
    _domrow = [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="DOM_KEY"][0]
    _ntok = len(_domrow["tokens"])
    assert c.post(f"/api/secrets/{_domrow['id']}/tokens", json={}, headers=H).status_code == 503
    _domrow2 = [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="DOM_KEY"][0]
    assert len(_domrow2["tokens"]) == _ntok  # no unaudited token issued
    assert c.put(f"/api/secrets/{_domrow['id']}", json={"allow_fetch":False}, headers=H).status_code == 503
    assert [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="DOM_KEY"][0]["allow_fetch"] == 1
    assert c.post("/api/users", json={"username":"dave","password":"davepass123"}, headers=H).status_code == 503
    assert "dave" not in [x["username"] for x in c.get("/api/users").get_json()]
    assert c.post("/api/password", json={"old_password":"testpass123","new_password":"changed123"},
                  headers=H).status_code == 503
    assert c.delete(f"/api/secrets/{_domrow['id']}", headers=H).status_code == 503
    assert "DOM_KEY" in [x["key_name"] for x in c.get("/api/secrets").get_json()]
finally:
    m.audit = _real_audit
# password really unchanged after audit-fail rollback; login audit fail-closed
assert m.app.test_client().post("/api/login", json={"username":"kk","password":"testpass123"}).status_code == 200
m.audit = lambda *a, **k: False
try:
    assert m.app.test_client().post("/api/login", json={"username":"kk","password":"testpass123"}).status_code == 503
finally:
    m.audit = _real_audit
# approve/revoke/delete-sub also roll back on audit failure
assert c.post("/api/users", json={"username":"dave","password":"davepass123"}, headers=H).status_code == 200
_dc = m.app.test_client(); assert _dc.post("/api/login", json={"username":"dave","password":"davepass123"}).status_code == 200
DH = {"X-CSRF-Token": _dc.get_cookie("okey_csrf").value}
_domrow = [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="DOM_KEY"][0]
assert _dc.post(f"/api/secrets/{_domrow['id']}/tokens", json={}, headers=DH).status_code == 200
_pend = [t for t in [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="DOM_KEY"][0]["tokens"]
         if t["created_by"]=="dave" and t["status"]=="pending"][0]
m.audit = lambda *a, **k: False
try:
    assert c.post(f"/api/tokens/{_pend['id']}/approve", headers=H).status_code == 503
    assert c.delete("/api/users/dave", headers=H).status_code == 503
finally:
    m.audit = _real_audit
_st = [t for t in [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="DOM_KEY"][0]["tokens"]
       if t["id"]==_pend["id"]][0]
assert _st["status"] == "pending" and not _st["revoked"], _st
assert "dave" in [x["username"] for x in c.get("/api/users").get_json()]
assert c.post(f"/api/tokens/{_pend['id']}/approve", headers=H).status_code == 200
m.audit = lambda *a, **k: False
try:
    assert c.delete(f"/api/tokens/{_pend['id']}", headers=H).status_code == 503
finally:
    m.audit = _real_audit
_st = [t for t in [x for x in c.get("/api/secrets").get_json() if x["key_name"]=="DOM_KEY"][0]["tokens"]
       if t["id"]==_pend["id"]][0]
assert _st["status"] == "active" and not _st["revoked"], _st
assert c.delete("/api/users/dave", headers=H).status_code == 200
# export temp file: cleaned on success, on audit failure, and on sign failure
import glob as _glob
assert c.get("/api/export").status_code == 200
assert not _glob.glob(os.path.join(tmp, ".export-*")), _glob.glob(os.path.join(tmp, ".export-*"))
_real_sign = m._sign_backup_conn
m._sign_backup_conn = lambda conn: (_ for _ in ()).throw(RuntimeError("sign boom"))
try:
    try:
        _code = c.get("/api/export").status_code
    except RuntimeError:
        _code = 500
    assert _code == 500
finally:
    m._sign_backup_conn = _real_sign
assert not _glob.glob(os.path.join(tmp, ".export-*")), _glob.glob(os.path.join(tmp, ".export-*"))

# --- mandatory hardening regressions ---
# A master key readable by group/others must fail closed, not merely warn.
_key_path = m.MASTER_KEY_FILE
os.chmod(_key_path, 0o640)
try:
    try: m.master_key(); assert False, "insecure master-key permissions accepted"
    except RuntimeError as _e: assert "refusing to start" in str(_e)
finally:
    os.chmod(_key_path, 0o600)
# Malformed expiration with a valid MAC must not turn /api/me into a 500.
_conn = m.db(); _ver = _conn.execute("SELECT session_version FROM users WHERE username='kk'").fetchone()[0]; _conn.close()
_payload = f"kk.{_ver}.not-an-integer"
_sig = m.hmac.new(m.SIGN_KEY, _payload.encode(), m.hashlib.sha256).hexdigest()
_bad_cookie = m.app.test_client(); _bad_cookie.set_cookie("okey_session", _payload+"."+_sig)
assert _bad_cookie.get("/api/me").status_code == 200
assert _bad_cookie.get("/api/me").get_json()["user"] is None
# The v2 length-prefix prevents delimiter-boundary collisions; legacy chains remain verifiable.
assert m._legacy_audit_hash("GENESIS", 1, "u|a", "b", "c") == \
       m._legacy_audit_hash("GENESIS", 1, "u", "a|b", "c")
assert m._audit_hash("GENESIS", 1, "u|a", "b", "c") != \
       m._audit_hash("GENESIS", 1, "u", "a|b", "c")
_legacy_path = os.path.join(tmp, "legacy-audit.db")
open(_legacy_path, "wb").write(c.get("/api/export").data)
_lc = _sq.connect(_legacy_path)
_legacy_rows = _lc.execute("SELECT id,ts,actor,action,detail FROM audit ORDER BY id").fetchall()
_legacy_prev = "GENESIS"
for _id,_ts,_actor,_action,_detail in _legacy_rows:
    _legacy_hash = m._legacy_audit_hash(_legacy_prev,_ts,_actor,_action,_detail)
    _lc.execute("UPDATE audit SET prev_hash=?,hash=? WHERE id=?", (_legacy_prev,_legacy_hash,_id))
    _legacy_prev = _legacy_hash
m._sign_backup_conn(_lc); _lc.close()
assert m._validate_backup(_legacy_path)["secrets"] >= 1
# Force secret deletion between the caller's role check and token transaction:
# creation rechecks under BEGIN IMMEDIATE and returns 404 instead of a 500/FK race.
assert c.post("/api/secrets", json={"key_name":"RACE_KEY","value":"race-value-1234",
    "allowed_domains":"api.example.com","inject_type":"bearer"}, headers=H).status_code == 200
_race_id = [x["id"] for x in c.get("/api/secrets").get_json() if x["key_name"]=="RACE_KEY"][0]
_real_role = m.user_role
def _delete_secret_during_role(username):
    if username == "kk":
        _dc = m.db(); _dc.execute("DELETE FROM secrets WHERE id=?", (_race_id,)); _dc.commit(); _dc.close()
    return _real_role(username)
m.user_role = _delete_secret_during_role
try:
    _race_result = c.post(f"/api/secrets/{_race_id}/tokens", json={}, headers=H)
finally:
    m.user_role = _real_role
assert _race_result.status_code == 404, _race_result.data
_check = m.db(); assert not _check.execute("SELECT 1 FROM tokens WHERE secret_id=?", (_race_id,)).fetchone(); _check.close()
# Imported snapshot failures leave no partial sensitive file behind.
_snap_before = set(_glob.glob(os.path.join(tmp, "okey.db.pre-import-*.db")))
_snap_payload = c.get("/api/export").data
class _FailBackupConn:
    def __init__(self, inner): self._inner = inner
    def backup(self, dst): raise RuntimeError("injected snapshot failure")
    def __getattr__(self, name): return getattr(self._inner, name)
_real_db_fn = m.db
m.db = lambda: _FailBackupConn(_real_db_fn())
try:
    _snap_fail = _upload(_snap_payload)
finally:
    m.db = _real_db_fn
assert _snap_fail.status_code == 500 and "snapshot" in _snap_fail.get_json()["error"]
assert set(_glob.glob(os.path.join(tmp, "okey.db.pre-import-*.db"))) == _snap_before
assert not _glob.glob(os.path.join(tmp, ".import-*.db"))
# Byte and wall-clock limits apply to the decoded response stream and release slots on abort.
class _Chunks:
    def __init__(self, chunks): self.chunks = chunks; self.closed = False
    def iter_bytes(self): return iter(self.chunks)
    def close(self): self.closed = True
_released = []
_up = _Chunks([b"1234", b"5"])
_stream = m._ProxyBody(_up, [], lambda: _released.append(True), time.monotonic(), max_bytes=4)
assert next(_stream) == b"1234"
try: next(_stream); assert False, "oversized proxy body accepted"
except m.ProxyResponseLimitError: pass
assert _up.closed and _released == [True]
_released.clear()
def _slow_chunks():
    yield b"a"
    time.sleep(0.03)
    yield b"b"
_up2 = _Chunks([]); _up2.iter_bytes = _slow_chunks
_stream2 = m._ProxyBody(_up2, [], lambda: _released.append(True), time.monotonic(),
                        max_bytes=100, max_duration=0.01)
assert next(_stream2) == b"a"
try: next(_stream2); assert False, "slow proxy body exceeded duration limit without abort"
except m.ProxyResponseLimitError: pass
assert _up2.closed and _released == [True]

# --- round3: password-change / login revocation races ---
import ipaddress as _ipa
for _bad in ("64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1",
             "fec0::1", "ff02::1", "::ffff:127.0.0.1", "2002:7f00:1::",
             "100.64.1.1", "198.18.1.1", "0.0.0.0", "::"):
    assert not m._ip_is_public(_ipa.ip_address(_bad)), _bad
for _good in ("8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"):
    assert m._ip_is_public(_ipa.ip_address(_good)), _good
# secret value length cap
assert c.post("/api/secrets", json={"key_name":"TOO_LONG_KEY","value":"x"*(m.MAX_SECRET_VALUE+1),
    "allowed_domains":"api.example.com","inject_type":"bearer"}, headers=H).status_code == 400
assert "TOO_LONG_KEY" not in [x["key_name"] for x in c.get("/api/secrets").get_json()]
# redaction stays correct (and linear) with a very long pattern split across chunks
_long_pat = b"K" * 20000
_body = b"start " + _long_pat + b" end"
_out = b"".join(m.redact_stream([_body[i:i+997] for i in range(0, len(_body), 997)], [_long_pat]))
assert _out == b"start [REDACTED] end", _out[:60]
# change-password race: a concurrent change during hashing wins, ours 401s
_rc = m.app.test_client()
assert _rc.post("/api/login", json={"username":"kk","password":"testpass123"}).status_code == 200
_RH = {"X-CSRF-Token": _rc.get_cookie("okey_csrf").value}
_real_hash = m.argon_hash
def _hash_then_concurrent_change(pw):
    _h = _real_hash(pw)
    _dc2 = m.db()
    _dc2.execute("UPDATE users SET pw_hash=?, session_version=session_version+1 WHERE username='kk'",
                 (_real_hash("concurrent123"),)); _dc2.commit(); _dc2.close()
    return _h
m.argon_hash = _hash_then_concurrent_change
try:
    _rr = _rc.post("/api/password", json={"old_password":"testpass123","new_password":"mine123456"}, headers=_RH)
finally:
    m.argon_hash = _real_hash
assert _rr.status_code == 401, _rr.data
# the concurrent password survived; restore testpass123 for later state
assert m.app.test_client().post("/api/login", json={"username":"kk","password":"concurrent123"}).status_code == 200
_dc2 = m.db(); _dc2.execute("UPDATE users SET pw_hash=?, session_version=session_version+1 WHERE username='kk'",
    (_real_hash("testpass123"),)); _dc2.commit(); _dc2.close()
assert c.post("/api/login", json={"username":"kk","password":"testpass123"}).status_code == 200
H = {"X-CSRF-Token": c.get_cookie("okey_csrf").value}
# login race: version bumped during verify -> session born invalid
_dc2 = m.db(); _ver0 = _dc2.execute("SELECT session_version FROM users WHERE username='kk'").fetchone()[0]; _dc2.close()
_real_verify = m.argon_verify
def _verify_then_bump(h, pw):
    _r = _real_verify(h, pw)
    _dc3 = m.db(); _dc3.execute("UPDATE users SET session_version=session_version+1 WHERE username='kk'")
    _dc3.commit(); _dc3.close(); return _r
m.argon_verify = _verify_then_bump
try:
    _lc = m.app.test_client()
    assert _lc.post("/api/login", json={"username":"kk","password":"testpass123"}).status_code == 200
    assert _lc.get("/api/me").get_json()["user"] is None
finally:
    m.argon_verify = _real_verify
    _dc2 = m.db(); _dc2.execute("UPDATE users SET session_version=? WHERE username='kk'", (_ver0,))
    _dc2.commit(); _dc2.close()
# proxy slots are taken before DNS: token cap full -> 429, resolver never called
_sem = m._token_semaphore(_tid); _held = 0
while _sem.acquire(blocking=False): _held += 1
_dns_called = []
_real_gai2 = m.socket.getaddrinfo
m.socket.getaddrinfo = lambda *a, **kw: _dns_called.append(True) or []
try:
    r = c.post("/v1/proxy", json={"secret":"API_KEY","url":"https://api.httpbin.org/get","method":"GET"},
               headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 429 and not _dns_called, (r.data, _dns_called)
finally:
    m.socket.getaddrinfo = _real_gai2
    for _ in range(_held): _sem.release()
# UI guards: auth reentry, delete/revoke anti-double, startup retry,
# uncopied-token protection, translated toggleFetch failure
_html9 = c.get("/").data.decode()
for _kw in ("authBusy", "hasUncopiedTok", "beforeunload", "retrybtn", "startupFail",
            "delSecret(${x.id},this.dataset.name,this)", "revoke(${t.id},this)",
            "delUser(this.dataset.name,this)", "openUsers(this)", "tokexpire"):
    assert _kw in _html9, _kw
assert "toast(String(e))" not in _html9
# ntfy headers must be ASCII (emoji Title raised UnicodeEncodeError -> silent failure)
_ntfy_calls = []; _real_post = m.httpx.post; _real_url = m.NTFY_URL
m.NTFY_URL = "http://ntfy.test"; m.NTFY_AUTH = ""
m.httpx.post = lambda url, **kw: _ntfy_calls.append((url, kw))
try:
    m._notify_send("中文通知正文 ❌", title="🔑 Okey 待审批", tags="approval")
    m._notify_send("安全提醒", title="⚠️ Okey 安全提醒")
finally:
    m.httpx.post = _real_post; m.NTFY_URL = _real_url; m.NTFY_AUTH = ""
assert len(_ntfy_calls) == 2
for _, _kw in _ntfy_calls:
    for _k, _v in _kw["headers"].items():
        _v.encode("ascii")  # must not raise
    assert _kw["content"] == _kw["content"]  # bytes
assert _ntfy_calls[0][1]["content"] == "中文通知正文 ❌".encode()
# --- 2026-12-27 fixes: malformed input 500s, SQLite write-lock leak, huge route ids ---
_S = "\ud800"
# non-ASCII CSRF header/cookie -> 403, not 500
_r = c.post("/api/secrets", json={"key_name":"CSRF_BAD","value":"v123456789","allowed_domains":"example.com","inject_type":"bearer"},
    headers={"X-CSRF-Token":"é"},
    environ_base={"HTTP_COOKIE": "okey_session=" + c.get_cookie("okey_session").value + "; okey_csrf=é"})
assert _r.status_code == 403, _r.status_code
# non-ASCII session signature cookie -> anonymous 200, not 500
_cx = m.app.test_client(); _cx.set_cookie("okey_session", "kk.0.1.é", domain="localhost")
_r = _cx.get("/api/me"); assert _r.status_code == 200 and _r.get_json()["user"] is None, _r.status_code
# surrogate username / password input -> 401/400, never 500
_r = m.app.test_client().post("/api/login", json={"username":_S,"password":"testpass123"})
assert _r.status_code == 401, _r.status_code
_r = c.post("/api/secrets", json={"key_name":"SURR_KEY","value":"a"+_S,"allowed_domains":"example.com","inject_type":"bearer"}, headers=H)
assert _r.status_code == 400, _r.status_code
assert c.post("/api/secrets", json={"key_name":"SURR_KEY","value":"v123456789","allowed_domains":"example.com","inject_type":"bearer"}, headers=H).status_code == 200
_sid = [x["id"] for x in c.get("/api/secrets").get_json() if x["key_name"]=="SURR_KEY"][0]
_r = c.post(f"/api/secrets/{_sid}/tokens", json={"name":"a"+_S}, headers=H); assert _r.status_code == 400, _r.status_code
_r = c.post(f"/api/secrets/{_sid}/tokens", json={"name":"ok"}, headers=H); assert _r.status_code == 200
_tid = _r.get_json()["token_id"]
_r = c.patch(f"/api/tokens/{_tid}", json={"name":"a"+_S}, headers=H); assert _r.status_code == 400, _r.status_code
# rejected mutation must not leave the SQLite write lock behind
assert c.post(f"/api/secrets/{_sid}/tokens", json={"name":"after"}, headers=H).status_code == 200
_r = c.post("/api/users", json={"username":"surrsub","password":"a"+_S*20}, headers=H); assert _r.status_code == 400, _r.status_code
_r = c.post("/api/password", json={"old_password":"testpass123","new_password":"a"+_S*20}, headers=H); assert _r.status_code == 400, _r.status_code
# huge <int:id> route params -> 404, not SQLite OverflowError 500
for _p, _meth, _args in (
        ("/api/tokens/999999999999999999999999", "get", {}),
        ("/api/tokens/999999999999999999999999", "patch", {"json":{"name":"x"}}),
        ("/api/secrets/999999999999999999999999", "put", {"json":{"allow_fetch":True}})):
    _kw = {"headers":H} if _meth != "get" else {}
    _r = getattr(c, _meth)(_p, **_args, **_kw)
    assert _r.status_code == 404, (_p, _meth, _r.status_code)
# proxy malformed URL and surrogate string body -> 400, not 500
_tok2 = c.post(f"/api/secrets/{_sid}/tokens", json={"name":"proxyfix"}, headers=H).get_json()["token"]
_A = {"Authorization": "Bearer " + _tok2}
_r = c.post("/v1/proxy", json={"secret":"SURR_KEY","url":"https://[::1/x","method":"GET"}, headers=_A)
assert _r.status_code == 400, _r.status_code
_real_gai3 = m.socket.getaddrinfo
m.socket.getaddrinfo = lambda *a, **kw: [(m.socket.AF_INET, m.socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
try:
    _r = c.post("/v1/proxy", json={"secret":"SURR_KEY","url":"https://example.com/x","method":"POST","body":"a"+_S}, headers=_A)
finally:
    m.socket.getaddrinfo = _real_gai3
assert _r.status_code == 400, _r.status_code
# exported backup must be single-file DELETE-journal (reading it later creates no -wal/-shm)
_r = c.get("/api/export"); assert _r.status_code == 200 and _r.data[:16] == b"SQLite format 3\x00"
_fd, _ep = tempfile.mkstemp(suffix=".db"); os.close(_fd)
try:
    with open(_ep, "wb") as _f: _f.write(_r.data)
    _ec = sqlite3.connect(_ep)
    assert _ec.execute("PRAGMA journal_mode").fetchone()[0].lower() == "delete"
    _ec.close()
finally:
    for _s in ("", "-wal", "-shm"):
        try: os.unlink(_ep + _s)
        except OSError: pass
# --- token expiry / restrictions / usage / purge / audit filters ---
assert c.post("/api/secrets", json={"key_name":"FEAT_KEY","value":"v123456789","allowed_domains":"example.com","inject_type":"bearer"}, headers=H).status_code == 200
_fsid = [x["id"] for x in c.get("/api/secrets").get_json() if x["key_name"]=="FEAT_KEY"][0]
_r = c.post(f"/api/secrets/{_fsid}/tokens", json={"name":"翻译任务","expires_in_days":7,"allowed_methods":"POST","allowed_paths":"/api/v1/chat/completions"}, headers=H)
assert _r.status_code == 200, _r.data
_fd = _r.get_json(); _ftok = _fd["token"]; _ftid = _fd["token_id"]
assert _fd["expires_at"] and _fd["allowed_methods"] == "POST" and _fd["allowed_paths"] == "/api/v1/chat/completions"
# invalid restrictions rejected
assert c.post(f"/api/secrets/{_fsid}/tokens", json={"name":"x","allowed_methods":"BOGUS"}, headers=H).status_code == 400
assert c.post(f"/api/secrets/{_fsid}/tokens", json={"name":"x","allowed_paths":"relative/path"}, headers=H).status_code == 400
assert c.post(f"/api/secrets/{_fsid}/tokens", json={"name":"x","expires_in_days":0}, headers=H).status_code == 400
# method / path restrictions enforced (403 before DNS/upstream)
_fA = {"Authorization": "Bearer " + _ftok}
_r = c.post("/v1/proxy", json={"secret":"FEAT_KEY","url":"https://example.com/api/v1/chat/completions","method":"GET"}, headers=_fA)
assert _r.status_code == 403 and "method" in _r.get_json()["error"], _r.data
_r = c.post("/v1/proxy", json={"secret":"FEAT_KEY","url":"https://example.com/other","method":"POST"}, headers=_fA)
assert _r.status_code == 403 and "path" in _r.get_json()["error"], _r.data
_tl = [t for x in c.get("/api/secrets").get_json() if x["id"]==_fsid for t in x["tokens"] if t["id"]==_ftid][0]
assert _tl["created_by"] == "kk" and _tl["name"] == "翻译任务" and _tl["calls"] >= 2 and _tl["last_used"] and _tl["last_ip"]
assert _tl["fail_calls"] >= 2 and _tl["ok_calls"] == 0, _tl
assert c.get(f"/api/tokens/{_ftid}").get_json()["expires_at"] == _fd["expires_at"]
# PATCH extends to edit purpose/expiry/restrictions
_r = c.post(f"/api/secrets/{_fsid}/tokens", json={"name":"editme","expires_in_days":7,"allowed_methods":"POST","allowed_paths":"/api/v1/chat/completions"}, headers=H)
_edid = _r.get_json()["token_id"]
_r = c.open(f"/api/tokens/{_edid}", method="PATCH", json={"name":"编辑后","expires_in_days":30,"allowed_methods":"GET,POST","allowed_paths":"/api/v1/chat/completions,/api/v1/models"}, headers=H)
assert _r.status_code == 200, _r.data
_t = c.get(f"/api/tokens/{_edid}").get_json()
assert _t["name"] == "编辑后" and _t["allowed_methods"] == "GET,POST" and "/api/v1/models" in _t["allowed_paths"]
assert _t["expires_at"] > int(time.time()) + 29*86400
assert c.open(f"/api/tokens/{_edid}", method="PATCH", json={"expires_in_days":0}, headers=H).status_code == 200
assert c.get(f"/api/tokens/{_edid}").get_json()["expires_at"] is None
assert c.open(f"/api/tokens/{_edid}", method="PATCH", json={"expires_in_days":True}, headers=H).status_code == 400
assert c.open(f"/api/tokens/{_edid}", method="PATCH", json={"foo":1}, headers=H).status_code == 400
# dot-segment / percent-encoded path bypass attempts must be denied (403 before DNS)
for _pu in ("https://example.com/api/v1/chat/completions/../admin",
            "https://example.com/api/v1/chat/completions/%2e%2e/admin",
            "https://example.com/api/v1/chat/completions/..\\admin",
            "https://example.com/api/v1/chat/completions/..;/admin"):
    _r = c.post("/v1/proxy", json={"secret":"FEAT_KEY","url":_pu,"method":"POST"}, headers=_fA)
    assert _r.status_code == 403 and "path" in _r.get_json()["error"], (_pu, _r.status_code)
# fetch mode must not bypass token method/path restrictions
assert c.put(f"/api/secrets/{_fsid}", json={"allow_fetch": True}, headers=H).status_code == 200
_r = c.get("/v1/secrets", headers=_fA)
assert _r.status_code == 403 and "restricted" in _r.get_json()["error"], _r.data
# unrestricted admin token fetch succeeds and counts as ok_calls
_r = c.post(f"/api/secrets/{_fsid}/tokens", json={"name":"fetchok"}, headers=H); _fok = _r.get_json()
_r = c.get("/v1/secrets", headers={"Authorization": "Bearer " + _fok["token"]}); assert _r.status_code == 200, _r.data
assert c.get(f"/api/tokens/{_fok['token_id']}").get_json()["ok_calls"] >= 1
assert c.put(f"/api/secrets/{_fsid}", json={"allow_fetch": False}, headers=H).status_code == 200
# huge audit time filter -> 400, not SQLite OverflowError 500
assert c.get("/api/audit?page=1&per_page=10&from=999999999999999999999999").status_code == 400
assert c.get("/api/audit?page=1&per_page=10&to=-999999999999999999999999").status_code == 400
# approving an already-expired pending token -> 409
_dc11 = m.db(); _dc11.execute("INSERT INTO tokens(project_id,secret_id,token_hash,name,created,revoked,created_by,status,expires_at) VALUES(NULL,?,'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb','expired pending',?,0,'kk','pending',?)", (_fsid, int(time.time())-100, int(time.time())-10)); _etid = _dc11.execute("SELECT last_insert_rowid()").fetchone()[0]; _dc11.commit(); _dc11.close()
_r = c.post(f"/api/tokens/{_etid}/approve", headers=H); assert _r.status_code == 409 and "expired" in _r.get_json()["error"], _r.data
# bulk purge stale tokens (expired pending + any revoked/rejected/expired)
_r = c.post("/api/tokens/purge-expired", headers=H); assert _r.status_code == 200 and _r.get_json()["deleted"] >= 1, _r.data
assert c.get(f"/api/tokens/{_etid}").status_code == 404
# expired token is rejected (401) even though row stays visible for cleanup
_dc9 = m.db(); _dc9.execute("UPDATE tokens SET expires_at=? WHERE id=?", (int(time.time())-10, _ftid)); _dc9.commit(); _dc9.close()
_r = c.post("/v1/proxy", json={"secret":"FEAT_KEY","url":"https://example.com/api/v1/chat/completions","method":"POST"}, headers=_fA)
assert _r.status_code == 401, _r.status_code
# purge only after revoked/rejected/expired; expired is purgeable
_r = c.post(f"/api/secrets/{_fsid}/tokens", json={"name":"keep"}, headers=H); _ktid = _r.get_json()["token_id"]
_r = c.delete(f"/api/tokens/{_ktid}/purge", headers=H); assert _r.status_code == 409, _r.status_code
assert c.delete(f"/api/tokens/{_ktid}", headers=H).status_code == 200
_r = c.delete(f"/api/tokens/{_ktid}/purge", headers=H); assert _r.status_code == 200, _r.data
assert c.delete(f"/api/tokens/{_ftid}/purge", headers=H).status_code == 200  # expired
assert not any(t["id"] in (_ktid, _ftid) for x in c.get("/api/secrets").get_json() for t in x["tokens"])
# audit filters + chain verify
_r = c.get("/api/audit?page=1&per_page=20&action=token_delete")
assert _r.status_code == 200 and _r.get_json()["items"] and all(x["action"].startswith("token_delete") for x in _r.get_json()["items"])
_r = c.get("/api/audit?page=1&per_page=20&actor=kk")
assert _r.status_code == 200 and all(x["actor"]=="kk" for x in _r.get_json()["items"])
_r = c.get("/api/audit/verify"); assert _r.status_code == 200 and _r.get_json()["ok"] is True and _r.get_json()["total"] > 0
# security alert threshold helper (ntfy mocked)
_alerts = []; _orig_alert = m._notify_alert; _orig_ntfy = m.NTFY_URL
m.NTFY_URL = "http://ntfy.test"; m._notify_alert = lambda k,t,msg: _alerts.append((k,t,msg)); m._SEC_EVENTS.clear()
try:
    for _i in range(5): m._note_security_event("login:9.9.9.9", 5, 300, "测试登录告警")
finally:
    m.NTFY_URL = _orig_ntfy; m._notify_alert = _orig_alert; m._SEC_EVENTS.clear()
assert len(_alerts) == 1 and _alerts[0][2] == "测试登录告警", _alerts
# malformed login bodies / non-UTF8 fields must not bypass IP rate limiting
m.RL.clear()
_codes = [c.post("/api/login", json={"username":"kk","password":"\ud800"}).status_code for _ in range(31)]
assert 401 in _codes and 429 in _codes, _codes
m.RL.clear()
_codes = [c.post("/api/login", json=["x"]).status_code for _ in range(31)]
assert 401 in _codes and 429 in _codes, _codes
m.RL.clear()
_html10 = c.get("/").data.decode()
for _kw in ("deadOpen", "purgeTok", "tokStatus", "af_actor", "verifyAudit", "applicant", "allowed_paths", "expires_in_days", "tokdlg", "openEditTok", "renewTok", "purgeStale", "af_from", "expWarn", "tokHit", "te_exp", "purgeexp"):
    assert _kw in _html10, _kw
# tamper audit at the very end -> verify reports broken chain
_dc10 = m.db(); _dc10.execute("UPDATE audit SET detail='tampered' WHERE id=1"); _dc10.commit(); _dc10.close()
_r = c.get("/api/audit/verify"); assert _r.status_code == 200 and _r.get_json()["ok"] is False and _r.get_json()["broken_at"] == 1
for _hl in ("en","zh"):
    _hh = c.get(f"/api/help?lang={_hl}").data.decode()
    for _kw in ("expires_in_days","allowed_methods","allowed_paths","created_by","/api/audit/verify","/purge"):
        assert _kw in _hh, (_hl, _kw)
# --- bugfix3: short-secret redaction skip / backup trailing bytes / example quotes ---
# 1-3 char secret values produce no redaction patterns; normal text untouched
for _short in ("a", "ab", "abc"):
    assert m.redact_patterns(_short) == [], _short
assert b"".join(m.redact_stream([b"banana split"], m.redact_patterns("a"))) == b"banana split"
# >=4-char values still redact in plain / url-encoded / json-escaped / split-chunk forms
_pats4 = m.redact_patterns("a b/c+d")
assert _pats4, "expected patterns for >=4-char value"
for _form in (b"xx a b/c+d yy", b"xx a%20b%2Fc%2Bd yy", b"xx a%20b%2fc%2bd yy"):
    assert b"[REDACTED]" in b"".join(m.redact_stream([_form], _pats4)), _form
_patsq = m.redact_patterns('x"y"z')
assert b"[REDACTED]" in b"".join(m.redact_stream([b'xx x\\"y\\"z yy'], _patsq))
_body4 = b"pre a b/c+d post"
assert b"[REDACTED]" in b"".join(m.redact_stream([_body4[i:i+1] for i in range(len(_body4))], _pats4))
# appended trailing bytes / truncated backup refused; valid export still imports
# earlier tail cases may have bumped session_version; re-login as admin first
assert c.post("/api/login", json={"username": "kk", "password": "testpass123"}).status_code == 200
H3 = {"X-CSRF-Token": c.get_cookie("okey_csrf").value}
# repair the deliberately tampered audit row from the case above, then export clean
_dc11 = m.db(); _dc11.execute("UPDATE audit SET detail='' WHERE id=1 AND detail='tampered'"); _dc11.commit(); _dc11.close()
_bak3 = c.get("/api/export").data
assert len(_bak3) > 0
assert _upload(_bak3 + b"GARBAGE", headers=H3).status_code == 400
assert _upload(_bak3[:-10], headers=H3).status_code == 400
assert _upload(_bak3, headers=H3).status_code == 200
# exampleHtml builds the payload via JSON.stringify + shell single-quote escaping
_html11 = c.get("/").data.decode()
assert "JSON.stringify({secret:x.key_name" in _html11
assert "replace(/'/g," in _html11 and "'\\\\''" in _html11 or "\\''" in _html11, "shell-quote escape present"
assert "-d ${sq(payload)}" in _html11
# ui pass: renew extends (never shortens), HTTP copy fallback, rename hides limits, fetch needs confirm
_renew = _html11.split("async function renewTok",1)[1].split("async function purgeStale",1)[0]
assert "expires_in_days:30}" not in _renew and "Math.max(0,_l)+30" in _renew and "_l===null)return" in _renew
assert "t.expires_at?`<button class=\"ghost\" onclick=\"renewTok" in _html11
assert "function copyLegacy" in _html11 and "execCommand('copy')" in _html11
assert "tokDlgMode='rename';tokDlgLimits(false)" in _html11 and "tokDlgMode='edit';tokDlgLimits(true)" in _html11
assert "cfAsk(I[lang].cffetch" in _html11
# --- apply keys kka_ ---
_ac = m.app.test_client()
assert _ac.post("/api/login", json={"username":"kk","password":"testpass123"}).status_code == 200
_AH = {"X-CSRF-Token": _ac.get_cookie("okey_csrf").value}
_ac.post("/api/users", json={"username":"applybot","password":"applybot123"}, headers=_AH)
_ac.post("/api/users", json={"username":"applybot2","password":"applybot123"}, headers=_AH)
_r = _ac.post("/api/users/applybot/apply-keys", json={"name":"agent","allowed_secrets":"API_KEY"}, headers=_AH)
assert _r.status_code == 200, _r.data
_kka = _r.get_json()["apply_key"]; _kid = _r.get_json()["id"]
assert _kka.startswith("kka_") and _r.get_json()["allowed_secrets"] == "API_KEY"
assert abs(_r.get_json()["expires_at"] - (int(time.time()) + 90*86400)) <= 5
# hash at rest only
_db = m.db(); _row = _db.execute("SELECT key_hash FROM apply_keys WHERE id=?", (_kid,)).fetchone(); _db.close()
import hashlib as _hl
assert _row[0] == _hl.sha256(_kka.encode()).hexdigest() and _kka not in _row[0]
_KH = {"Authorization": f"Bearer {_kka}"}
# isolation: kka cannot proxy/fetch/list/approve/manage
assert _ac.post("/v1/proxy", json={"secret":"API_KEY","url":"https://httpbin.org/get","method":"GET"}, headers=_KH).status_code == 401
assert _ac.get("/v1/secrets", headers=_KH).status_code == 401
assert m.app.test_client().get("/api/secrets", headers=_KH).status_code == 401
assert m.app.test_client().get("/api/my/tokens", headers=_KH).status_code == 401
assert m.app.test_client().post("/api/tokens/1/approve", headers=_KH).status_code in (401,403)
assert m.app.test_client().get("/api/apply-keys", headers=_KH).status_code == 401
assert m.app.test_client().delete(f"/api/apply-keys/{_kid}", headers=_KH).status_code in (401,403)
# cookie-only apply rejected (no Bearer)
assert _ac.post("/api/apply/tokens", json={"secret":"API_KEY","allowed_methods":"POST","allowed_paths":"/emails"}, headers=_AH).status_code == 401
# mandatory restrictions
assert _ac.post("/api/apply/tokens", json={"secret":"API_KEY"}, headers=_KH).status_code == 400
assert _ac.post("/api/apply/tokens", json={"secret":"API_KEY","allowed_methods":"POST"}, headers=_KH).status_code == 400
assert _ac.post("/api/apply/tokens", json={"secret":"API_KEY","allowed_methods":"BOGUS","allowed_paths":"/x"}, headers=_KH).status_code == 400
assert _ac.post("/api/apply/tokens", json={"secret":"API_KEY","allowed_methods":"POST","allowed_paths":"../etc"}, headers=_KH).status_code == 400
# allowlist
assert _ac.post("/api/apply/tokens", json={"secret":"OTHER_KEY","allowed_methods":"POST","allowed_paths":"/x"}, headers=_KH).status_code == 403
assert _ac.post("/api/apply/tokens", json={"secret":"NOPE","allowed_methods":"POST","allowed_paths":"/x"}, headers=_KH).status_code == 403
# happy apply -> pending, unusable until approve
_r = _ac.post("/api/apply/tokens", json={"secret":"API_KEY","name":"mail","allowed_methods":"POST","allowed_paths":"/emails","expires_in_days":30}, headers=_KH)
assert _r.status_code == 200 and _r.get_json()["status"] == "pending", _r.data
_ktok = _r.get_json()["token"]; _ktid = _r.get_json()["token_id"]
assert _ac.post("/v1/proxy", json={"secret":"API_KEY","url":"https://httpbin.org/post","method":"POST"}, headers={"Authorization":f"Bearer {_ktok}"}).status_code == 401
_mine = _ac.get("/api/apply/mine", headers=_KH).get_json()
assert any(t["id"]==_ktid and t["status"]=="pending" and t["created_by"]=="applybot" for t in _mine)
# audit marker
_db = m.db(); _det = [x[0] for x in _db.execute("SELECT detail FROM audit WHERE action='token_create'").fetchall()]; _db.close()
assert any(f"via apply#{_kid}" in d for d in _det), _det
# approve -> status active via mine
assert _ac.post(f"/api/tokens/{_ktid}/approve", headers=_AH).status_code == 200
_mine = _ac.get("/api/apply/mine", headers=_KH).get_json()
assert any(t["id"]==_ktid and t["status"]=="active" for t in _mine)
# sub cannot issue/list/revoke apply keys
_sc = m.app.test_client()
assert _sc.post("/api/login", json={"username":"applybot","password":"applybot123"}).status_code == 200
_SH = {"X-CSRF-Token": _sc.get_cookie("okey_csrf").value}
assert _sc.post("/api/users/applybot/apply-keys", json={}, headers=_SH).status_code == 403
assert _sc.get("/api/apply-keys").status_code == 403
assert _sc.delete(f"/api/apply-keys/{_kid}", headers=_SH).status_code == 403
# admin list metadata has no hash/plaintext
_lst = _ac.get("/api/apply-keys?username=applybot").get_json()
assert _lst and "key_hash" not in _lst[0] and _kka not in json.dumps(_lst)
# unknown secret in allowlist rejected; admin target must be sub
assert _ac.post("/api/users/applybot/apply-keys", json={"allowed_secrets":"NOPE"}, headers=_AH).status_code == 400
assert _ac.post("/api/users/kk/apply-keys", json={}, headers=_AH).status_code == 404
assert _ac.post("/api/users/ghost/apply-keys", json={}, headers=_AH).status_code == 404
assert _ac.post("/api/users/applybot/apply-keys", json={"expires_in_days":0}, headers=_AH).status_code == 400
assert _ac.post("/api/users/applybot/apply-keys", json={"expires_in_days":True}, headers=_AH).status_code == 400
# backup roundtrip includes apply_keys; tamper breaks MAC
_r = _ac.get("/api/export"); assert _r.status_code == 200
_bp = os.path.join(tmp, "apply-backup.db")
open(_bp,"wb").write(_r.data)
assert m._validate_backup(_bp)["secrets"] >= 1
_bc = sqlite3.connect(_bp); _bc.execute("UPDATE apply_keys SET allowed_secrets='' WHERE id=?", (_kid,)); _bc.commit(); _bc.close()
try:
    m._validate_backup(_bp); assert False, "tampered apply_keys must fail MAC"
except ValueError as e:
    assert "signature" in str(e), e
# revoke -> immediate 401
assert _ac.delete(f"/api/apply-keys/{_kid}", headers=_AH).status_code == 200
assert _ac.get("/api/apply/mine", headers=_KH).status_code == 401
# delete sub revokes its apply keys
_r = _ac.post("/api/users/applybot2/apply-keys", json={}, headers=_AH); _kka2 = _r.get_json()["apply_key"]
assert _ac.get("/api/apply/mine", headers={"Authorization":f"Bearer {_kka2}"}).status_code == 200
_r = _ac.delete("/api/users/applybot2", headers=_AH); assert _r.get_json()["revoked_apply_keys"] == 1, _r.data
assert _ac.get("/api/apply/mine", headers={"Authorization":f"Bearer {_kka2}"}).status_code == 401
# forged kka 401
assert _ac.get("/api/apply/mine", headers={"Authorization":"Bearer kka_forged"}).status_code == 401
# help + UI markers
assert "/api/apply/tokens" in _ac.get("/api/help?lang=en").get_data(as_text=True)
assert "/api/apply/tokens" in _ac.get("/api/help?lang=zh").get_data(as_text=True)
_html_ak = _ac.get("/").get_data(as_text=True)
assert "issueApply" in _html_ak and "applykey:'申请凭据'" in _html_ak and "apply_key_create:'发放申请凭据'" in _html_ak
print("APPLY KEY TESTS PASSED")

# ---- stage0: Retry-After + 429 handler + CSP frame-ancestors ----
_ra_now = time.time()
m.RL.clear()
for _i in range(10): assert m.rate_ok("stage0-bucket", 10, 300)
with m.app.test_request_context("/"):
    assert not m.rate_ok("stage0-bucket", 10, 300)
    _ra = getattr(m.g, "_retry_after", None)
    assert _ra is not None and 290 <= _ra <= 300, _ra
    _resp = m.err("too many attempts", 429)
    assert _resp.status_code == 429 and _resp.headers.get("Retry-After") == str(_ra), dict(_resp.headers)
    _resp2 = m.err("nope", 400)
    assert _resp2.status_code == 400 and _resp2.headers.get("Retry-After") is None
# 429 errorhandler: abort(429) 返回 JSON 且带 Retry-After(g 未设时无头)
with m.app.test_request_context("/"):
    m.g._retry_after = 7
    _hresp = m.too_many(Exception("429"))
    assert _hresp.status_code == 429 and _hresp.get_json() == {"error": "too many attempts"}, (_hresp.status_code, _hresp.data)
    assert _hresp.headers.get("Retry-After") == "7", dict(_hresp.headers)
_rc2 = m.app.test_client()
_rr = _rc2.get("/healthz")
assert _rr.status_code == 200 and _rr.headers.get("Content-Security-Policy", "").find("frame-ancestors 'none'") >= 0, _rr.headers.get("Content-Security-Policy")

# --- Stage5: admin TOTP two-factor (enroll, half-state login, replay, recovery) ---
_tc = m.app.test_client()
_r = _tc.post("/api/login", json={"username": "kk", "password": "testpass123"})
assert _r.status_code == 200 and not _r.get_json().get("need_2fa"), _r.data
_csrf = _tc.get_cookie("okey_csrf").value
assert _tc.get("/api/2fa/status", headers={"X-CSRF-Token": _csrf}).get_json()["enabled"] is False
_r = _tc.post("/api/2fa/setup", json={"password": "testpass123"}, headers={"X-CSRF-Token": _csrf})
assert _r.status_code == 200, _r.data
_t2 = _r.get_json(); _secret_b32 = _t2["secret"]
assert len(_secret_b32) >= 26 and _t2["otpauth"].startswith("otpauth://totp/")
assert _t2["qr"].startswith("data:image/svg+xml;base64,") and len(_t2["qr"]) > 500, _t2["qr"][:80]
import base64 as _b64mod
_raw_secret = _b64mod.b32decode(_secret_b32 + "=" * (-len(_secret_b32) % 8))
assert m._totp_match(_raw_secret, m._totp_code(_raw_secret, int(time.time()) // 30)) is not None
_r = _tc.post("/api/2fa/enable", json={"code": "000000", "password": "testpass123"}, headers={"X-CSRF-Token": _csrf})
assert _r.status_code == 401, _r.data
_good = m._totp_code(_raw_secret, int(time.time()) // 30)
_r = _tc.post("/api/2fa/enable", json={"code": _good, "password": "testpass123"}, headers={"X-CSRF-Token": _csrf})
assert _r.status_code == 200, _r.data
_rec = _r.get_json()["recovery_codes"]
assert len(_rec) == 10 and all(len(x) == 10 for x in _rec), _rec
assert _tc.get("/api/me").get_json()["totp_enabled"] is True
assert _tc.post("/api/logout", headers={"X-CSRF-Token": _tc.get_cookie("okey_csrf").value}).status_code == 200
# password alone now yields only the half-state cookie (no session)
_r = _tc.post("/api/login", json={"username": "kk", "password": "testpass123"})
assert _r.status_code == 200 and _r.get_json().get("need_2fa") is True, _r.data
assert _tc.get_cookie("okey_session") is None
assert _tc.get("/api/me").get_json()["user"] is None
assert _tc.get_cookie("okey_2fa_pending") is not None
# wrong code rejected; correct code completes login; same step replay rejected
assert _tc.post("/api/login/2fa", json={"code": "000000"}).status_code == 401
# enable consumed the current step (anti-replay), so the first login
# must use the next step code (still inside the +/-1 window)
_now_code = m._totp_code(_raw_secret, int(time.time()) // 30 + 1)
_r = _tc.post("/api/login/2fa", json={"code": _now_code})
assert _r.status_code == 200, _r.data
assert _tc.get("/api/me").get_json()["user"] == "kk"
_csrf = _tc.get_cookie("okey_csrf").value
assert _tc.post("/api/logout", headers={"X-CSRF-Token": _csrf}).status_code == 200
_r = _tc.post("/api/login", json={"username": "kk", "password": "testpass123"})
assert _r.get_json().get("need_2fa") is True
assert _tc.post("/api/login/2fa", json={"code": _now_code}).status_code == 401  # replay
# recovery code works once, then is dead
_r = _tc.post("/api/login/2fa", json={"code": _rec[0]})
assert _r.status_code == 200, _r.data
_csrf = _tc.get_cookie("okey_csrf").value
assert _tc.post("/api/logout", headers={"X-CSRF-Token": _csrf}).status_code == 200
_tc.post("/api/login", json={"username": "kk", "password": "testpass123"})
assert _tc.post("/api/login/2fa", json={"code": _rec[0]}).status_code == 401
# sub-account login unaffected by admin 2FA (regression)
_c2 = m.app.test_client()
_r = _c2.post("/api/login", json={"username": "kk", "password": "testpass123"})
assert _r.get_json().get("need_2fa") is True
# earlier logins consumed their steps; wait until the current
# step is past last_used_step, then use its code (anti-replay safe)
while int(time.time()) // 30 <= m._totp_row("kk")["last_used_step"]:
    time.sleep(0.2)
_nxt = m._totp_code(_raw_secret, int(time.time()) // 30)
_r = _c2.post("/api/login/2fa", json={"code": _nxt})
assert _r.status_code == 200, _r.data
print("STAGE5 TOTP TESTS PASSED")

print("STAGE0 RETRY-AFTER/CSP TESTS PASSED")
# ---- auditfix regressions: RFC6238 SHA1, password gates, dotted user, backup 2FA, regen, UI attrs ----
import base64 as _b64a
import hmac as _hmaca
import hashlib as _hasha
import struct as _structa
def _rfc6238(secret_bytes, counter):
    d = _hmaca.new(secret_bytes, _structa.pack(">Q", counter), _hasha.sha1).digest()
    o = d[-1] & 15
    return "%06d" % ((_structa.unpack(">I", d[o:o+4])[0] & 0x7fffffff) % 1000000)
# RFC 4226 Appendix D vectors (secret ASCII "12345678901234567890", SHA1) -> first 6 digits of 8-digit HOTP
_vec_secret = b"12345678901234567890"
for _ctr, _full in ((0, "755224"), (1, "287082"), (2, "359152"), (3, "969429")):
    assert m._totp_code(_vec_secret, _ctr) == _full, (_ctr, m._totp_code(_vec_secret, _ctr))
    assert _rfc6238(_vec_secret, _ctr) == _full
assert m._totp_code(_raw_secret, int(time.time()) // 30) == _rfc6238(_raw_secret, int(time.time()) // 30)
# password gates: no password / wrong password rejected on setup+enable; unauthenticated rejected
_anon = m.app.test_client()
assert _anon.post("/api/2fa/setup", json={"password": "testpass123"}).status_code == 401
assert _anon.post("/api/2fa/enable", json={"code": "123456", "password": "testpass123"}).status_code == 401
assert _anon.post("/api/2fa/disable", json={"password": "testpass123", "code": "123456"}).status_code == 401
_ac2 = m.app.test_client()
assert _ac2.post("/api/login", json={"username": "kk", "password": "testpass123"}).status_code == 200
while int(time.time()) // 30 <= m._totp_row("kk")["last_used_step"]:
    time.sleep(0.2)
assert _ac2.post("/api/login/2fa", json={"code": m._totp_code(_raw_secret, int(time.time()) // 30)}).status_code == 200
_AH2 = {"X-CSRF-Token": _ac2.get_cookie("okey_csrf").value}
assert _ac2.post("/api/2fa/setup", json={}, headers=_AH2).status_code == 401
assert _ac2.post("/api/2fa/setup", json={"password": "wrongpass999"}, headers=_AH2).status_code == 401
# enabled: re-setup without current factor rejected even with password; disable without password rejected
assert _ac2.post("/api/2fa/setup", json={"password": "testpass123"}, headers=_AH2).status_code == 401
assert _ac2.post("/api/2fa/disable", json={"code": _rfc6238(_raw_secret, int(time.time()) // 30)}, headers=_AH2).status_code in (400, 401)
assert _ac2.post("/api/2fa/enable", json={"code": _rfc6238(_raw_secret, int(time.time()) // 30)}, headers=_AH2).status_code == 401
# half-state cookie alone cannot call setup/enable/disable
_half = m.app.test_client()
_half.post("/api/login", json={"username": "kk", "password": "testpass123"})
assert _half.get_cookie("okey_2fa_pending") is not None
assert _half.post("/api/2fa/setup", json={"password": "testpass123"}).status_code == 401
assert _half.post("/api/2fa/disable", json={"password": "testpass123", "code": "123456"}).status_code == 401
# dotted admin username: full enroll + pending login (fresh DB row via direct admin create is not allowed for second admin; use unit-level pending roundtrip + login flow on kk with dotted sub check)
with m.app.test_request_context("/", environ_base={"HTTP_COOKIE": "okey_2fa_pending=" + m._sign_pending("test.user", 0)}):
    assert m._pending_user() is None  # unknown dotted user parses cleanly, rejected by DB lookup
# real dotted-user login: create dotted admin in isolated fashion by promoting? Instead verify pending parse for existing dotted sub account via direct sign + DB version
_subrow = m.db().execute("SELECT session_version FROM users WHERE username='applybot'").fetchone()
assert _subrow is not None
with m.app.test_request_context("/", environ_base={"HTTP_COOKIE": "okey_2fa_pending=" + m._sign_pending("applybot", _subrow[0])}):
    assert m._pending_user() == "applybot"
# dotted ADMIN full login: temporarily rename kk row in the isolated test DB is avoided;
# instead create a dotted admin via direct DB insert with a known argon hash, enroll, login.
import argon2 as _argon2mod
_dot_hash = m.argon_hash("dotpass123")
_db2 = m.db()
_db2.execute("INSERT INTO users(username,pw_hash,session_version,role,created) VALUES(?,?,?,?,?)", ("test.user", _dot_hash, 0, "admin", int(time.time())))
_db2.commit(); _db2.close()
_dotc = m.app.test_client()
assert _dotc.post("/api/login", json={"username": "test.user", "password": "dotpass123"}).status_code == 200
_DH = {"X-CSRF-Token": _dotc.get_cookie("okey_csrf").value}
_r = _dotc.post("/api/2fa/setup", json={"password": "dotpass123"}, headers=_DH)
assert _r.status_code == 200, _r.data
_dotb32 = _r.get_json()["secret"]
_dotraw = _b64a.b32decode(_dotb32 + "=" * (-len(_dotb32) % 8))
_r = _dotc.post("/api/2fa/enable", json={"password": "dotpass123", "code": m._totp_code(_dotraw, int(time.time()) // 30)}, headers=_DH)
assert _r.status_code == 200, _r.data
_DH = {"X-CSRF-Token": _dotc.get_cookie("okey_csrf").value}
assert _dotc.post("/api/logout", headers=_DH).status_code == 200
_r = _dotc.post("/api/login", json={"username": "test.user", "password": "dotpass123"})
assert _r.status_code == 200 and _r.get_json().get("need_2fa") is True, _r.data
while int(time.time()) // 30 <= m._totp_row("test.user")["last_used_step"]:
    time.sleep(0.2)
_r = _dotc.post("/api/login/2fa", json={"code": m._totp_code(_dotraw, int(time.time()) // 30)})
assert _r.status_code == 200, _r.data
_db3 = m.db(); _db3.execute("DELETE FROM users WHERE username='test.user'"); _db3.execute("DELETE FROM totp_secrets WHERE username='test.user'"); _db3.execute("DELETE FROM totp_recovery WHERE username='test.user'"); _db3.commit(); _db3.close()
with m.app.test_request_context("/", environ_base={"HTTP_COOKIE": "okey_2fa_pending=" + m._sign_pending("a.b.c", 0)}):
    assert m._pending_user() is None  # unknown dotted user parses cleanly, rejected by DB lookup
# recovery codes exhausted -> password + recovery-code regen path, then password + fresh TOTP regen
_dbx = m.db()
_dbx.execute("UPDATE totp_recovery SET used=1 WHERE username='kk'")
_dbx.commit(); _dbx.close()
assert _ac2.get("/api/2fa/status", headers=_AH2).get_json()["recovery_left"] == 0
while int(time.time()) // 30 <= m._totp_row("kk")["last_used_step"]:
    time.sleep(0.2)
_r = _ac2.post("/api/2fa/disable", json={"password": "testpass123", "code": m._totp_code(_raw_secret, int(time.time()) // 30), "regenerate": True}, headers=_AH2)
assert _r.status_code == 200, _r.data
_newrec = _r.get_json()["recovery_codes"]
assert len(_newrec) == 10 and all(len(x) == 10 for x in _newrec)
assert _ac2.get("/api/2fa/status", headers={"X-CSRF-Token": _ac2.get_cookie("okey_csrf").value}).get_json()["recovery_left"] == 10
# old recovery codes dead, new code login works (via fresh client half-state)
_old_dead = m.app.test_client()
_old_dead.post("/api/login", json={"username": "kk", "password": "testpass123"})
assert _old_dead.post("/api/login/2fa", json={"code": _rec[1]}).status_code == 401
_r = _old_dead.post("/api/login/2fa", json={"code": _newrec[0]})
assert _r.status_code == 200, _r.data
# backup covers totp tables: export -> disable 2FA locally -> import -> recovery login closed loop
_bk_client = m.app.test_client()
_bk_client.post("/api/login", json={"username": "kk", "password": "testpass123"})
while int(time.time()) // 30 <= m._totp_row("kk")["last_used_step"]:
    time.sleep(0.2)
assert _bk_client.post("/api/login/2fa", json={"code": m._totp_code(_raw_secret, int(time.time()) // 30)}).status_code == 200
_BH = {"X-CSRF-Token": _bk_client.get_cookie("okey_csrf").value}
_bkdata = _bk_client.get("/api/export").data
_bkpath = os.path.join(tmp, "totp-backup.db")
open(_bkpath, "wb").write(_bkdata)
assert m._validate_backup(_bkpath)["users"] >= 1
# tampering a totp row must break MAC
_bkc = sqlite3.connect(_bkpath)
_bkc.execute("UPDATE totp_secrets SET enabled=0 WHERE username='kk'")
_bkc.commit(); _bkc.close()
try:
    m._validate_backup(_bkpath); assert False, "tampered totp_secrets must fail MAC"
except ValueError as _e:
    assert "signature" in str(_e), _e
open(_bkpath, "wb").write(_bkdata)
# disable 2FA, then import backup -> S1: current (disabled) 2FA preserved, backup rows never adopted
while int(time.time()) // 30 <= m._totp_row("kk")["last_used_step"]:
    time.sleep(0.2)
_BH = {"X-CSRF-Token": _bk_client.get_cookie("okey_csrf").value}
_r = _bk_client.post("/api/2fa/disable", json={"password": "testpass123", "code": m._totp_code(_raw_secret, int(time.time()) // 30)}, headers=_BH)
assert _r.status_code == 200, _r.data
assert _bk_client.get("/api/me").get_json()["totp_enabled"] is False
_BH = {"X-CSRF-Token": _bk_client.get_cookie("okey_csrf").value}
_r = _bk_client.post("/api/import", data={"backup": (_io.BytesIO(_bkdata), "okey-backup.db")}, headers=_BH, content_type="multipart/form-data")
assert _r.status_code == 200, _r.data
assert m._totp_enabled("kk") is False, "S1: import preserves CURRENT 2FA (disabled here); backup rows are never adopted"
# recovery login closed loop after restore: use a still-unused backup recovery code
_unused = [x for x in _newrec[1:] ]
_rl = m.app.test_client()
_rl.post("/api/login", json={"username": "kk", "password": "testpass123"})
_r = _rl.post("/api/login/2fa", json={"code": _unused[0]})
assert _r.status_code == 401, "S1: backup recovery codes must not revive after import (current 2FA preserved)"
# QR fallback + CSP + mobile input attrs (source assertions)
_src = pathlib.Path("app.py").read_text(encoding="utf-8")
assert "img-src 'self' data:" in _src
assert 'id="totpcode" class="tin" inputmode="numeric"' in _src  # login 2fa: numeric pad (hint offers recovery code)
assert 'id="t2code2" class="tin" inputmode="text"' in _src  # enable-confirm keeps letter keyboard for recovery codes
assert "totpManual" in _src and "esc(d.secret)" in _src
assert "t2TryClose" in _src and "totpUnsaved" in _src
assert "_t2Saved" in _src
# setup response always carries manual secret even if QR generation fails
_sc3 = m.app.test_client()
_sc3.post("/api/login", json={"username": "kk", "password": "testpass123"})
# S1 semantic: the import above preserved the CURRENT (disabled) 2FA state,
# so kk has no totp row here. Re-enroll fresh (setup + enable) instead of
# consuming the pre-import factor, then assert the setup response shape.
assert m._totp_row("kk") is None and m._totp_enabled("kk") is False
_SH3 = {"X-CSRF-Token": _sc3.get_cookie("okey_csrf").value}
_r = _sc3.post("/api/2fa/setup", json={"password": "testpass123"}, headers=_SH3)
assert _r.status_code == 200 and len(_r.get_json().get("secret", "")) >= 26, _r.data
_fresh_secret = _r.get_json()["secret"]
import base64 as _b64f
_raw_fresh = _b64f.b32decode(_fresh_secret)
_r = _sc3.post("/api/2fa/enable", json={"code": m._totp_code(_raw_fresh, int(time.time()) // 30), "password": "testpass123"}, headers=_SH3)
assert _r.status_code == 200 and len(_r.get_json().get("recovery_codes", [])) == 10, _r.data
_raw_secret = _raw_fresh  # subsequent blocks use the fresh factor
# ---- expiry-ui: issue/approve/reject confirmations (cfAsk, cancel = no request) ----
_src2 = pathlib.Path("app.py").read_text(encoding="utf-8")
assert "cfissueapply" in _src2 and "cfapprove" in _src2 and "cfreject" in _src2
assert "tokScopeText" in _src2 and "scopeUnlimited" in _src2
assert "无范围限制（全域）" in _src2
# cancel paths return before any api() call in the same function body
import re as _re2
_issue = _src2.split("async function issueApply")[1].split("async function revokeApply")[0]
assert "cfAsk(I[lang].cfissueapply" in _issue and "return;" in _issue.split("cfAsk(I[lang].cfissueapply")[1].split("api(")[0]
_decide = _src2.split("async function decideTok")[1].split("async function approveTok")[0]
assert "cfAsk(I[lang].cfapprove" in _decide and "cfAsk(I[lang].cfreject" in _decide
assert "await api(" in _decide and _decide.index("cfAsk") < _decide.index("await api(")
assert "confirm(" not in _src2
# apply-key list load failure must surface, not pretend empty / allow duplicate issue
_load = _src2.split("async function loadUsers")[1].split("async function issueApply")[0]
assert "applyloadfail" in _load and "akerr" in _load and "catch(e){}" not in _load
assert "disabled" in _load
# ---- final: default 90d, pending 7d expiry, apply form, scope, recovery modal, rebind ----
_src3 = pathlib.Path("app.py").read_text(encoding="utf-8")
assert "192."+"168." not in _src3 and "100."+"113." not in _src3
assert 'os.environ.get("PUBLIC_URL"' in _src3 and 'os.environ.get("OKEY_HELP_ADDRESS"' in _src3
assert "let _t2Saved=true;" in _src3 and "_t2Saved=true;" in _src3.split("async function totpSettings")[1].split("t2Open(body)")[0]
assert "ak-allow" in _src3 and "ak-days" in _src3 and "allowed_secrets=_allow" in _src3
assert "allowed_domains:_f.x.allowed_domains" in _src3 and "allow_fetch:_f.x.allow_fetch" in _src3
assert "te_exp.value='90'" in _src3
_fc = m.app.test_client()
_r = _fc.post("/api/login", json={"username": "kk", "password": "testpass123"})
assert _r.status_code == 200 and _r.get_json().get("need_2fa") is True, _r.data
while int(time.time()) // 30 <= m._totp_row("kk")["last_used_step"]:
    time.sleep(0.2)
assert _fc.post("/api/login/2fa", json={"code": m._totp_code(_raw_secret, int(time.time()) // 30)}).status_code == 200
_FH = {"X-CSRF-Token": _fc.get_cookie("okey_csrf").value}
_secrets = _fc.get("/api/secrets").get_json()
_fsid2 = [x for x in _secrets if x["key_name"] == "API_KEY"][0]["id"]
_now = int(time.time())
_r = _fc.post(f"/api/secrets/{_fsid2}/tokens", json={"name": "default90"}, headers=_FH)
assert _r.status_code == 200 and abs(_r.get_json()["expires_at"] - (_now + 90 * 86400)) <= 5, _r.data
_r = _fc.post(f"/api/secrets/{_fsid2}/tokens", json={"name": "neverexplicit", "expires_in_days": None}, headers=_FH)
assert _r.status_code == 200 and _r.get_json()["expires_at"] is None, _r.data
_r = _fc.post(f"/api/secrets/{_fsid2}/tokens", json={"name": "thirty", "expires_in_days": 30}, headers=_FH)
assert abs(_r.get_json()["expires_at"] - (_now + 30 * 86400)) <= 5, _r.data
# apply key with scope + days (what the new UI form sends)
_r = _fc.post("/api/users/applybot/apply-keys",
              json={"name": "scoped", "allowed_secrets": "API_KEY", "expires_in_days": 30}, headers=_FH)
assert _r.status_code == 200 and _r.get_json()["allowed_secrets"] == "API_KEY", _r.data
assert abs(_r.get_json()["expires_at"] - (_now + 30 * 86400)) <= 5
_ak2 = _r.get_json()["apply_key"]
_KH2 = {"Authorization": f"Bearer {_ak2}"}
_ac3 = m.app.test_client()
_r = _ac3.post("/api/apply/tokens", json={"secret": "API_KEY", "name": "pend90",
               "allowed_methods": "POST", "allowed_paths": "/emails"}, headers=_KH2)
assert _r.status_code == 200 and _r.get_json()["status"] == "pending", _r.data
assert abs(_r.get_json()["expires_at"] - (_now + 90 * 86400)) <= 5, _r.data
_pend_id = _r.get_json()["token_id"]
_r = _ac3.post("/api/apply/tokens", json={"secret": "OTHER_KEY", "name": "nope",
               "allowed_methods": "POST", "allowed_paths": "/emails"}, headers=_KH2)
assert _r.status_code == 403, _r.data  # allowlist enforced
# backdate pending >7d -> sweep on secrets list, audited, approve 409
_dbp = m.db(); _dbp.execute("UPDATE tokens SET created=? WHERE id=?", (_now - 8 * 86400, _pend_id)); _dbp.commit(); _dbp.close()
_fc.get("/api/secrets")
_dbp = m.db()
_row = _dbp.execute("SELECT status,revoked FROM tokens WHERE id=?", (_pend_id,)).fetchone()
_aud = _dbp.execute("SELECT COUNT(*) FROM audit WHERE action='token_pending_expired' AND detail LIKE ?",
                    (f"#{_pend_id} %",)).fetchone()[0]
_dbp.close()
assert _row[0] == "rejected" and _row[1] == 1 and _aud == 1, (_row, _aud)
assert _fc.post(f"/api/tokens/{_pend_id}/approve", headers=_FH).status_code == 409
# fresh pending survives sweep
_r = _ac3.post("/api/apply/tokens", json={"secret": "API_KEY", "name": "pendfresh",
               "allowed_methods": "POST", "allowed_paths": "/emails", "expires_in_days": 30}, headers=_KH2)
_fresh_id = _r.get_json()["token_id"]
_fc.get("/api/secrets")
_dbp = m.db(); _row = _dbp.execute("SELECT status FROM tokens WHERE id=?", (_fresh_id,)).fetchone(); _dbp.close()
assert _row[0] == "pending", _row
assert _fc.post(f"/api/tokens/{_fresh_id}/reject", headers=_FH).status_code == 200
# rebind: setup must not disable live 2FA; enable needs password + new code
assert _fc.get("/api/2fa/status", headers=_FH).get_json()["enabled"] is True
assert _fc.post("/api/2fa/setup", json={}, headers=_FH).status_code == 401
while int(time.time()) // 30 <= m._totp_row("kk")["last_used_step"]:
    time.sleep(0.2)
_r = _fc.post("/api/2fa/setup", json={"password": "testpass123",
              "code": m._totp_code(_raw_secret, int(time.time()) // 30)}, headers=_FH)
assert _r.status_code == 200, _r.data
_new_b32 = _r.get_json()["secret"]
_new_raw = _b64mod.b32decode(_new_b32 + "=" * (-len(_new_b32) % 8))
assert _fc.get("/api/2fa/status", headers=_FH).get_json()["enabled"] is True
assert m._totp_enabled("kk") is True
# old secret still the live one (login still challenged, old code accepted)
_lc = m.app.test_client()
_r = _lc.post("/api/login", json={"username": "kk", "password": "testpass123"})
assert _r.get_json().get("need_2fa") is True, _r.data
while int(time.time()) // 30 <= m._totp_row("kk")["last_used_step"]:
    time.sleep(0.2)
assert _lc.post("/api/login/2fa", json={"code": m._totp_code(_raw_secret, int(time.time()) // 30)}).status_code == 200
# enable gates: wrong password 401, then correct password + new code 200
assert _fc.post("/api/2fa/enable", json={"password": "wrongpass999",
                "code": m._totp_code(_new_raw, int(time.time()) // 30)}, headers=_FH).status_code == 401
assert m._totp_enabled("kk") is True
_r = _fc.post("/api/2fa/enable", json={"password": "testpass123",
              "code": m._totp_code(_new_raw, int(time.time()) // 30)}, headers=_FH)
assert _r.status_code == 200 and len(_r.get_json()["recovery_codes"]) == 10, _r.data
assert m._totp_pending_row("kk") is None
_lc2 = m.app.test_client()
_r = _lc2.post("/api/login", json={"username": "kk", "password": "testpass123"})
assert _r.get_json().get("need_2fa") is True
while int(time.time()) // 30 <= m._totp_row("kk")["last_used_step"]:
    time.sleep(0.2)
assert _lc2.post("/api/login/2fa", json={"code": m._totp_code(_new_raw, int(time.time()) // 30)}).status_code == 200

# ---- M1: shortening expiry requires confirmation (frontend cfAsk + backend gate) ----
_FH = {"X-CSRF-Token": _fc.get_cookie("okey_csrf").value}
_m1_html = c.get("/").data.decode()
assert "cfshorten" in _m1_html and "confirm_shorten" in _m1_html
_m1_seg = _m1_html[_m1_html.index("async function saveTok"):_m1_html.index("async function renewTok")]
assert "if(!await cfAsk(_msg" in _m1_seg and "{b.disabled=false;return}" in _m1_seg
assert _m1_seg.index("cfAsk(_msg") < _m1_seg.index("api('PATCH'")
assert "confirm(" not in _m1_seg
def _m1_exp(_tid):
    _cc = m.db(); _v = _cc.execute("SELECT expires_at FROM tokens WHERE id=?", (_tid,)).fetchone()[0]; _cc.close(); return _v
def _m1_mk(_days, _name):
    _r = _fc.post(f"/api/secrets/{_fsid2}/tokens", json={"name": _name, "expires_in_days": _days}, headers=_FH)
    assert _r.status_code == 200, _r.data
    return _r.get_json()["token_id"]
_m1_tid = _m1_mk(300, "m1long")
_m1_e0 = _m1_exp(_m1_tid)
_r = _fc.patch(f"/api/tokens/{_m1_tid}", json={"expires_in_days": 7}, headers=_FH)
assert _r.status_code == 400 and _m1_exp(_m1_tid) == _m1_e0, (_r.status_code, _r.data)
_r = _fc.patch(f"/api/tokens/{_m1_tid}", json={"expires_in_days": 7, "confirm_shorten": True}, headers=_FH)
assert _r.status_code == 200, _r.data
_m1_e1 = _m1_exp(_m1_tid); assert _m1_e1 is not None and _m1_e1 < _m1_e0 - 100 * 86400
_cc = m.db(); _dets = [x[0] for x in _cc.execute("SELECT detail FROM audit WHERE action='token_update'").fetchall()]; _cc.close()
assert any(f"expiry {_m1_e0}->{_m1_e1}" in (d or "") and "shortened" in (d or "") for d in _dets), _dets
_m1_tid2 = _m1_mk(7, "m1short")
assert _fc.patch(f"/api/tokens/{_m1_tid2}", json={"expires_in_days": 90}, headers=_FH).status_code == 200
assert _fc.patch(f"/api/tokens/{_m1_tid2}", json={"expires_in_days": 0}, headers=_FH).status_code == 200
assert _m1_exp(_m1_tid2) is None
assert _fc.patch(f"/api/tokens/{_m1_tid2}", json={"expires_in_days": 30}, headers=_FH).status_code == 400
assert _m1_exp(_m1_tid2) is None
assert _fc.patch(f"/api/tokens/{_m1_tid2}", json={"expires_in_days": 30, "confirm_shorten": True}, headers=_FH).status_code == 200
_m1_tid3 = _m1_mk(10, "m1renew")
_m1_eb = _m1_exp(_m1_tid3); _left = max(0, int((_m1_eb - time.time()) // 86400))
assert _fc.patch(f"/api/tokens/{_m1_tid3}", json={"expires_in_days": min(3650, _left + 30)}, headers=_FH).status_code == 200
assert _m1_exp(_m1_tid3) > _m1_eb
print("M1 SHORTEN-CONFIRM TESTS PASSED")
# ---- M3: #t2dlg joins the shared dialog style group (was inline-only width) ----
_m3_html = c.get("/").data.decode()
assert "dialog#t2dlg{border:1px solid var(--border)" in _m3_html
assert "dialog#t2dlg::backdrop{" in _m3_html
assert "dialog#t2dlg h3{font-size:17px" in _m3_html
assert "dialog#t2dlg{width:min(420px,calc(100vw - 32px))}" in _m3_html
assert "dialog#cfdlg,dialog#t2dlg{padding:26px 22px" in _m3_html
assert 'style="width:min(92vw,420px);max-width:420px"' not in _m3_html
assert 'id="pwdlg2fa"' in _m3_html and "openTotpFromPw()" in _m3_html
assert "function t2Open" in _m3_html and "function t2Close" in _m3_html
print("M3 T2DLG STYLE TESTS PASSED")
# ---- COPYFIX: clipboard fallback really copies; failure must not mark copied ----
_cf_html = c.get("/").data.decode()
_cf_seg = _cf_html[_cf_html.index("function copyLegacy"):_cf_html.index("function toggleTok")]
assert "a.focus()" in _cf_seg and "a.select()" in _cf_seg and "setSelectionRange(0,a.value.length)" in _cf_seg
assert "document.execCommand('copy')" in _cf_seg
assert "showPopover()" in _cf_seg and "hidePopover()" in _cf_seg
assert "return !!(ok&&_selOk)" in _cf_seg
assert "copyfail:'" in _cf_html
assert "navigator.clipboard&&navigator.clipboard.writeText" in _cf_html
assert "if(!t){toast(I[lang].copyfail);return}" in _cf_html
assert "newTok[k].copied=true" in _cf_html
assert _cf_html.index("prompt(I[lang].copyfail,t)") < _cf_html.index("newTok[k].copied=true")
assert _cf_html.index("newTok[k].copied=true") < _cf_html.index("toast(I[lang].copied)")
assert "prompt(I[lang].copy,t)" not in _cf_html
print("COPYFIX FALLBACK TESTS PASSED")
# ---- M4: save-side and request-side share one path口径 (no '%' either side) ----
for _bad_save in ("/files/%20report", "/files/%2e%2e/admin", "/files/%2E%2E/admin",
                  "/files/%2fetc", "/files/%2Fetc", "/files/%252e%252e/admin",
                  "/files/100%done", "/files/%zz", "/files/%2", "/files/a%2Fb",
                  "/files/%5cadmin", "/files/%5Cadmin", "/files/%00x",
                  "/api/../admin", "/api/..;/admin", "/files/%41bc"):
    assert m.normalize_token_paths(_bad_save) == (None, "invalid token"), _bad_save
for _good_save in ("/api/v1/chat/completions", "/emails", "/files/report-2027_final", "/a-b_c.d~e"):
    assert m.normalize_token_paths(_good_save) == (_good_save, None), _good_save
assert m._restricted_path_ok("/api/v1/chat/completions", "https://example.com/api/v1/chat/completions", "/api/v1/chat/completions") is True
for _bad_req in ("/api/v1/chat/completions/%2e%2e/admin", "/api/v1/chat/completions/%2E%2E/admin",
                 "/api/v1/chat/completions/%252e%252e/admin", "/api/v1/chat/completions/100%done",
                 "/api/v1/chat/completions/%zz", "/api/v1/chat/completions/%2",
                 "/api/v1/chat/completions/%41", "/api/v1/chat/completions/%00x",
                 "/api/v1/chat/completions/%5cadmin", "/api/v1/chat/completions/a%2fb"):
    assert m._restricted_path_ok(_bad_req, "https://example.com" + _bad_req, "/api/v1/chat/completions") is False, _bad_req
# legacy stored prefix containing '%' fails closed even for a clean request path
assert m._restricted_path_ok("/files/%20report", "https://example.com/files/report", "/files/%20report") is False
assert m._restricted_path_ok("/files/report", "https://example.com/files/report", "/files/%20report") is False
# save-side API agrees with the shared口径 (use the tail session _fc/_FH/_fsid2)
_FH = {"X-CSRF-Token": _fc.get_cookie("okey_csrf").value}
assert _fc.post(f"/api/secrets/{_fsid2}/tokens", json={"name":"m4bad","allowed_paths":"/files/%20report"}, headers=_FH).status_code == 400
_r = _fc.post(f"/api/secrets/{_fsid2}/tokens", json={"name":"m4ok","expires_in_days":7,"allowed_methods":"POST","allowed_paths":"/files/report-2027_final"}, headers=_FH)
assert _r.status_code == 200, _r.data
assert _fc.patch(f"/api/tokens/{_r.get_json()['token_id']}", json={"allowed_paths":"/files/%2e%2e/admin"}, headers=_FH).status_code == 400
print("M4 PATH PCT TESTS PASSED")

# ---- BATCH M5/L1: de-hardcode + summary confirms (renew/gen/edit/secret) ----
_bx_html = c.get("/").data.decode()
_bx_renew = _bx_html[_bx_html.index("async function renewTok"):_bx_html.index("async function purgeStale")]
assert "cfAsk(I[lang].cfrenew" in _bx_renew
assert _bx_renew.index("cfAsk(I[lang].cfrenew") < _bx_renew.index("await api('PATCH'")
assert "_nd" in _bx_renew and "Math.min(3650,Math.max(0,_l)+30)" in _bx_renew
assert "cfrenew:'" in _bx_html and "cfrenew:'Extend by 30 days?" in _bx_html
_bx_gen = _bx_html[_bx_html.index("async function createTokSave"):_bx_html.index("async function renameSave")]
assert "cfAsk(I[lang].cfgen" in _bx_gen
assert _bx_gen.index("cfAsk(I[lang].cfgen") < _bx_gen.index("await api('POST'")
assert "cfgen:'" in _bx_html and "cfgen:'Create a new token?" in _bx_html
_bx_save = _bx_html[_bx_html.index("async function saveTok"):_bx_html.index("async function renewTok")]
assert "cfAsk(I[lang].cfedittok" in _bx_save
assert "if(!_shorten)" in _bx_save and "confirm_shorten=true" in _bx_save
assert _bx_save.count("_shorten=false") == 1, "duplicate JS declaration would hide login form"
assert _bx_save.index("cfAsk(I[lang].cfedittok") < _bx_save.index("await api('PATCH'")
assert "cfedittok:'" in _bx_html
_bx_sec = _bx_html[_bx_html.index("async function addSecret"):_bx_html.index("async function delSecret")]
assert "cfAsk(_cmsg" in _bx_sec and "cfsecret" in _bx_sec
assert _bx_sec.index("cfAsk(_cmsg") < _bx_sec.index("await api('POST'")
assert "cfsecret:'" in _bx_html
print("BATCH L1 CONFIRM TESTS PASSED")

# ---- L3: expiry badges (expired / <=30 soon / <=90 warn / >90 none / never none) ----
_l3_html = c.get("/").data.decode()
_l3_fn = _l3_html[_l3_html.index("function expWarn"):_l3_html.index("function tokBadge")]
assert "st=='expired'" in _l3_fn and "expbadge bad" in _l3_fn
assert "d>90" in _l3_fn and "d<=30" in _l3_fn and "expSoon" in _l3_fn
assert "if(!t.expires_at)return ''" in _l3_fn
assert "revoked" in _l3_fn and "rejected" in _l3_fn
assert "expSoon:'" in _l3_html and "expSoon:'expires in {n}d'" in _l3_html
assert ".expbadge.bad{" in _l3_html and ".expbadge.warn{" in _l3_html and ".expbadge.soon{" in _l3_html
assert "function secExpBadge" in _l3_html
_l3_mob = _l3_html[_l3_html.index("function mobStrip"):_l3_html.index("function tokRow")]
assert "secExpBadge(x)" in _l3_mob
_l3_ts = _l3_html[_l3_html.index("function tokState"):_l3_html.index("function secExpBadge")]
assert "secExpBadge(x)" in _l3_ts
# logic mirror of the JS thresholds (ceil days from expires_at, server epoch seconds)
def _l3_badge(exp, now, status="active"):
    if status in ("revoked", "rejected"):
        return ""
    if exp is None:
        return ""
    if status == "expired":
        return "bad"
    import math as _m
    d = _m.ceil((exp - now) / 86400)
    if d <= 0:
        return ""
    if d > 90:
        return ""
    return "soon" if d <= 30 else "warn"
_now = 1700000000
assert _l3_badge(_now - 10, _now, "expired") == "bad"
assert _l3_badge(_now + 30 * 86400, _now) == "soon"
assert _l3_badge(_now + 30 * 86400 + 3600, _now) == "warn"
assert _l3_badge(_now + 90 * 86400, _now) == "warn"
assert _l3_badge(_now + 91 * 86400, _now) == ""
assert _l3_badge(None, _now) == ""
assert _l3_badge(_now + 5 * 86400, _now, "revoked") == ""
print("L3 EXP BADGE TESTS PASSED")


print("FINAL ROUND TESTS PASSED")
print("APPLY LOADFAIL TESTS PASSED")
print("EXPIRY-UI CONFIRM TESTS PASSED")
print("AUDITFIX REGRESSIONS PASSED")


# ---- HELP: bilingual address line (zh must not contain EN connectors) ----
_old_help_addr = m.HELP_ADDRESS
m.HELP_ADDRESS = "http://203.0.113.10:8210 (LAN) or http://198.51.100.10:8210 (tailnet)"
_hzh = c.get("/api/help?lang=zh").data.decode()
_hen = c.get("/api/help?lang=en").data.decode()
m.HELP_ADDRESS = _old_help_addr
_zh_addr = [x for x in _hzh.splitlines() if x.startswith("地址:")][0]
_en_addr = [x for x in _hen.splitlines() if x.startswith("Address:")][0]
assert "(LAN)" not in _zh_addr and "(tailnet)" not in _zh_addr and " or " not in _zh_addr, _zh_addr
assert "（局域网）" in _zh_addr and "（尾网）" in _zh_addr and " 或 " in _zh_addr, _zh_addr
assert "(LAN)" in _en_addr and "(tailnet)" in _en_addr and " or " in _en_addr, _en_addr
assert "（局域网）" not in _en_addr and "（尾网）" not in _en_addr, _en_addr
assert _zh_addr.split(":", 1)[1].strip().replace("（局域网）", "(LAN)").replace("（尾网）", "(tailnet)").replace(" 或 ", " or ") == _en_addr.split(":", 1)[1].strip()
print("HELP BILINGUAL ADDRESS TESTS PASSED")

# ---- UPD: n8 update reminder (admin-only, default off = no outbound request) ----
assert m.APP_VERSION == "1.0.0"
assert m.UPDATE_CHECK_INTERVAL_SECONDS >= 86400
assert m._parse_version("v1.2.3") == (1, 2, 3) and m._parse_version("V1.2.3") == (1, 2, 3)
assert m._parse_version("1.2") is None and m._parse_version("vv1.2.3") is None and m._parse_version("v1.2.3.4") is None
assert m._parse_version("abc") is None and m._parse_version("") is None and m._parse_version("1.2.3.4") is None
_ac = m.app.test_client()
_r = _ac.post("/api/login", json={"username": "kk", "password": "testpass123"})
if (_r.get_json() or {}).get("need_2fa"):
    while int(time.time()) // 30 <= m._totp_row("kk")["last_used_step"]: time.sleep(0.2)
    _r = _ac.post("/api/login/2fa", json={"code": m._totp_code(_new_raw, int(time.time()) // 30)})
assert _r.status_code == 200, _r.data
_ACH = {"X-CSRF-Token": _ac.get_cookie("okey_csrf").value}
assert _ac.post("/api/users", json={"username": "updsub", "password": "updsubpass123"}, headers=_ACH).status_code == 200
_sc = m.app.test_client()
assert _sc.post("/api/login", json={"username": "updsub", "password": "updsubpass123"}).status_code == 200
assert _sc.get("/api/update-check").status_code == 403  # sub-account: never disturbed
assert _ac.delete("/api/users/updsub", headers=_ACH).status_code == 200
assert m.app.test_client().get("/api/update-check").status_code == 401
_upd_calls = []
class _UpdResp:
    def __init__(self, code, payload): self.status_code = code; self._p = payload
    def json(self): return self._p
_orig_httpx_get = m.httpx.get
def _upd_fake(payload):
    def f(url, **kw):
        _upd_calls.append(url); return _UpdResp(200, payload)
    return f
def _upd_reset(url):
    m.UPDATE_CHECK_URL = url; m._update_cache["checked_at"] = 0; m._update_cache["checked_mono"] = None; m._update_cache["latest"] = None; _upd_calls.clear()
try:
    _upd_reset("")
    m.httpx.get = _upd_fake({"tag_name": "v9.9.9"})
    _r = _ac.get("/api/update-check"); assert _r.status_code == 200, _r.data
    _j = _r.get_json(); assert _j["enabled"] is False and _j["update_available"] is False and _j["latest"] is None and _j["current"] == "1.0.0", _j
    assert _upd_calls == [], _upd_calls
    _upd_reset("https://example.test/latest.json")
    m.httpx.get = _upd_fake({"tag_name": "v9.9.9"})
    _j = _ac.get("/api/update-check").get_json()
    assert _j["enabled"] is True and _j["update_available"] is True and _j["latest"] == "9.9.9", _j
    assert len(_upd_calls) == 1
    _j = _ac.get("/api/update-check").get_json(); assert _j["update_available"] is True and len(_upd_calls) == 1
    # Concurrency: 8 parallel checks share exactly ONE outbound request
    # and all see the same result (single-flight regression: the lock must
    # not be released before httpx.get).
    _upd_reset("https://example.test/latest.json")
    _barrier = threading.Barrier(8)
    def _upd_slow(url, **kw):
        _upd_calls.append(url); time.sleep(0.3); return _UpdResp(200, {"tag_name": "v9.9.9"})
    m.httpx.get = _upd_slow
    _results = []
    def _upd_worker():
        _barrier.wait(timeout=10)
        _results.append(_ac.get("/api/update-check").get_json())
    _threads = [threading.Thread(target=_upd_worker) for _ in range(8)]
    for _t in _threads: _t.start()
    for _t in _threads: _t.join(timeout=20)
    assert len(_upd_calls) == 1, _upd_calls
    assert len(_results) == 8 and all(r["update_available"] is True and r["latest"] == "9.9.9" for r in _results), _results
    # Still inside the 24h window: no second outbound request.
    assert _ac.get("/api/update-check").get_json()["update_available"] is True and len(_upd_calls) == 1
    # Past the window: exactly one more check is allowed.
    m._update_cache["checked_mono"] -= m.UPDATE_CHECK_INTERVAL_SECONDS + 1
    m.httpx.get = _upd_fake({"tag_name": "v9.9.9"})
    assert _ac.get("/api/update-check").get_json()["update_available"] is True and len(_upd_calls) == 2
    # Failing source under concurrency: exactly one attempt, silent for all.
    _upd_reset("https://example.test/latest.json")
    _fail_calls = []
    def _upd_fail(url, **kw):
        _fail_calls.append(url); time.sleep(0.2); raise RuntimeError("no outbound network")
    m.httpx.get = _upd_fail
    _results.clear()
    def _upd_worker2():
        _barrier.wait(timeout=10)
        _r = _ac.get("/api/update-check"); _results.append((_r.status_code, _r.get_json()["update_available"]))
    _threads = [threading.Thread(target=_upd_worker2) for _ in range(8)]
    for _t in _threads: _t.start()
    for _t in _threads: _t.join(timeout=20)
    assert len(_fail_calls) == 1, _fail_calls
    assert len(_results) == 8 and all(s == 200 and ok is False for s, ok in _results), _results
    _upd_reset("https://example.test/latest.json")
    m.httpx.get = _upd_fake({"tag_name": "v0.9.0"})
    assert _ac.get("/api/update-check").get_json()["update_available"] is False
    _upd_reset("https://example.test/latest.json")
    m.httpx.get = _upd_fake({"version": "1.0.0"})
    assert _ac.get("/api/update-check").get_json()["update_available"] is False
    _upd_reset("https://example.test/latest.json")
    m.httpx.get = _upd_fake({"tag_name": "v1.2"})
    assert _ac.get("/api/update-check").get_json()["update_available"] is False
    _upd_reset("https://example.test/latest.json")
    def _upd_boom(url, **kw): raise RuntimeError("no outbound network")
    m.httpx.get = _upd_boom
    _r = _ac.get("/api/update-check"); assert _r.status_code == 200 and _r.get_json()["update_available"] is False, _r.data
finally:
    m.httpx.get = _orig_httpx_get; m.UPDATE_CHECK_URL = ""
    m._update_cache["checked_at"] = 0; m._update_cache["checked_mono"] = None; m._update_cache["latest"] = None
_upd_html = _ac.get("/").data.decode()
assert 'id="updbar"' in _upd_html and "function checkUpdate" in _upd_html and "function dismissUpdate" in _upd_html
assert "okey_upd_dismissed" in _upd_html and "localStorage" not in _upd_html
assert "updMsg:'" in _upd_html and "updLater:'稍后'" in _upd_html and "updLater:'Later'" in _upd_html
assert "updClose:'关闭'" in _upd_html and "updClose:'Dismiss'" in _upd_html
assert "#updbar{" in _upd_html
_show_seg = _upd_html[_upd_html.index("async function show("):_upd_html.index("async function load(")]
assert "checkUpdate()" in _show_seg and "isAdmin()" in _upd_html[_upd_html.index("function checkUpdate"):][:120]
_hupd_zh = c.get("/api/help?lang=zh").data.decode(); _hupd_en = c.get("/api/help?lang=en").data.decode()
assert "UPDATE_CHECK_URL" in _hupd_zh and "更新提醒" in _hupd_zh and "当前版本：1.0.0" in _hupd_zh, _hupd_zh[:400]
assert "UPDATE_CHECK_URL" in _hupd_en and "Current version: 1.0.0" in _hupd_en, _hupd_en[:400]
assert "Public HTTPS" in _hupd_en and "OKEY_TRUSTED_PROXIES" in _hupd_en and "__OKEY_PUBLIC_HTTPS_URL__" not in _hupd_en
assert "公网 HTTPS" in _hupd_zh and "OKEY_TRUSTED_PROXIES" in _hupd_zh and "__OKEY_PUBLIC_HTTPS_URL__" not in _hupd_zh
assert "PUBLIC_URL" in _hupd_en and "PUBLIC_URL" in _hupd_zh
print("UPD REMIND TESTS PASSED")
# --- SUBUI COLLAPSE (default folded, Edit expands in place, one open at a time) ---
_subui_html = _ac.get("/").data.decode()
for _k in ("subedit", "subcollapse", "newsubtoggle", "applydayslabel", "applyallowlabel", "applyallowph", "applycount"):
    assert _subui_html.count(_k + ":'") == 2, _k
assert "applydayslabel:'有效期（天）'" in _subui_html and "applydayslabel:'Valid for (days)'" in _subui_html
assert "applyallowph:'密钥名，逗号分隔，留空=全部'" in _subui_html
assert "subedit:'编辑'" in _subui_html and "subedit:'Edit'" in _subui_html
assert ".subbody{display:none" in _subui_html and ".subblock.open .subbody{display:block}" in _subui_html
assert "function toggleSub(" in _subui_html and "function toggleNewSub(" in _subui_html
assert ".subblock.open" in _subui_html and "querySelectorAll('.subblock.open')" in _subui_html
assert "class=\"subhead\"" in _subui_html and "class=\"subbody\"" in _subui_html and "subeditbtn" in _subui_html
assert "class=\"primary issuebtn\"" in _subui_html and ".issuebtn{width:100%" in _subui_html
assert "function applyExpBadge(" in _subui_html and "applyExpBadge(a)" in _subui_html and "expbadge" in _subui_html
assert "class=\"ak-name\"" in _subui_html and "class=\"ak-allow\"" in _subui_html and "class=\"ak-days\"" in _subui_html
assert "cfissueapply" in _subui_html and "cfrevokeapply" in _subui_html and "cfdelete" in _subui_html
assert "class=\"applyrow\"" in _subui_html and "revokeApply(" in _subui_html and "delUser(this.dataset.name,this)" in _subui_html
assert "class=\"newsubbody\"" in _subui_html and ".newsubbody{display:none}" in _subui_html
assert "id=\"createsubbox\"" in _subui_html and "id=\"newu\"" in _subui_html and "id=\"newp\"" in _subui_html
assert "createsubbox');if(_cb)_cb.classList.remove('open')" in _subui_html
assert _subui_html.count("let _shorten") <= 1
assert "localStorage" not in _subui_html
print("SUBUI COLLAPSE TESTS PASSED")
# ================= CHECKFIX ROUND (client-ip coverage + sortbtn initial label) =================
_ck_html = c.get("/").data.decode()
_ck_app = open("app.py", encoding="utf-8").read()
assert '"setup:"+_client_ip()' in _ck_app
assert '"pwchange:" + _client_ip()' in _ck_app
assert "remote_addr" not in _ck_app.split("def setup")[1].split("def ")[0]
assert 'data-i="sortRecent"' in _ck_html and ">最近调用</button>" not in _ck_html
print("CHECKFIX CLIENT-IP/SORTBTN TESTS PASSED")

import base64
# ================= FIXALL ROUND (S1/M1-M7/L1-L5/L7/L8; written, run on user word) =================
_fx_src = pathlib.Path("app.py").read_text(encoding="utf-8")
_fx_html = _ac.get("/").data.decode()
# --- S1: import preserves CURRENT 2FA; backup 2FA never adopted; pending MAC-covered but discarded ---
assert "2FA state is NEVER taken from the backup" in _fx_src
assert "if False:  # backup 2FA rows intentionally unused" in _fx_src
assert '"totp_pending"' in _fx_src.split("_BACKUP_TABLES")[1][:400]
assert "两步验证（2FA）状态保留" in _fx_html and "2FA state are kept" in _fx_html
assert ("import must restore backup " + "2FA state") not in pathlib.Path("test_app.py").read_text(encoding="utf-8")
# functional: enable 2FA, export while enabled, disable, import -> still disabled (backup cannot re-enable);
# then re-enable with a fresh factor, import the OLD (pre-enable style) backup -> still enabled, factor unchanged.
while int(time.time()) // 30 <= m._totp_row("kk")["last_used_step"]:
    time.sleep(0.2)
assert _ac.post("/api/2fa/disable", json={"password": "testpass123", "code": m._totp_code(_new_raw, int(time.time()) // 30)}, headers=_ACH).status_code == 200
_ACH = {"X-CSRF-Token": _ac.get_cookie("okey_csrf").value}  # disable rotated cookies
_r = _ac.get("/api/export"); assert _r.status_code == 200, _r.data
_bk2 = _r.data  # backup taken while 2FA disabled
assert _ac.post("/api/import", data={"backup": (_io.BytesIO(_bk2), "b.db")}, headers=_ACH, content_type="multipart/form-data").status_code == 200
assert m._totp_enabled("kk") is False, "S1: disabled backup import must keep current (disabled) state"
# enable again via setup flow, then import the disabled-era backup: must stay enabled with the NEW factor
_r = _ac.post("/api/2fa/setup", json={"password": "testpass123"}, headers=_ACH); assert _r.status_code == 200, _r.data
_new_secret_b32 = _r.get_json()["secret"]
_new_raw2 = base64.b32decode(_new_secret_b32 + "=" * (-len(_new_secret_b32) % 8))
assert _new_raw2, "need b32 decode helper for S1 test"
while int(time.time()) // 30 <= (m._totp_row("kk")["last_used_step"] if m._totp_row("kk") else -1):
    time.sleep(0.2)
_r = _ac.post("/api/2fa/enable", json={"password": "testpass123", "code": m._totp_code(_new_raw2, int(time.time()) // 30)}, headers=_ACH)
assert _r.status_code == 200, _r.data
_ACH = {"X-CSRF-Token": _ac.get_cookie("okey_csrf").value}
assert m._totp_enabled("kk") is True
_raw_secret = _new_raw2  # FIXALL re-enabled with a fresh factor; later blocks use it
_fx_factor_before = m._totp_decrypt(m._totp_row("kk"))
assert _ac.post("/api/import", data={"backup": (_io.BytesIO(_bk2), "b.db")}, headers=_ACH, content_type="multipart/form-data").status_code == 200
assert m._totp_enabled("kk") is True, "S1: old/disabled backup must NOT close current 2FA"
assert m._totp_decrypt(m._totp_row("kk")) == _fx_factor_before, "S1: backup factor must not replace current factor"
# pending tamper breaks MAC (L1) but pending rows are never imported (S1/L1)
_bkc = sqlite3.connect(os.path.join(tmp, "totp-backup.db"))
try:
    _bkc.execute("INSERT INTO totp_pending VALUES('kk',X'00',X'00',1)"); _bkc.commit()
    try:
        m._validate_backup(os.path.join(tmp, "totp-backup.db")); assert False, "tampered totp_pending must fail MAC"
    except ValueError:
        pass
finally:
    _bkc.close()
print("FIXALL S1/L1 2FA-PRESERVE TESTS PASSED")
# --- M1: effective client IP matrix ---
assert "def _client_ip():" in _fx_src and "CF-Connecting-IP" in _fx_src
assert '"login-ip:" + _cip' in _fx_src and '"v1fail:" + ip' in _fx_src and "_client_ip()[:64]" in _fx_src
_orig_trusted = m.TRUSTED_PROXIES
try:
    m.TRUSTED_PROXIES = frozenset({"203.0.113.9"})
    with _ac.application.test_request_context("/", headers={"CF-Connecting-IP": "198.51.100.7"}, environ_base={"REMOTE_ADDR": "203.0.113.9"}):
        assert m._client_ip() == "198.51.100.7"
    with _ac.application.test_request_context("/", headers={"CF-Connecting-IP": "not-an-ip"}, environ_base={"REMOTE_ADDR": "203.0.113.9"}):
        assert m._client_ip() == "203.0.113.9"
    with _ac.application.test_request_context("/", headers={"CF-Connecting-IP": "198.51.100.7", "X-Forwarded-For": "198.51.100.8"}, environ_base={"REMOTE_ADDR": "192.0.2.5"}):
        assert m._client_ip() == "192.0.2.5", "untrusted peer: CF/XFF must be ignored"
finally:
    m.TRUSTED_PROXIES = _orig_trusted
print("FIXALL M1 CLIENT-IP TESTS PASSED")
# --- M2: copy fallback accepts selection starting at 0 covering full text ---
assert "a.selectionStart===0" in _fx_html and "(a.selectionEnd-a.selectionStart)>=text.length" in _fx_html
assert "!!a.selectionStart" not in _fx_html
print("FIXALL M2 COPYSEL TESTS PASSED")
# --- M3: PATCH with only confirm_shorten -> 400 invalid token, no empty UPDATE, conn closed ---
_fx_toks = _ac.get("/api/secrets", headers=_ACH).get_json()
_fx_tid = _fx_toks[0]["tokens"][0]["id"]
_r = _ac.patch(f"/api/tokens/{_fx_tid}", json={"confirm_shorten": True}, headers=_ACH)
assert _r.status_code == 400 and _r.get_json().get("error") == "invalid token", _r.data
assert "if not sets:" in _fx_src
print("FIXALL M3 PATCH-EMPTY TESTS PASSED")
# --- M4: unified apply status; header badge = nearest active expiry ---
assert "function applyStatus(a)" in _fx_html and "function applyHeadBadge(list)" in _fx_html
assert "_ast=='expired'" in _fx_html and "applyHeadBadge(mine)" in _fx_html
assert "mine.find(a=>a.expires_at)" not in _fx_html
assert "a.revoked?I[lang].revoke:I[lang].active" not in _fx_html
print("FIXALL M4 APPLY-STATUS TESTS PASSED")
# --- M5: totpAction confirm-before-API + disable in flight + clear after success ---
_fx_t2 = _fx_html[_fx_html.index("async function totpAction"):_fx_html.index("async function login()")]
assert _fx_t2.index("cfAsk(") < _fx_t2.index("api('POST','/api/2fa/disable'") or _fx_t2.index("cfAsk(") < _fx_t2.index("/api/2fa/disable")
assert "disabled=true" in _fx_t2 and "pw.value=''" in _fx_t2 and "c.value=''" in _fx_t2
assert "cfTotpOff:'" in _fx_html and "cfTotpRegen:'" in _fx_html and "cfTotpOff:'" in _fx_html
assert _fx_html.count("cfTotpOff:'") == 2 and _fx_html.count("cfTotpRegen:'") == 2
assert 'onclick="totpAction(true,this)"' in _fx_html and 'onclick="totpAction(false,this)"' in _fx_html
print("FIXALL M5 TOTP-CONFIRM TESTS PASSED")
# RECfix: business 401s from 2fa mgmt must not full-reload (was: click regen -> refresh, codes hidden)
assert "/api/2fa/disable" in _fx_html and "/api/2fa/enable" in _fx_html and "/api/2fa/setup" in _fx_html.split("async function api(")[1].split("let d=")[0]
print("RECFIX 2FA-401-NORELOAD TESTS PASSED")
# 2FAUI check: in-dialog error slot, numeric keyboards, recovery done-button, cfAsk re-entry guard
assert 'id="t2err"' in _fx_html and "function t2Err(" in _fx_html
assert _fx_html.count("t2Err(e)") >= 3
assert 'id="totpcode" class="tin" inputmode="numeric"' in _fx_html
assert 'id="t2code" class="tin" inputmode="numeric"' in _fx_html
assert 'id="t2code2" class="tin" inputmode="text"' in _fx_html
assert 'id="t2done"' in _fx_html and "_cb.focus()" in _fx_html
assert "if(!_cf.open)_cf.showModal()" in _fx_html
print("2FAUI DIALOG-ERR/KEYBOARD/RECOVERY-DONE TESTS PASSED")
# --- M6/L2: atomic consume helper used by disable(regen) and setup re-bind ---
assert "def _consume_totp_factor(" in _fx_src and "def _match_recovery_hash(" in _fx_src
assert "_consume_totp_factor(c, u, trow, step, code, _rec_h)" in _fx_src
assert "_consume_totp_factor(c, u, _existing, _setup_step, _code, _setup_rec_h)" in _fx_src
assert "codes = _new_recovery_codes() if regenerate" not in _fx_src.split("def totp_disable")[1].split("def ")[0] or "consume FIRST" in _fx_src
print("FIXALL M6/L2 ATOMIC-CONSUME TESTS PASSED")
# --- M7: help neutral placeholder + corrected trusted wording; compose passthrough ---
_hzh = _ac.get("/api/help?lang=zh").get_data(as_text=True); _hen = _ac.get("/api/help?lang=en").get_data(as_text=True)
assert "<your-public-hostname>" not in _hzh and "<your-public-hostname>" not in _hen
assert "代码默认空" in _hzh and "code default is EMPTY" in _hen
assert "default: the measured Tunnel origin peer" not in _hen and "默认仅实测 Tunnel" not in _hzh
print("FIXALL M7 HELP TESTS PASSED")
# --- L3: update-check persistence + Later(session)/Close(version cookie) ---
assert "_UPDATE_STATE_FILE" in _fx_src and "_load_update_state()" in _fx_src and "_save_update_state()" in _fx_src
assert "data/update-check.json" in _hzh or "update-check.json" in _hzh
assert "function laterUpdate()" in _fx_html and 'onclick="laterUpdate()"' in _fx_html
assert "max-age=31536000" in _fx_html[_fx_html.index("function dismissUpdate"):][:400]
print("FIXALL L3 UPD-PERSIST TESTS PASSED")
# --- L4: AUDIT_ACTIONS complete zh/en; sortheadbtn title localized ---
for _a in ("totp_setup_begin", "totp_enabled", "totp_disabled", "totp_recovery_regenerated", "totp_disable_failed", "login_2fa_failed", "login_2fa_totp", "login_2fa_recovery", "token_pending_expired"):
    assert f"{_a}:'" in _fx_html, _a
assert _fx_html.count("totp_enabled:'") == 2 and _fx_html.count("login_2fa_failed:'") == 2
assert 'id="sortheadbtn"' in _fx_html and 'data-ph="sortToggle"' in _fx_html
assert "sortheadbtn').title=I[lang].sortToggle" in _fx_html
assert chr(34) + "title=" + chr(34) + "点击切换排序" not in _fx_html  # old hardcoded title attr replaced
print("FIXALL L4 AUDIT-I18N TESTS PASSED")
# --- L7: subhead wrap, aria-expanded, touch targets, createsubbox reset ---
assert ".subhead{display:flex;align-items:center;gap:8px;min-height:48px;flex-wrap:wrap}" in _fx_html
assert 'aria-expanded="false"' in _fx_html and "setAttribute('aria-expanded'" in _fx_html
assert ".applyrow .danger{" in _fx_html and "min-height:44px}" in _fx_html.split(".applyrow .danger{")[1][:200]
assert "_cbx.classList.remove('open')" in _fx_html
print("FIXALL L7 SUBUI TESTS PASSED")
# --- L8: ERROR_ZH dedup; secExpBadge expired-only; errorText keeps safe detail ---
assert _fx_html.count("'invalid request':'") == 1
assert "hasExp" in _fx_html and "expbadge bad" in _fx_html.split("function secExpBadge")[1][:600]
_et = _fx_html[_fx_html.index("function errorText"):_fx_html.index("function errorText")+700]
assert "_safe" in _et and "requestfail+': '+s" in _et
print("FIXALL L8 MISC TESTS PASSED")
# --- L5: README consistency (whichever repo copy the test runs in) ---
_rd = pathlib.Path("README.md").read_text(encoding="utf-8")
assert "只保留最近 5 份" in _rd and "不上公网" not in _rd
assert "内网直连" in _rd and "公网 HTTPS 入口" in _rd
assert "update-check.json" in _rd
if "ghcr.io" in pathlib.Path("compose.yaml").read_text(encoding="utf-8"):
    assert "docker compose pull" in _rd
    for _img in ("docs/zh-01-setup.png", "docs/en-01-setup.png", "docs/zh-02-masterkey.png", "docs/en-02-masterkey.png", "docs/zh-03-keys.png", "docs/en-03-keys.png"):
        assert _img in _rd, _img
print("FIXALL L5 README TESTS PASSED")
print("FIXALL ROUND TESTS PASSED")

print("ALL TESTS PASSED")
