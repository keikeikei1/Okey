import os, tempfile, threading, json, time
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
r = c.get("/api/me"); assert r.get_json() == {"user": None, "role": None, "needs_setup": True}, r.data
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
r = c.get("/api/me"); assert r.get_json() == {"user": "kk", "role": "admin", "needs_setup": False}, r.data
# setup endpoint closed once an admin exists
_r2 = c.post("/api/setup", json={"username":"evil","password":"testpass123","confirm_password":"testpass123"})
assert _r2.status_code == 403 and "master_key" not in (_r2.get_json() or {})
# logout, then normal login flow
csrf0 = c.get_cookie("csrf").value
assert c.post("/api/logout", headers={"X-CSRF-Token": csrf0}).status_code == 200
assert c.post("/api/login", json={"username":"kk","password":"wrong"}).status_code == 401
r = c.post("/api/login", json={"username":"kk","password":"testpass123"}); assert r.status_code == 200, r.data
assert "master_key" not in r.get_json()  # never shown again
assert m.SESSION_TTL == 3*3600
set_cookies = r.headers.getlist("Set-Cookie")
assert len(set_cookies) == 2 and all("Max-Age=10800" in h for h in set_cookies), set_cookies
session_exp = int(c.get_cookie("session").value.rsplit(".", 3)[2])
assert abs(session_exp - (int(time.time()) + 3*3600)) <= 2, session_exp
csrf = c.get_cookie("csrf").value
H = {"X-CSRF-Token": csrf}
# flat secrets: no projects
r = c.post("/api/secrets", json={"key_name":"API_KEY","value":"sk-test-1234567890abcd",
    "allowed_domains":"httpbin.org","inject_type":"bearer"}, headers=H); assert r.status_code == 200, r.data
data = c.get("/api/secrets").get_json()
assert len(data) == 1 and data[0]["last4"] == "abcd" and "sk-test" not in json.dumps(data), data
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
# export backup: sqlite file, no plaintext secret, no master key bytes
r = c.get("/api/export"); assert r.status_code == 200 and r.data[:6] == b"SQLite", r.data[:20]
assert b"sk-test-1234567890abcd" not in r.data
assert open(os.path.join(tmp,"master.key"),"rb").read() not in r.data
assert "attachment" in r.headers.get("Content-Disposition","")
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
csrf = c.get_cookie("csrf").value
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
c0 = m.db(); c0.execute("INSERT INTO secrets(key_name,ciphertext,nonce,last4,created,updated,aad_key) VALUES('K1',?,?,?,0,0,'K1')", (ct, nonce, "7890")); c0.commit(); c0.close()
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
m.httpx.Client = _FakeClient; m._HTTP_CLIENT = None
m.socket.getaddrinfo = lambda *a, **kw: [(2,1,6,"",("93.184.216.34",443))]
try:
    r = c.post("/v1/proxy", json={"secret":"API_KEY","url":"https://api.httpbin.org/get","method":"GET"},
               headers={"Authorization":f"Bearer {tok}"})
finally:
    m.httpx.Client, m.socket.getaddrinfo = _real_client, _real_gai; m._HTTP_CLIENT = None
assert r.status_code == 200, r.data
assert "Content-Encoding" not in r.headers, dict(r.headers)
assert b"sk-test" not in r.data and b"[REDACTED]" in r.data, r.data
assert "sk-test" not in r.headers.get("X-Echo",""), dict(r.headers)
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
_old_session = c.get_cookie("session").value
r = c.post("/api/password", json={"old_password":"testpass123","new_password":"newpass456"}, headers=H)
assert r.status_code == 200 and len(r.headers.getlist("Set-Cookie")) == 2, r.data
assert c.get("/api/me").get_json()["user"] == "kk"  # not kicked out
_c2 = m.app.test_client(); _c2.set_cookie("session", _old_session)
assert _c2.get("/api/me").get_json()["user"] is None  # other/old session invalid
H = {"X-CSRF-Token": c.get_cookie("csrf").value}
r = c.post("/api/password", json={"old_password":"newpass456","new_password":"testpass123"}, headers=H)
assert r.status_code == 200, r.data
H = {"X-CSRF-Token": c.get_cookie("csrf").value}
assert 'id="pwsave"' in html and "b.disabled=true" in html
# httpx client is a reused singleton
assert m.http_client() is m.http_client(); m._HTTP_CLIENT.close(); m._HTTP_CLIENT = None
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
m.NTFY_URL, m.NTFY_TOPIC, m.NTFY_AUTH = "http://ntfy:8095", "alerts", "user:password"
m._notify_send("hello")
assert _calls and _calls[0][0] == "http://ntfy:8095/alerts", _calls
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
assert sc.get("/api/me").get_json() == {"user":"alice","role":"sub","needs_setup":False}
SH = {"X-CSRF-Token": sc.get_cookie("csrf").value}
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
# sub cannot revoke admin's token, can revoke own second token
admin_tid = [t for t in atoks if t["created_by"]=="kk"][0]["id"]
assert sc.delete(f"/api/tokens/{admin_tid}", headers=SH).status_code == 403
assert sc.get(f"/api/tokens/{admin_tid}").status_code == 403  # cannot query others' tokens
r = sc.post(f"/api/secrets/{sid}/tokens", json={}, headers=SH); sub_tok2 = r.get_json()["token"]
tid2 = [t for t in c.get("/api/secrets").get_json()[0]["tokens"] if t["created_by"]=="alice" and not t["revoked"] and t["id"]!=st[0]["id"]][0]["id"]
assert sc.delete(f"/api/tokens/{tid2}", headers=SH).status_code == 200
assert sc.get("/v1/secrets", headers={"Authorization":f"Bearer {sub_tok2}"}).status_code == 401
# rejected token never works, status shows rejected
r = sc.post(f"/api/secrets/{sid}/tokens", json={"name":"nope"}, headers=SH); sub_tok3 = r.get_json()["token"]
tid3 = [t for t in c.get("/api/secrets").get_json()[0]["tokens"] if t["status"]=="pending"][0]["id"]
assert c.post(f"/api/tokens/{tid3}/reject", headers=H).status_code == 200
assert sc.get("/v1/secrets", headers={"Authorization":f"Bearer {sub_tok3}"}).status_code == 401
assert [t for t in sc.get("/api/secrets").get_json()[0]["tokens"] if t["id"]==tid3][0]["status"] == "rejected"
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
assert "usersbtn" in html and '<dialog id="userdlg" aria-labelledby="userdlg-title">' in html and "subaccounts:'分账号'" in html
assert '<h3 id="userdlg-title" data-i="subaccounts"></h3>' in html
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
assert "NTFY_URL: ${NTFY_URL-http://<your-server-ip>:8095}" in _compose
assert "Compose 未显式设置 `NTFY_URL` 时默认使用" in _readme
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
CH = {"X-CSRF-Token": cc.get_cookie("csrf").value}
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
assert "403 domain not allowed or token bound" in c.get("/api/help").data.decode()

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
_c.execute("INSERT INTO secrets(project_id,key_name,ciphertext,nonce,last4,allowed_domains,inject_type,inject_name,created,updated,aad_scope,aad_key) VALUES(NULL,'LEGACY-2',?,?,'1234','api.example.com','bearer','Authorization',0,0,'','LEGACY-2')",(_ct,_nonce)); _c.commit(); _c.close()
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
assert "filter(t=>!t.revoked&&t.status!='rejected')" in _html3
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
_bh = {"X-CSRF-Token": _bc.get_cookie("csrf").value}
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
assert c.get("/api/me").get_json() == {"user": "kk", "role": "admin", "needs_setup": False}
assert sorted(r[0] for r in m.db().execute("SELECT username FROM users")) == _users_before
assert m.app.test_client().post("/api/login",
    json={"username": "oldadmin", "password": "testpass123"}).status_code == 401
assert m.app.test_client().post("/api/login",
    json={"username": "kk", "password": "testpass123"}).status_code == 200
assert any(x["key_name"] == "API_KEY" for x in c.get("/api/secrets").get_json())
_html4 = c.get("/").data.decode()
assert "importbtn" in _html4 and "importdlg" in _html4 and "submitImport" in _html4
assert "import:'导入备份'" in _html4 and "import:'Import backup'" in _html4 and "importwarn" in _html4
assert "当前账号、密码和登录状态保留" in _html4 and "备份里的管理员账号重新登录" not in _html4
assert "Backup accounts are not imported" in _html4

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
_CH = {"X-CSRF-Token": _cc.get_cookie("csrf").value}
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
# setup audit failure: master key still shown once, with explicit warning
_e2e6 = r"""
import os, tempfile
tmp = tempfile.mkdtemp()
os.environ["DATA_DIR"] = tmp
os.environ["MASTER_KEY_FILE"] = os.path.join(tmp, "master.key")
os.environ["UPSTREAM_PROXY"] = ""
import app as m
_real = m.audit
m.audit = lambda actor, action, detail="": action != "master_key_shown"
c = m.app.test_client()
r = c.post("/api/setup", json={"username": "kk", "password": "testpass123"})
assert r.status_code == 200 and r.get_json().get("master_key") == m.MK.hex(), r.data
assert "warning" in r.get_json(), r.data
print("SETUP-AUDIT-WARN-OK")
"""
_r = subprocess.run([sys.executable, "-c", _e2e6], capture_output=True, text=True,
                    cwd=os.path.dirname(os.path.abspath(__file__)))
assert _r.returncode == 0 and "SETUP-AUDIT-WARN-OK" in _r.stdout, (_r.stdout, _r.stderr)

# --- threads/dialog/session/import-limit/proxy-header regressions ---
_src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py")).read()
assert 'threads=int(os.environ.get("THREADS","32"))' in _src
_compose = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "compose.yaml")).read()
# ${VAR-default} (no colon): an explicitly empty UPSTREAM_PROXY turns the
# upstream proxy OFF instead of falling back to the default
assert "${UPSTREAM_PROXY-http" in _compose and "${UPSTREAM_PROXY:-" not in _compose
# dialogs live outside #mainview: opening pw/users from the log view used
# to render 0x0 inside the hidden main view (page looked frozen)
_html6 = c.get("/").data.decode()
assert _html6.index('id="logview"') < _html6.index('id="pwdlg"')
assert _html6.index('id="logview"') < _html6.index('id="userdlg"')
assert _html6.index('id="mainview"') < _html6.index('id="logview"') < _html6.index('id="keydlg"')
# deleted + recreated same-name sub-account: old cookie must stay dead
# (random initial session_version, not 0 again)
assert c.post("/api/users", json={"username": "dave", "password": "davepass123"}, headers=H).status_code == 200
_dc = m.app.test_client()
assert _dc.post("/api/login", json={"username": "dave", "password": "davepass123"}).status_code == 200
_old_cookie = _dc.get_cookie("session").value
_v1 = m.db().execute("SELECT session_version FROM users WHERE username='dave'").fetchone()[0]
assert c.delete("/api/users/dave", headers=H).status_code == 200
assert c.post("/api/users", json={"username": "dave", "password": "otherpass123"}, headers=H).status_code == 200
_v2 = m.db().execute("SELECT session_version FROM users WHERE username='dave'").fetchone()[0]
assert _v1 != _v2, (_v1, _v2)
_oc = m.app.test_client(); _oc.set_cookie("session", _old_cookie)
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
m.httpx.Client = _FakeClient2; m._HTTP_CLIENT = None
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
    m.httpx.Client, m.socket.getaddrinfo = _real_client, _real_gai; m._HTTP_CLIENT = None

# SSRF pinning, incl. UPSTREAM_PROXY mode: a hostname resolving to a
# private IP (or mixed public+private) is denied even when an upstream
# proxy is configured, and a public answer is pinned to the validated
# IP literal (proxy CONNECTs to the IP, no second DNS) with SNI/Host
# still the hostname.
_real_upstream = m.UPSTREAM_PROXY
m.UPSTREAM_PROXY = "http://127.0.0.1:7892"
m.httpx.Client = _FakeClient2; m._HTTP_CLIENT = None
try:
    for _ips in ([("192.168.1.10", 443)],
                 [("93.184.216.34", 443), ("10.0.0.5", 443)],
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
    m.httpx.Client, m.socket.getaddrinfo = _real_client, _real_gai; m._HTTP_CLIENT = None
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
             "UPDATE secrets SET last4='toolonglast4' WHERE key_name='API_KEY'",
             "UPDATE audit SET detail='tampered' WHERE id=(SELECT MAX(id) FROM audit)"):
    _p = os.path.join(tmp, "mut.db"); open(_p, "wb").write(_bak_r2)
    _mc = __import__("sqlite3").connect(_p); _mc.execute(_sql); _mc.commit(); _mc.close()
    assert _upload(open(_p, "rb").read()).status_code == 400, _sql
assert _upload(_bak_r2).status_code == 200
# AAD migration preserves a custom scope with empty aad_key
_c = m.db()
_n2 = os.urandom(12); _ct2 = m.AES.encrypt(_n2, b"custom-scope-value", b"custom\x00CUSTOM_KEY")
_c.execute("INSERT INTO secrets(project_id,key_name,ciphertext,nonce,last4,allowed_domains,inject_type,inject_name,created,updated,allow_fetch,aad_scope,aad_key) VALUES(NULL,'CUSTOM_KEY',?,?,'alue','api.example.com','bearer','Authorization',0,0,1,'custom','')", (_ct2, _n2))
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
# index on last4 must be refused (signature), and even a re-signed copy
# with that schema must be refused (unique-constraint check)
_bak_idx = c.get("/api/export").data
for _resign in (False, True):
    _p = os.path.join(tmp, "idx.db"); open(_p, "wb").write(_bak_idx)
    _mc = __import__("sqlite3").connect(_p)
    _mc.executescript("DROP INDEX idx_secrets_key_name;"
                      "CREATE INDEX idx_secrets_key_name ON secrets(last4);")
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
assert "renderSecrets();  /* show the once-only token" in _html7
assert "tokoverwrite" in _html7 and "downloadFile" in _html7
assert "location.href='/api/export'" not in _html7
assert "status!='revoked'&&newTok[x.id].status!='rejected'" in _html7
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
csrf = c.get_cookie("csrf").value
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
assert 'class="secondary" onclick="toggleTok' in _html8
assert 'onclick="approveTok(${t.id},this)"' in _html8 and 'class="danger bordered" onclick="rejectTok' in _html8
assert "logfail:'日志加载失败" in _html8 and 'class="logerror"' in _html8
assert 'onchange="toggleFetch(${x.id},this)"' in _html8 and "box.checked=!on" in _html8
assert "async function decideTok" in _html8 and "refreshfail" in _html8
assert "btns.forEach(b=>b.disabled=false)" in _html8

# --- auditfail regressions: rate_unrecord race, audit-fail rollback, export temp cleanup ---
H = {"X-CSRF-Token": c.get_cookie("csrf").value}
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
DH = {"X-CSRF-Token": _dc.get_cookie("csrf").value}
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
_bad_cookie = m.app.test_client(); _bad_cookie.set_cookie("session", _payload+"."+_sig)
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
_RH = {"X-CSRF-Token": _rc.get_cookie("csrf").value}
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
H = {"X-CSRF-Token": c.get_cookie("csrf").value}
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
print("ALL TESTS PASSED")
