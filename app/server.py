#!/usr/bin/env python3
"""S.docker — WireGuard server with a Ukrainian web UI (stdlib only)."""
import http.cookies
import json
import os
import re
import secrets
import signal
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sd_core as core  # noqa: E402
from wg_runtime import Runtime  # noqa: E402

DATA_DIR = os.environ.get("DATA_DIR", "/data")
STATE_PATH = os.path.join(DATA_DIR, "state.json")
UI_PORT = int(os.environ.get("UI_PORT", "8080"))
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

STATE = None
LOCK = threading.RLock()
SESSIONS = {}
RUNTIME = Runtime()


def load_state():
    global STATE
    if not os.path.exists(STATE_PATH):
        return None
    try:
        with open(STATE_PATH, encoding="utf-8") as f:
            data = json.load(f)
        if not isinstance(data, dict) or "server" not in data:
            raise ValueError("bad state")
        data.setdefault("clients", [])
        return data
    except Exception as e:
        print("S.docker: cannot read state: %s" % e, file=sys.stderr, flush=True)
        return None


def save_state():
    os.makedirs(DATA_DIR, exist_ok=True)
    tmp = STATE_PATH + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(STATE, f, ensure_ascii=False, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, STATE_PATH)


def apply_save():
    save_state()
    RUNTIME.apply(STATE)


def new_session(user):
    token = secrets.token_urlsafe(32)
    sess = {"user": user, "csrf": secrets.token_urlsafe(24), "expires": time.time() + 12 * 3600}
    SESSIONS[token] = sess
    return token, sess


def find_client(client_id):
    for c in STATE.get("clients", []):
        if c.get("id") == client_id:
            return c
    return None


def safe_filename(name, suffix):
    base = re.sub(r"[^A-Za-z0-9_.-]+", "_", name).strip("._-") or "sd-client"
    return base[:40] + suffix


def state_payload():
    peers = RUNTIME.peer_status()
    srv = STATE["server"] if STATE else {}
    site_lans = []
    seen = set()
    for c in STATE.get("clients", []) if STATE else []:
        if c.get("type") == "mikrotik":
            for cidr in c.get("lans", []):
                if cidr in seen:
                    continue
                seen.add(cidr)
                site_lans.append({"cidr": cidr, "owner": c.get("name", ""), "owner_id": c.get("id")})
    site_lans.sort(key=lambda x: int(core.ipaddress.ip_network(x["cidr"]).network_address))
    return {
        "server": {
            "endpoint": srv.get("endpoint"),
            "port": srv.get("port"),
            "dns": srv.get("dns"),
            "subnet": srv.get("subnet"),
            "server_ip": srv.get("server_ip"),
            "wan_iface": srv.get("wan_iface"),
            "public_key": srv.get("public_key"),
        } if srv else None,
        "clients": [core.sanitize_client(STATE, c, peers) for c in STATE.get("clients", [])] if STATE else [],
        "site_lans": site_lans,
        "runtime": RUNTIME.status(STATE),
        "defaults": {"port": 51820, "subnet": "10.20.0.0/16", "dns": "8.8.8.8", "wan_iface": "auto"},
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "S.docker"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    # --- helpers -----------------------------------------------------------
    def _cookie_token(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(raw)
        except http.cookies.CookieError:
            return None
        m = jar.get("sid")
        return m.value if m else None

    def _session(self):
        token = self._cookie_token()
        if not token:
            return None, None
        sess = SESSIONS.get(token)
        if not sess:
            return None, None
        if sess["expires"] < time.time():
            SESSIONS.pop(token, None)
            return None, None
        return token, sess

    def _require_auth(self):
        _, sess = self._session()
        if not sess:
            self._json(401, {"error": "Потрібно увійти"})
            return None
        return sess

    def _check_csrf(self, sess):
        if not secrets.compare_digest(self.headers.get("X-CSRF", ""), sess["csrf"]):
            self._json(403, {"error": "Невірний CSRF-токен"})
            return False
        return True

    def _json(self, status, obj, cookie=None, extra_headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _body_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length > 1024 * 256:
            raise ValueError("Занадто великий запит")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            raise ValueError("Некоректний JSON")
        if not isinstance(data, dict):
            raise ValueError("Очікується JSON-об'єкт")
        return data

    def _send_file(self, content, ctype, filename, download=True):
        if isinstance(content, str):
            content = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        disp = "attachment" if download else "inline"
        self.send_header("Content-Disposition", '%s; filename="%s"' % (disp, filename))
        self.end_headers()
        self.wfile.write(content)

    def _serve_static(self, path):
        mapping = {
            "/": ("index.html", "text/html; charset=utf-8"),
            "/index.html": ("index.html", "text/html; charset=utf-8"),
            "/static/app.js": ("app.js", "application/javascript; charset=utf-8"),
            "/static/style.css": ("style.css", "text/css; charset=utf-8"),
        }
        if path not in mapping:
            return False
        fname, ctype = mapping[path]
        try:
            with open(os.path.join(STATIC_DIR, fname), "rb") as f:
                data = f.read()
        except OSError:
            return False
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(data)
        return True

    # --- GET ---------------------------------------------------------------
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        if path.startswith("/api/"):
            return self._get_api(path, query)
        if self._serve_static(path):
            return
        self._json(404, {"error": "Не знайдено"})

    def _get_api(self, path, query):
        if path == "/api/status":
            token, sess = self._session()
            configured = bool(STATE and STATE.get("server"))
            out = {"configured": configured, "authenticated": bool(sess), "user": sess["user"] if sess else None}
            if sess:
                out["csrf"] = sess["csrf"]
            return self._json(200, out)

        if path == "/api/state":
            sess = self._require_auth()
            if not sess:
                return
            with LOCK:
                payload = state_payload()
            return self._json(200, payload)

        m = re.match(r"^/api/clients/([0-9a-f]+)/(config|qr\.svg|mikrotik\.rsc)$", path)
        if m:
            sess = self._require_auth()
            if not sess:
                return
            cid, kind = m.group(1), m.group(2)
            with LOCK:
                client = find_client(cid)
                if not client:
                    return self._json(404, {"error": "Клієнта не знайдено"})
                if kind in ("config", "qr.svg"):
                    conf = core.render_conf(STATE, client)
                    if client.get("type") == "device":
                        h = core.config_hash(STATE, client)
                        if client.get("config_hash") != h:
                            client["config_hash"] = h
                            save_state()
                    if kind == "config":
                        return self._send_file(conf, "text/plain; charset=utf-8",
                                               safe_filename(client["name"], "-" + client["ip"].replace(".", "-") + ".conf"))
                    svg = RUNTIME.qr_svg(conf)
                    if svg is None:
                        return self._json(500, {"error": "qrencode не встановлено в контейнері"})
                    dl = query.get("download", ["0"])[0] == "1"
                    return self._send_file(svg, "image/svg+xml",
                                           safe_filename(client["name"], "-qr.svg"), download=dl)
                # mikrotik.rsc
                if client.get("type") != "mikrotik":
                    return self._json(400, {"error": "Цей клієнт не типу MikroTik"})
                rsc = core.render_mikrotik(STATE, client)
                h = core.config_hash(STATE, client)
                if client.get("config_hash") != h:
                    client["config_hash"] = h
                    save_state()
                name = "sd-" + client["ip"].replace(".", "-") + ".rsc"
                return self._send_file(rsc, "text/plain; charset=utf-8", name)
        self._json(404, {"error": "Не знайдено"})

    # --- POST --------------------------------------------------------------
    def do_POST(self):
        global STATE
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        try:
            data = self._body_json()
        except ValueError as e:
            return self._json(400, {"error": str(e)})

        if path == "/api/setup":
            with LOCK:
                if STATE and STATE.get("server"):
                    return self._json(400, {"error": "Сервер уже налаштовано"})
                try:
                    STATE = core.make_server_config(data)
                except ValueError as e:
                    return self._json(400, {"error": str(e)})
                save_state()
                token, sess = new_session(STATE["server"]["admin_user"])
                cookie = "sid=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200" % token
                RUNTIME.apply(STATE)
                return self._json(200, {"ok": True, "csrf": sess["csrf"], "user": sess["user"]}, cookie=cookie)

        if path == "/api/login":
            if not (STATE and STATE.get("server")):
                return self._json(400, {"error": "Сервер ще не налаштовано"})
            user = str(data.get("username", ""))
            password = str(data.get("password", ""))
            ok = user == STATE["server"].get("admin_user") and core.verify_password(
                password, STATE["server"].get("password_hash", ""))
            if not ok:
                time.sleep(0.5)
                return self._json(401, {"error": "Невірний логін або пароль"})
            token, sess = new_session(user)
            cookie = "sid=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200" % token
            return self._json(200, {"ok": True, "csrf": sess["csrf"], "user": user}, cookie=cookie)

        if path == "/api/logout":
            token = self._cookie_token()
            if token:
                SESSIONS.pop(token, None)
            cookie = "sid=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
            return self._json(200, {"ok": True}, cookie=cookie)

        sess = self._require_auth()
        if not sess:
            return
        if not self._check_csrf(sess):
            return

        if path == "/api/clients":
            with LOCK:
                try:
                    client = core.create_client(STATE, data, reserved=RUNTIME.local_subnets())
                except ValueError as e:
                    return self._json(400, {"error": str(e)})
                apply_save()
                return self._json(200, {"ok": True, "client": core.sanitize_client(STATE, client)})

        m = re.match(r"^/api/clients/([0-9a-f]+)/toggle$", path)
        if m:
            with LOCK:
                client = find_client(m.group(1))
                if not client:
                    return self._json(404, {"error": "Клієнта не знайдено"})
                client["enabled"] = bool(data.get("enabled", not client.get("enabled", True)))
                apply_save()
                return self._json(200, {"ok": True})

        if path == "/api/settings":
            with LOCK:
                srv = STATE["server"]
                try:
                    endpoint = core.validate_endpoint(data.get("endpoint", srv["endpoint"]))
                    port = core.validate_port(data.get("port", srv["port"]))
                    dns = str(data.get("dns", srv["dns"])).strip()
                    core.parse_ipv4(dns, "DNS-адреса")
                    wan = core.validate_wan_iface(data.get("wan_iface", srv.get("wan_iface", "auto")))
                except ValueError as e:
                    return self._json(400, {"error": str(e)})
                srv.update({"endpoint": endpoint, "port": port, "dns": dns, "wan_iface": wan})
                apply_save()
                return self._json(200, {"ok": True})

        if path == "/api/password":
            with LOCK:
                srv = STATE["server"]
                if not core.verify_password(str(data.get("current", "")), srv["password_hash"]):
                    return self._json(400, {"error": "Поточний пароль невірний"})
                new = str(data.get("new", ""))
                if len(new) < 8:
                    return self._json(400, {"error": "Новий пароль має бути не менше 8 символів"})
                srv["password_hash"] = core.hash_password(new)
                save_state()
                return self._json(200, {"ok": True})

        self._json(404, {"error": "Не знайдено"})

    # --- PUT ---------------------------------------------------------------
    def do_PUT(self):
        parsed = urllib.parse.urlparse(self.path)
        m = re.match(r"^/api/clients/([0-9a-f]+)$", parsed.path)
        if not m:
            return self._json(404, {"error": "Не знайдено"})
        sess = self._require_auth()
        if not sess:
            return
        if not self._check_csrf(sess):
            return
        try:
            data = self._body_json()
        except ValueError as e:
            return self._json(400, {"error": str(e)})
        with LOCK:
            try:
                client = core.update_client(STATE, m.group(1), data, reserved=RUNTIME.local_subnets())
            except ValueError as e:
                return self._json(400, {"error": str(e)})
            apply_save()
            return self._json(200, {"ok": True, "client": core.sanitize_client(STATE, client)})

    # --- DELETE ------------------------------------------------------------
    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        m = re.match(r"^/api/clients/([0-9a-f]+)$", parsed.path)
        if not m:
            return self._json(404, {"error": "Не знайдено"})
        sess = self._require_auth()
        if not sess:
            return
        if not self._check_csrf(sess):
            return
        with LOCK:
            client = find_client(m.group(1))
            if not client:
                return self._json(404, {"error": "Клієнта не знайдено"})
            STATE["clients"].remove(client)
            core.prune_p2p_lans(STATE)
            apply_save()
            return self._json(200, {"ok": True})


def watchdog():
    while True:
        try:
            with LOCK:
                if STATE and STATE.get("server"):
                    RUNTIME.apply(STATE)
        except Exception as e:
            print("S.docker watchdog: %s" % e, file=sys.stderr, flush=True)
        time.sleep(10)


def main():
    global STATE
    os.makedirs(DATA_DIR, exist_ok=True)
    RUNTIME.cleanup()
    STATE = load_state()
    if STATE and STATE.get("server"):
        threading.Thread(target=watchdog, daemon=True).start()
    httpd = ThreadingHTTPServer(("0.0.0.0", UI_PORT), Handler)
    httpd.daemon_threads = True

    def stop(signum, frame):
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    print("S.docker UI on :%d, data in %s" % (UI_PORT, DATA_DIR), flush=True)
    try:
        httpd.serve_forever()
    finally:
        RUNTIME.stop()
        httpd.server_close()


if __name__ == "__main__":
    main()
