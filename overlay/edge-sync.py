#!/usr/bin/env python3
"""edge-sync: run an unmodified 3x-ui behind a platform that exposes ONE HTTP port.

The platform (cloady, ...) terminates TLS on 443 and forwards plain HTTP to
EDGE_PORT (default 8880). This script keeps an nginx in front of 3x-ui in sync
with the panel's own database:

  * every enabled ws / xhttp / httpupgrade inbound with security "none" is routed
    by its URL path to its real local port,
  * the panel and the subscription server are routed by path as well,
  * for every routed inbound it creates a share-link Host (<PUBLIC_DOMAIN>:443,
    TLS) through the panel's own API, so copied links and subscriptions are
    correct without editing anything by hand.

Nothing in the 3x-ui source or database schema is modified. Standard library only.
"""
import hashlib
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

EDGE_PORT = int(os.environ.get("EDGE_PORT", "8880") or 8880)
EDGE_DIR = os.environ.get("EDGE_DIR", "/app/edge")
NGINX_CONF = os.path.join(EDGE_DIR, "nginx.conf")
DB_FOLDER = os.environ.get("XUI_DB_FOLDER", "/etc/x-ui")
DB_PATH = os.environ.get("EDGE_DB_PATH", os.path.join(DB_FOLDER, "x-ui.db"))
STATE_PATH = os.environ.get("EDGE_STATE_PATH", os.path.join(DB_FOLDER, "edge-hosts.json"))
XUI_BIN = os.environ.get("EDGE_XUI_BIN", "/app/x-ui")
POLL_SECONDS = float(os.environ.get("EDGE_POLL_SECONDS", "5") or 5)
FULL_REFRESH_SECONDS = 60
DOMAIN_FILE = os.environ.get("EDGE_DOMAIN_FILE", os.path.join(DB_FOLDER, "edge-domain.txt"))
HOSTS_LOG = os.environ.get("EDGE_HOSTS_LOG", "/tmp/edge-nginx/panel-hosts.log")
REQ_LOG = os.environ.get("EDGE_REQ_LOG", "/tmp/edge-nginx/req.log")
DIAG = os.environ.get("EDGE_CPU_LOG", "false").strip().lower() in ("1", "true", "yes", "on")
CDN_PORT = int(os.environ.get("EDGE_CDN_PORT", "20001") or 20001)
CDN_STATE = os.environ.get("EDGE_CDN_STATE", os.path.join(DB_FOLDER, "edge-cdn.json"))
CDN_LINK_PATH = os.environ.get("EDGE_CDN_LINK_PATH", os.path.join(DB_FOLDER, "edge-cdn-links.txt"))
CDN_EDGE_IPS = [i.strip() for i in os.environ.get("EDGE_CDN_EDGE_IPS", "185.143.233.200,185.143.234.64").split(",") if i.strip()]
HOST_REMARK = "edge-auto"
TOKEN_NAME = "edge-sync"

ROUTABLE_PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks"}
NETWORK_KEYS = {"ws": "wsSettings", "xhttp": "xhttpSettings", "httpupgrade": "httpupgradeSettings"}
SAFE_PATH = re.compile(r"^/[A-Za-z0-9._~\-/]*$")


def log(*args):
    print("[edge-sync]", *args, flush=True)


# ---------------------------------------------------------------- helpers

def clean_domain(value):
    """'https://App.Example.io:443/x' -> 'app.example.io'; '' if not a hostname."""
    s = (value or "").strip().lower()
    for prefix in ("https://", "http://"):
        if s.startswith(prefix):
            s = s[len(prefix):]
    s = re.split(r"[/?#]", s, maxsplit=1)[0]
    if s.count(":") == 1:
        s = s.split(":", 1)[0]
    s = s.strip(".")
    if not s or re.search(r"[\s\"'\\;{}$,]", s):
        return ""
    return s


def norm_path(path, reserved):
    """Canonical base path (no trailing slash) or None when unsafe/reserved."""
    p = (path or "").strip()
    if p and not p.startswith("/"):
        p = "/" + p
    if not SAFE_PATH.match(p) or "//" in p or ".." in p:
        return None
    base = p.rstrip("/")
    if not base:
        return None
    for r in reserved:
        if base == r or base.startswith(r + "/") or r.startswith(base + "/"):
            return None
    return base


def norm_base_path(value):
    """Panel web base path as '/x/' (always leading and trailing slash)."""
    p = (value or "/").strip()
    if not p.startswith("/"):
        p = "/" + p
    if not p.endswith("/"):
        p += "/"
    return p


def to_int(value, default=0):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------- panel state

def load_state(db_path=DB_PATH):
    """Read settings and inbounds from the panel's sqlite DB (read-only).

    Returns (settings: dict, inbounds: list[dict]). Missing DB -> defaults.
    """
    settings, inbounds = {}, []
    if os.environ.get("XUI_DB_TYPE", "").strip().lower() == "postgres":
        log("XUI_DB_TYPE=postgres is not supported; only panel/sub routes are served")
    elif os.path.exists(db_path):
        con = None
        try:
            con = sqlite3.connect("file:%s?mode=ro" % db_path, uri=True, timeout=5)
            for key, value in con.execute("SELECT key, value FROM settings"):
                settings[key] = value
            cols = [r[1] for r in con.execute("PRAGMA table_info(inbounds)")]
            want = [c for c in ("id", "enable", "listen", "port", "protocol", "stream_settings", "node_id") if c in cols]
            if {"id", "port", "protocol", "stream_settings"} <= set(want):
                cur = con.execute("SELECT %s FROM inbounds" % ", ".join(want))
                inbounds = [dict(zip(want, row)) for row in cur]
        except sqlite3.Error as exc:
            log("could not read panel database this cycle:", exc)
            return None
        finally:
            if con is not None:
                con.close()
    return settings, inbounds


def panel_ports(settings):
    web_port = to_int(os.environ.get("XUI_PORT"), 0) or to_int(settings.get("webPort"), 2053)
    sub_port = to_int(settings.get("subPort"), 2096)
    return web_port, sub_port


def sub_paths(settings):
    """Subscription URL prefixes served by the panel's sub server."""
    if str(settings.get("subEnable", "true")).lower() != "true":
        return []
    out = []
    for key, default in (("subPath", "/sub/"), ("subJsonPath", "/json/"), ("subClashPath", "/clash/")):
        value = settings.get(key, default)
        p = (value or "").strip()
        if p and not p.startswith("/"):
            p = "/" + p
        p = p.rstrip("/")
        if p and SAFE_PATH.match(p) and "//" not in p and ".." not in p and p not in out:
            out.append(p)
    return out


def build_routes(settings, inbounds):
    """Return (routes, skipped). routes: dicts with path/upstream/inbound_id."""
    web_port, sub_port = panel_ports(settings)
    reserved_ports = {web_port, sub_port, EDGE_PORT}
    base = norm_base_path(settings.get("webBasePath"))
    reserved_paths = list(sub_paths(settings))
    if base != "/":
        reserved_paths.append(base.rstrip("/"))

    routes, skipped, seen = [], [], set()
    for ib in sorted(inbounds, key=lambda i: to_int(i.get("id"))):
        iid = ib.get("id")
        if "enable" in ib and not ib.get("enable"):
            continue
        if ib.get("node_id"):  # lives on a remote node
            continue
        if str(ib.get("protocol", "")).lower() not in ROUTABLE_PROTOCOLS:
            continue
        stream = as_obj(ib.get("stream_settings"))
        if not stream:
            continue
        network = stream.get("network")
        if network not in NETWORK_KEYS:
            continue
        security = stream.get("security") or "none"
        if security != "none":
            skipped.append((iid, "security is %r; the platform provides TLS, use none" % security))
            continue
        net_settings = stream.get(NETWORK_KEYS[network]) or {}
        path = norm_path(net_settings.get("path") if isinstance(net_settings, dict) else "", reserved_paths)
        if path is None:
            skipped.append((iid, "path is empty, unsafe or collides with the panel/sub paths"))
            continue
        port = to_int(ib.get("port"), 0)
        if not 0 < port < 65536 or port in reserved_ports:
            skipped.append((iid, "port %s is invalid or reserved (panel, sub, edge)" % ib.get("port")))
            continue
        listen = (ib.get("listen") or "").strip()
        if listen[:1] in ("@", "/"):
            skipped.append((iid, "unix socket listen address cannot be proxied"))
            continue
        host = "127.0.0.1" if listen in ("", "0.0.0.0", "::", "::1", "127.0.0.1") else listen
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"
        if path in seen:
            skipped.append((iid, "duplicate path %s" % path))
            continue
        seen.add(path)
        routes.append({"path": path, "upstream": "%s:%d" % (host, port), "inbound_id": iid})
    return routes, skipped


# ---------------------------------------------------------------- public domain

def is_ip(host):
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def learn_domain(log_path=None):
    """Most recent usable Host header seen on panel requests, or ''.

    The platform routes by domain, so the Host of a request that reaches the app
    is the app's own public domain. Used only when PUBLIC_DOMAIN is not set.
    """
    log_path = log_path or HOSTS_LOG
    try:
        with open(log_path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - 65536))
            lines = fh.read().decode("utf-8", "ignore").splitlines()
    except OSError:
        return ""
    for line in reversed(lines):
        host = clean_domain(line)
        if host and "." in host and not is_ip(host) and host != "localhost":
            return host
    return ""


def resolve_domain():
    """PUBLIC_DOMAIN env > domain remembered from an earlier boot > learned."""
    env = clean_domain(os.environ.get("PUBLIC_DOMAIN") or os.environ.get("RAILWAY_PUBLIC_DOMAIN"))
    if env:
        return env
    try:
        with open(DOMAIN_FILE) as fh:
            saved = clean_domain(fh.read())
        if saved:
            return saved
    except OSError:
        pass
    learned = learn_domain()
    if learned:
        try:
            with open(DOMAIN_FILE, "w") as fh:
                fh.write(learned + "\n")
            log("learned public domain from the first panel request:", learned)
        except OSError as exc:
            log("could not remember the learned domain:", exc)
    return learned


# ---------------------------------------------------------------- nginx config

PROXY_IP_HEADERS = """\
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
"""

PROXY_COMMON = """\
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $edge_proto;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_buffering off;
        proxy_request_buffering off;
        client_max_body_size 0;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
"""


def location_block(match, upstream, forward_ip=True, kind="panel"):
    extra = PROXY_IP_HEADERS if forward_ip else ""
    tag = "        set $edge_kind %s;\n" % kind if DIAG else ""
    return "    location %s {\n%s        proxy_pass http://%s;\n%s%s    }\n" % (match, tag, upstream, PROXY_COMMON, extra)


def render_nginx(settings, routes):
    web_port, sub_port = panel_ports(settings)
    out = [
        "# Auto-generated by edge-sync. Do not edit.\n",
        "worker_processes 1;\n",
        "error_log /dev/stderr warn;\n",
        "pid /tmp/edge-nginx.pid;\n",
        "events { worker_connections 1024; }\n",
        "http {\n",
        "" if DIAG else "    access_log off;\n",
        "    server_tokens off;\n",
        "    client_body_temp_path /tmp/edge-nginx/body;\n",
        "    proxy_temp_path /tmp/edge-nginx/proxy;\n",
        "    fastcgi_temp_path /tmp/edge-nginx/fastcgi;\n",
        "    uwsgi_temp_path /tmp/edge-nginx/uwsgi;\n",
        "    scgi_temp_path /tmp/edge-nginx/scgi;\n",
        "    log_format edge_host '$host';\n",
    ]
    if DIAG:  # request counters for the diagnostics report (see diag_report)
        out.append("    log_format edge_req '$edge_kind $status';\n")
        out.append("    access_log %s edge_req;\n" % REQ_LOG)
    out += [
        "    map $http_upgrade $connection_upgrade { default upgrade; '' ''; }\n",
        "    map $http_x_forwarded_proto $edge_proto { default $http_x_forwarded_proto; '' https; }\n",
        "    server {\n",
        "    listen %d default_server;\n" % EDGE_PORT,
    ]
    # Inbound routes: exact base path plus everything below it (XHTTP appends
    # /<session>/<seq>). Unknown paths fall through to the panel.
    for r in sorted(routes, key=lambda x: x["path"]):
        out.append(location_block("= %s" % r["path"], r["upstream"], forward_ip=False, kind="inbound"))
        out.append(location_block("^~ %s/" % r["path"], r["upstream"], forward_ip=False, kind="inbound"))
    for p in sub_paths(settings):
        out.append(location_block("^~ %s/" % p, "127.0.0.1:%d" % sub_port, kind="sub"))
        out.append(location_block("= %s" % p, "127.0.0.1:%d" % sub_port, kind="sub"))
    panel = location_block("/", "127.0.0.1:%d" % web_port)
    logs = "        access_log %s edge_host;\n" % HOSTS_LOG
    if DIAG:
        logs += "        access_log %s edge_req;\n" % REQ_LOG
    panel = panel.replace("    location / {\n", "    location / {\n" + logs, 1)
    out.append(panel)
    out.append("    }\n}\n")
    return "".join(out)


def nginx_running():
    try:
        with open("/tmp/edge-nginx.pid") as fh:
            return os.path.exists("/proc/%s" % fh.read().strip())
    except OSError:
        return False


def apply_nginx(text, previous_hash):
    """Write+validate+reload. Returns the hash now in effect."""
    digest = hashlib.sha256(text.encode()).hexdigest()
    if digest == previous_hash:
        return previous_hash
    os.makedirs(EDGE_DIR, exist_ok=True)
    candidate = NGINX_CONF + ".new"
    with open(candidate, "w") as fh:
        fh.write(text)
    if shutil_which("nginx"):
        test = subprocess.run(["nginx", "-t", "-c", candidate], capture_output=True, text=True)
        if test.returncode != 0:
            log("nginx -t rejected the new config, keeping the old one:", test.stderr.strip())
            os.remove(candidate)
            return previous_hash
    os.replace(candidate, NGINX_CONF)
    if nginx_running():
        res = subprocess.run(["nginx", "-s", "reload", "-c", NGINX_CONF], capture_output=True, text=True)
        if res.returncode != 0:
            log("nginx reload failed:", res.stderr.strip())
            return previous_hash
        log("routes reloaded")
    return digest


def shutil_which(name):
    for d in os.environ.get("PATH", "").split(os.pathsep):
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None


# ---------------------------------------------------------------- hosts via API

class HostSync:
    """Creates one share-link Host per routed inbound through the panel API."""

    def __init__(self):
        self.token = None
        self.done = self._load_done()
        self.next_try = 0.0

    @staticmethod
    def _load_done():
        try:
            with open(STATE_PATH) as fh:
                return set(int(x) for x in json.load(fh).get("provisioned", []))
        except (OSError, ValueError, AttributeError):
            return set()

    def _save_done(self):
        try:
            with open(STATE_PATH, "w") as fh:
                json.dump({"provisioned": sorted(self.done)}, fh)
        except OSError as exc:
            log("could not persist provisioned hosts:", exc)

    def _mint_token(self):
        # Rotates only OUR token (edge-sync); other API tokens are untouched.
        res = subprocess.run(
            [XUI_BIN, "setting", "-tokenName", TOKEN_NAME, "-tokenScope", "admin", "-getApiToken"],
            capture_output=True, text=True, timeout=60)
        m = re.search(r"apiToken:\s*(\S+)", res.stdout)
        if not m:
            raise RuntimeError("could not obtain an API token from the panel CLI")
        self.token = m.group(1)

    def _request(self, base, method, path, payload=None):
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(base + path, data=data, method=method)
        req.add_header("Authorization", "Bearer " + self.token)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read().decode()
        out = json.loads(body)
        if not out.get("success", False):
            raise RuntimeError("API said: %s" % out.get("msg"))
        return out.get("obj")

    def covered_inbounds(self, base):
        covered = set()
        for item in self._request(base, "GET", "panel/api/hosts/list") or []:
            ids = item.get("inboundIds")
            if ids is None and item.get("inboundId") is not None:
                ids = [item["inboundId"]]
            covered.update(to_int(i) for i in (ids or []))
        return covered

    def run(self, settings, routes, domain):
        """Best-effort; never raises."""
        if not domain or not routes or time.time() < self.next_try:
            return
        pending = [r["inbound_id"] for r in routes if to_int(r["inbound_id"]) not in self.done]
        if not pending:
            return
        web_port, _ = panel_ports(settings)
        base = "http://127.0.0.1:%d%s" % (web_port, norm_base_path(settings.get("webBasePath")))
        try:
            if self.token is None:
                self._mint_token()
            try:
                covered = self.covered_inbounds(base)
            except urllib.error.HTTPError as exc:
                if exc.code != 401:
                    raise
                self._mint_token()
                covered = self.covered_inbounds(base)
            for iid in pending:
                if to_int(iid) in covered:
                    self.done.add(to_int(iid))  # operator already made a host
                    continue
                self._request(base, "POST", "panel/api/hosts/add", {
                    "inboundIds": [to_int(iid)],
                    "hosts": [domain],
                    "port": 443,
                    "security": "tls",
                    "sni": domain,
                    "remark": HOST_REMARK,
                    "tags": [HOST_REMARK],
                })
                self.done.add(to_int(iid))
                log("created share-link host %s:443 (tls) for inbound %s" % (domain, iid))
            self._save_done()
        except (urllib.error.URLError, OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            # Panel still starting, or an API hiccup: retry shortly.
            log("host sync will retry:", exc)
            self.next_try = time.time() + 15


# ---------------------------------------------------------------- CDN-ready inbound

def as_obj(value):
    """Panel API returns settings either as a JSON string (older) or already as an object (3.12+)."""
    if isinstance(value, dict):
        return value
    if isinstance(value, (str, bytes, bytearray)) and value:
        try:
            out = json.loads(value)
        except ValueError:
            return {}
        return out if isinstance(out, dict) else {}
    return {}


def vless_link(client_id, address, port, domain, path, name):
    """Client link for a WS inbound reached through a CDN (TLS + http/1.1 + chrome)."""
    q = urllib.parse.urlencode([
        ("path", path), ("security", "tls"), ("alpn", "http/1.1"), ("encryption", "none"), ("insecure", "0"),
        ("host", domain), ("fp", "chrome"), ("type", "ws"), ("allowInsecure", "0"), ("sni", domain)],
        quote_via=urllib.parse.quote)
    return "vless://%s@%s:%d?%s#%s" % (client_id, address, port, q, urllib.parse.quote(name))


def build_cdn_inbound(domain, port, path, client_id, sub_id):
    """VLESS + WS, security none: TLS is terminated by the platform edge, nginx routes by path."""
    client = {"id": client_id, "flow": "", "email": "cdn-" + sub_id[:6], "limitIp": 0, "totalGB": 0,
              "expiryTime": 0, "enable": True, "tgId": "", "subId": sub_id, "comment": "", "reset": 0}
    stream = {
        "network": "ws", "security": "none", "externalProxy": [],
        "wsSettings": {"acceptProxyProtocol": False, "path": path, "host": "", "headers": {}, "heartbeatPeriod": 30},
        "sockopt": {"tcpFastOpen": False, "tcpKeepAliveInterval": 15, "tcpKeepAliveIdle": 30, "tcpcongestion": "",
                    "acceptProxyProtocol": False, "mark": 0, "tproxy": "off", "tcpMptcp": False, "penetrate": False,
                    "domainStrategy": "AsIs", "tcpMaxSeg": 0, "dialerProxy": "", "tcpUserTimeout": 0, "V6Only": False,
                    "tcpWindowClamp": 0, "interface": "", "trustedXForwardedFor": [], "addressPortStrategy": "none",
                    "customSockopt": []},
    }
    return {
        "up": 0, "down": 0, "total": 0, "remark": "CDN-" + domain, "enable": True, "expiryTime": 0,
        "listen": "", "port": port, "protocol": "vless",
        "settings": json.dumps({"clients": [client], "decryption": "none", "encryption": "none", "fallbacks": []}),
        "streamSettings": json.dumps(stream),
        "sniffing": json.dumps({"enabled": False, "destOverride": ["http", "tls", "quic", "fakedns"],
                                "metadataOnly": False, "routeOnly": False}),
    }


class CdnInbound:
    """Creates ONE CDN-ready inbound through the panel API (EDGE_AUTO_INBOUND=true).

    The CDN (Arvan, ...) connects to the platform edge over TLS, the platform
    terminates TLS and forwards plain HTTP to nginx, which routes the WebSocket
    path to this inbound. Created once; later boots only print the links again.
    A removed inbound is not recreated (delete edge-cdn.json to force it).
    """

    def __init__(self, api, domain):
        self.api, self.domain = api, domain
        self.next_try = 0.0
        self.announced = False
        self.info = self._load()

    @staticmethod
    def _load():
        try:
            with open(CDN_STATE) as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def _save(self):
        try:
            with open(CDN_STATE, "w") as fh:
                json.dump(self.info, fh)
        except OSError as exc:
            log("could not persist the CDN inbound state:", exc)

    def pending(self):
        return not self.announced

    def run(self, settings):
        """Best-effort; never raises."""
        if self.announced or time.time() < self.next_try:
            return
        web_port, sub_port = panel_ports(settings)
        base = "http://127.0.0.1:%d%s" % (web_port, norm_base_path(settings.get("webBasePath")))
        api = self.api
        try:
            if api.token is None:
                api._mint_token()
            try:
                inbounds = api._request(base, "GET", "panel/api/inbounds/list") or []
            except urllib.error.HTTPError as exc:
                if exc.code != 401:
                    raise
                api._mint_token()
                inbounds = api._request(base, "GET", "panel/api/inbounds/list") or []
            self._ensure(base, inbounds, {web_port, sub_port, EDGE_PORT})
        except (urllib.error.URLError, OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
            log("cdn inbound will retry:", exc)
            self.next_try = time.time() + 15

    def _ensure(self, base, inbounds, reserved_ports):
        remark = "CDN-" + self.domain
        existing = next((ib for ib in inbounds if ib.get("remark") == remark), None)
        if existing is not None:
            settings = as_obj(existing.get("settings"))
            stream = as_obj(existing.get("streamSettings"))
            clients = settings.get("clients") or []
            self.info = {"created": True, "uuid": clients[0].get("id", "") if clients else "",
                         "path": (stream.get("wsSettings") or {}).get("path", ""), "port": to_int(existing.get("port"))}
            self._save()
            return self._announce()
        if self.info and self.info.get("created"):
            log("the CDN inbound '%s' was removed from the panel; not recreating it "
                "(delete %s to create it again)" % (remark, CDN_STATE))
            self.announced = True
            return
        used = {to_int(ib.get("port")) for ib in inbounds}
        port = CDN_PORT
        while port in used or port in reserved_ports:
            port += 1
        info = {"created": False, "uuid": (self.info or {}).get("uuid") or str(uuid.uuid4()),
                "path": (self.info or {}).get("path") or "/" + secrets.token_hex(5), "port": port}
        payload = build_cdn_inbound(self.domain, port, info["path"], info["uuid"], secrets.token_hex(8))
        self.info = info
        self._save()  # keep uuid/path stable if the call below fails half-way
        self.api._request(base, "POST", "panel/api/inbounds/add", payload)
        self.info["created"] = True
        self._save()
        log("created the CDN inbound '%s' (vless + ws, internal port %d, path %s)" % (remark, port, info["path"]))
        self._announce()

    def _announce(self):
        info = self.info
        if not info or not info.get("uuid") or not info.get("path"):
            self.announced = True
            return
        lines = ["CDN inbound '%s': ws path %s (client port 443, TLS by the platform)" % ("CDN-" + self.domain, info["path"]), ""]
        for label, addr in [("domain", self.domain)] + [("arvan edge " + ip, ip) for ip in CDN_EDGE_IPS]:
            link = vless_link(info["uuid"], addr, 443, self.domain, info["path"], "CDN-%s-%s" % (self.domain, label))
            lines.append("[%s] %s" % (label, link))
        for line in lines:
            if line:
                log(line)
        try:
            with open(CDN_LINK_PATH, "w") as fh:
                fh.write("\n".join(lines) + "\n")
            os.chmod(CDN_LINK_PATH, 0o600)
        except OSError:
            pass
        self.announced = True


# ---------------------------------------------------------------- cheap change detection

def db_signature():
    """(mtime, size) of the panel DB and its WAL; changes whenever the panel writes."""
    sig = []
    for path in (DB_PATH, DB_PATH + "-wal"):
        try:
            st = os.stat(path)
            sig.append((st.st_mtime_ns, st.st_size))
        except OSError:
            sig.append(None)
    return tuple(sig)


# ---------------------------------------------------------------- diagnostics (EDGE_CPU_LOG=true)

def read_text(path):
    try:
        with open(path) as fh:
            return fh.read()
    except OSError:
        return ""


def read_cpu_ticks():
    """{pid: (name, utime+stime ticks)} for every process, from /proc."""
    out = {}
    try:
        pids = [p for p in os.listdir("/proc") if p.isdigit()]
    except OSError:
        return out
    for pid in pids:
        try:
            raw = read_text("/proc/%s/stat" % pid)
            name = raw[raw.index("(") + 1:raw.rindex(")")]
            fields = raw[raw.rindex(")") + 2:].split()
            out[int(pid)] = (name, int(fields[11]) + int(fields[12]))
        except (ValueError, IndexError):
            continue
    return out


def cpu_rows(first, second, hz, window, count=5):
    """Top processes by CPU in percent of ONE core between two snapshots."""
    rows = []
    for pid, (name, ticks) in second.items():
        if pid in first:
            rows.append((100.0 * (ticks - first[pid][1]) / hz / window, pid, name))
    rows.sort(reverse=True)
    return rows[:count]


def top_cpu(window=5.0, count=5):
    first = read_cpu_ticks()
    time.sleep(window)
    return cpu_rows(first, read_cpu_ticks(), os.sysconf("SC_CLK_TCK"), window, count)


def rss_mb(pid):
    for line in read_text("/proc/%d/status" % pid).splitlines():
        if line.startswith("VmRSS:"):
            return to_int(line.split()[1]) // 1024
    return 0


def parse_kv(text):
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("-").isdigit():
            out[parts[0]] = int(parts[1])
    return out


def cgroup_snapshot():
    """cgroup v2 CPU/memory counters of this container (empty values on v1)."""
    cpu = parse_kv(read_text("/sys/fs/cgroup/cpu.stat"))
    quota = None
    raw = read_text("/sys/fs/cgroup/cpu.max").split()
    if len(raw) == 2 and raw[0] != "max":
        try:
            quota = int(raw[0]) / int(raw[1])
        except (ValueError, ZeroDivisionError):
            quota = None
    mem_max = read_text("/sys/fs/cgroup/memory.max").strip()
    return {
        "usage_usec": cpu.get("usage_usec"),
        "nr_throttled": cpu.get("nr_throttled", 0),
        "throttled_usec": cpu.get("throttled_usec", 0),
        "quota": quota,
        "mem_cur": to_int(read_text("/sys/fs/cgroup/memory.current").strip()),
        "mem_max": int(mem_max) if mem_max.isdigit() else 0,
    }


def parse_established(text, ports):
    """Count ESTABLISHED (state 01) sockets per local port from /proc/net/tcp[6]."""
    counts = {}
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 4 or f[3] != "01":
            continue
        try:
            port = int(f[1].rsplit(":", 1)[1], 16)
        except (ValueError, IndexError):
            continue
        if port in ports:
            counts[port] = counts.get(port, 0) + 1
    return counts


def established_by_port(ports):
    total = {}
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        for port, n in parse_established(read_text(path), ports).items():
            total[port] = total.get(port, 0) + n
    return total


class ReqCounter:
    """Counts the lines nginx appended to REQ_LOG since the last call."""

    def __init__(self, path):
        self.path, self.pos = path, 0

    def read(self):
        kinds, statuses = {}, {}
        try:
            if os.path.getsize(self.path) < self.pos:
                self.pos = 0
            with open(self.path, "rb") as fh:
                fh.seek(self.pos)
                data = fh.read()
                self.pos = fh.tell()
        except OSError:
            return kinds, statuses
        for line in data.decode("utf-8", "ignore").splitlines():
            parts = line.split()
            if len(parts) == 2:
                kinds[parts[0]] = kinds.get(parts[0], 0) + 1
                statuses[parts[1]] = statuses.get(parts[1], 0) + 1
        if self.pos > 2 * 1024 * 1024:  # keep the diagnostics log small
            try:
                with open(self.path, "r+b") as fh:
                    fh.truncate(0)
                self.pos = 0
            except OSError:
                pass
        return kinds, statuses


LAST_ROUTES = []
LAST_PORTS = {}


def diag_report(window, counter, interval):
    hz = os.sysconf("SC_CLK_TCK")
    cg1, first = cgroup_snapshot(), read_cpu_ticks()
    time.sleep(window)
    cg2, second = cgroup_snapshot(), read_cpu_ticks()

    if cg1["usage_usec"] is not None and cg2["usage_usec"] is not None:
        cores = (cg2["usage_usec"] - cg1["usage_usec"]) / 1e6 / window
        quota = cg2["quota"]
        share = " (%d%% of %.2f vCPU quota)" % (100 * cores / quota, quota) if quota else ""
        log("diag cgroup: using %.2f cores%s; throttled %d periods / %.1fs in window; memory %d/%d MB" % (
            cores, share, cg2["nr_throttled"] - cg1["nr_throttled"],
            (cg2["throttled_usec"] - cg1["throttled_usec"]) / 1e6,
            cg2["mem_cur"] // 1048576, cg2["mem_max"] // 1048576))
    else:
        log("diag cgroup: cpu.stat not available (cgroup v1?)")

    rows = cpu_rows(first, second, hz, window)
    log("diag top (percent of one core): " + ", ".join(
        "%s[%d]=%.0f%% rss=%dMB" % (name, pid, pct, rss_mb(pid)) for pct, pid, name in rows))

    ports = dict(LAST_PORTS)
    est = established_by_port(set(ports))
    if ports:
        log("diag established connections: " + ", ".join(
            "%s(%d)=%d" % (label, port, est.get(port, 0)) for port, label in sorted(ports.items())))

    kinds, statuses = counter.read()
    if kinds or statuses:
        log("diag nginx requests since last report: " + " ".join("%s=%d" % kv for kv in sorted(kinds.items()))
            + " | status " + " ".join("%s=%d" % kv for kv in sorted(statuses.items())))
    else:
        log("diag nginx requests since last report: none")


def diag_logger(interval=60, window=10):
    counter = ReqCounter(REQ_LOG)
    counter.read()  # start counting from now
    while True:
        try:
            diag_report(window, counter, interval)
        except Exception as exc:
            log("diag failed:", exc)
        time.sleep(max(1, interval - window))


# ---------------------------------------------------------------- main loop

_last_skipped = None


def trim_hosts_log(limit=1 << 20):
    try:
        if os.path.getsize(HOSTS_LOG) > limit:
            with open(HOSTS_LOG, "r+b") as fh:
                fh.truncate(0)
    except OSError:
        pass


def cycle(state_hash, hosts, domain, cdn=None):
    global _last_skipped, LAST_PORTS
    trim_hosts_log()
    state = load_state()
    if state is None:
        return state_hash
    settings, inbounds = state
    routes, skipped = build_routes(settings, inbounds)
    web_port, sub_port = panel_ports(settings)
    LAST_PORTS = {EDGE_PORT: "edge", web_port: "panel", sub_port: "sub"}
    for r in routes:
        LAST_PORTS[to_int(r["upstream"].rsplit(":", 1)[1])] = "inbound-%s" % r["inbound_id"]
    if skipped != _last_skipped:  # log only when the picture changes
        for iid, reason in skipped:
            log("inbound %s not routed: %s" % (iid, reason))
        _last_skipped = skipped
    new_hash = apply_nginx(render_nginx(settings, routes), state_hash)
    if hosts is not None:
        hosts.run(settings, routes, domain)
    if cdn is not None:
        cdn.run(settings)
    return new_hash


def main():
    if "--once" in sys.argv:
        cycle(None, None, "")
        return
    # Default: routing only, the panel is never touched. Share-link Hosts are
    # created automatically only when EDGE_AUTO_HOSTS=true.
    auto_hosts = os.environ.get("EDGE_AUTO_HOSTS", "false").strip().lower() in ("1", "true", "yes", "on")
    api = HostSync()
    hosts = api if auto_hosts else None
    cdn = None
    truthy = ("1", "true", "yes", "on")
    domain_ready = os.environ.get("EDGE_DOMAIN_READY", "off").strip().lower() in truthy
    if os.environ.get("EDGE_AUTO_INBOUND", "false").strip().lower() in truthy and not domain_ready:
        log("EDGE_DOMAIN_READY is off: CDN inbound/links are skipped. Add the domain in Railway, wait for the green check, "
            "then set EDGE_DOMAIN_READY=on and redeploy/restart")
    elif os.environ.get("EDGE_AUTO_INBOUND", "false").strip().lower() in truthy:
        cdn_domain = clean_domain(os.environ.get("EDGE_CDN_DOMAIN"))
        if cdn_domain:
            cdn = CdnInbound(api, cdn_domain)
            log("CDN inbound enabled for %s (created once, links are printed here)" % cdn_domain)
        else:
            log("EDGE_AUTO_INBOUND is on but EDGE_CDN_DOMAIN is empty; set it to your CDN domain")
    if auto_hosts and not resolve_domain():
        log("public domain unknown yet: open the panel once through its public URL (or set PUBLIC_DOMAIN)")
    log("routing only; the panel is not modified" if not auto_hosts else "routing + automatic share-link hosts")
    if DIAG:
        threading.Thread(target=diag_logger, daemon=True).start()
        log("diagnostics on: a report is logged every minute")
    state_hash, sig, last_full = None, None, 0.0
    while True:
        try:
            new_sig, now = db_signature(), time.time()
            # Re-read the DB only when the panel wrote to it (plus a safety refresh).
            cdn_pending = cdn is not None and cdn.pending()
            if auto_hosts or cdn_pending or state_hash is None or new_sig != sig or now - last_full >= FULL_REFRESH_SECONDS:
                state_hash = cycle(state_hash, hosts, resolve_domain() if auto_hosts else "", cdn)
                sig, last_full = new_sig, now
        except Exception as exc:  # keep the loop alive no matter what
            log("cycle failed:", exc)
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
