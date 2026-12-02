import importlib.util
import json
import os
import sqlite3
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("edge_sync", os.path.join(HERE, "..", "overlay", "edge-sync.py"))
es = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(es)


def stream(network, path, security="none"):
    key = es.NETWORK_KEYS[network]
    return json.dumps({"network": network, "security": security, key: {"path": path}})


def inbound(iid, port, st, protocol="vless", enable=1, listen="", node_id=None):
    return {"id": iid, "enable": enable, "listen": listen, "port": port, "protocol": protocol,
            "stream_settings": st, "node_id": node_id}


class Helpers(unittest.TestCase):
    def test_clean_domain(self):
        for raw, want in {"app.cloady.io": "app.cloady.io", " HTTPS://App.Cloady.io:443/sub ": "app.cloady.io",
                          "": "", "a b": "", "a;b": ""}.items():
            self.assertEqual(es.clean_domain(raw), want, raw)

    def test_norm_path(self):
        self.assertEqual(es.norm_path("abc/", []), "/abc")
        for bad in ["", "/", "/a b", "/a;b", "/a/../b", "/a//b", "/sub", "/sub/x"]:
            self.assertIsNone(es.norm_path(bad, ["/sub"]), bad)
        # a path that would shadow the panel base path is rejected
        self.assertIsNone(es.norm_path("/x", ["/x/panel"]))

    def test_norm_base_path(self):
        self.assertEqual(es.norm_base_path("/"), "/")
        self.assertEqual(es.norm_base_path("abc"), "/abc/")


class Routes(unittest.TestCase):
    def setUp(self):
        self.settings = {"webPort": "2053", "subPort": "2096", "subPath": "/sub/", "subJsonPath": "/json/",
                         "subClashPath": "/clash/", "subEnable": "true", "webBasePath": "/"}

    def test_routes_and_skips(self):
        ibs = [
            inbound(1, 20001, stream("xhttp", "/a1")),
            inbound(2, 20002, stream("ws", "/b2"), protocol="vmess"),
            inbound(3, 20003, stream("httpupgrade", "/c3"), protocol="trojan", listen="127.0.0.1"),
            inbound(4, 20004, stream("xhttp", "/d4", security="tls")),     # tls -> skipped
            inbound(5, 20005, stream("xhttp", "/sub/x")),                  # reserved path
            inbound(6, 2053, stream("xhttp", "/f6")),                      # panel port
            inbound(7, 20007, stream("xhttp", "/a1")),                     # duplicate
            inbound(8, 20008, stream("xhttp", "/h8"), enable=0),           # disabled
            inbound(9, 20009, stream("xhttp", "/i9"), node_id=3),          # remote node
            inbound(10, 20010, json.dumps({"network": "tcp", "security": "none"})),
            inbound(11, 20011, stream("xhttp", "/k11"), listen="/tmp/x.sock"),
            inbound(12, 20012, stream("xhttp", "/l12"), protocol="hysteria"),
        ]
        routes, skipped = es.build_routes(self.settings, ibs)
        self.assertEqual([(r["path"], r["upstream"]) for r in routes],
                         [("/a1", "127.0.0.1:20001"), ("/b2", "127.0.0.1:20002"), ("/c3", "127.0.0.1:20003")])
        self.assertEqual(sorted(i for i, _ in skipped), [4, 5, 6, 7, 11])

    def test_panel_base_path_protected(self):
        self.settings["webBasePath"] = "/panelx/"
        routes, skipped = es.build_routes(self.settings, [inbound(1, 20001, stream("xhttp", "/panelx/a"))])
        self.assertEqual(routes, [])
        self.assertEqual(len(skipped), 1)

    def test_render(self):
        routes, _ = es.build_routes(self.settings, [inbound(1, 20001, stream("xhttp", "/a1"))])
        conf = es.render_nginx(self.settings, routes)
        for needle in ["listen 8880 default_server;", "location = /a1 {", "location ^~ /a1/ {",
                       "proxy_pass http://127.0.0.1:20001;", "location ^~ /sub/ {", "proxy_pass http://127.0.0.1:2096;",
                       "location / {", "proxy_pass http://127.0.0.1:2053;", "proxy_buffering off;"]:
            self.assertIn(needle, conf)
        self.assertEqual(conf.count("{"), conf.count("}"))

    def test_inbound_locations_do_not_forward_ip_headers(self):
        routes, _ = es.build_routes(self.settings, [inbound(1, 20001, stream("xhttp", "/a1"))])
        conf = es.render_nginx(self.settings, routes)
        block = conf.split("location = /a1 {")[1].split("    }\n")[0]
        self.assertNotIn("X-Forwarded-For", block)
        panel = conf.split("    location / {")[1]
        self.assertIn("X-Forwarded-For", panel)

    def test_render_without_routes_still_serves_panel(self):
        conf = es.render_nginx(self.settings, [])
        self.assertIn("location / {", conf)

    def test_sub_disabled(self):
        self.settings["subEnable"] = "false"
        self.assertNotIn("^~ /sub/", es.render_nginx(self.settings, []))


class LoadState(unittest.TestCase):
    def test_reads_sqlite_and_missing_db(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(es.load_state(os.path.join(d, "none.db")), ({}, []))
            path = os.path.join(d, "x-ui.db")
            con = sqlite3.connect(path)
            con.execute("CREATE TABLE settings (id integer primary key, key text, value text)")
            con.execute("CREATE TABLE inbounds (id integer primary key, enable numeric, listen text, port integer,"
                        " protocol text, stream_settings text, node_id integer, extra text)")
            con.execute("INSERT INTO settings (key, value) VALUES ('webPort', '2053')")
            con.execute("INSERT INTO inbounds (enable, listen, port, protocol, stream_settings) VALUES (1, '', 20001, 'vless', ?)",
                        (stream("xhttp", "/a1"),))
            con.commit()
            con.close()
            settings, inbounds = es.load_state(path)
            self.assertEqual(settings["webPort"], "2053")
            routes, _ = es.build_routes(settings, inbounds)
            self.assertEqual(routes[0]["path"], "/a1")


class FakePanel(BaseHTTPRequestHandler):
    hosts = []
    posts = []

    def log_message(self, *a):
        pass

    def _send(self, obj):
        body = json.dumps({"success": True, "msg": "", "obj": obj}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer tok123":
            self.send_response(401)
            self.end_headers()
            return
        self._send(FakePanel.hosts)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        FakePanel.posts.append((self.path, json.loads(self.rfile.read(n))))
        self._send([])


class Domain(unittest.TestCase):
    def test_learn_and_resolve(self):
        with tempfile.TemporaryDirectory() as d:
            log_path = os.path.join(d, "hosts.log")
            es.HOSTS_LOG, es.DOMAIN_FILE = log_path, os.path.join(d, "edge-domain.txt")
            os.environ.pop("PUBLIC_DOMAIN", None)
            os.environ.pop("RAILWAY_PUBLIC_DOMAIN", None)
            self.assertEqual(es.resolve_domain(), "")               # nothing seen yet
            with open(log_path, "w") as fh:
                fh.write("127.0.0.1\nlocalhost\n10.0.0.5\nMy-App.Cloady.io\n")
            self.assertEqual(es.learn_domain(), "my-app.cloady.io")  # ips/localhost ignored
            self.assertEqual(es.resolve_domain(), "my-app.cloady.io")
            with open(log_path, "w") as fh:
                fh.write("other.example.com\n")
            self.assertEqual(es.resolve_domain(), "my-app.cloady.io")  # remembered, not overwritten
            os.environ["PUBLIC_DOMAIN"] = "pinned.cloady.io"
            self.assertEqual(es.resolve_domain(), "pinned.cloady.io")  # env wins
            os.environ.pop("PUBLIC_DOMAIN")

    def test_nginx_logs_panel_host(self):
        conf = es.render_nginx({"webPort": "2053"}, [])
        self.assertIn("log_format edge_host '$host';", conf)
        self.assertIn("access_log %s edge_host;" % es.HOSTS_LOG, conf)
        self.assertEqual(conf.count("{"), conf.count("}"))


class Diagnostics(unittest.TestCase):
    def test_cpu_ticks_include_self(self):
        ticks = es.read_cpu_ticks()
        self.assertIn(os.getpid(), ticks)
        self.assertIsInstance(ticks[os.getpid()][1], int)

    def test_cpu_rows_math(self):
        first = {1: ("a", 100), 2: ("b", 0)}
        second = {1: ("a", 200), 2: ("b", 50), 3: ("new", 999)}
        rows = es.cpu_rows(first, second, hz=100, window=2.0)
        self.assertEqual([(round(p), pid) for p, pid, _ in rows], [(50, 1), (25, 2)])

    def test_top_cpu_shape(self):
        self.assertLessEqual(len(es.top_cpu(window=0.2, count=3)), 3)

    def test_parse_kv_and_cgroup_snapshot(self):
        self.assertEqual(es.parse_kv("usage_usec 123\nnr_throttled 4\nbad x\n"), {"usage_usec": 123, "nr_throttled": 4})
        snap = es.cgroup_snapshot()
        self.assertIn("quota", snap)

    def test_parse_established(self):
        text = ("  sl  local_address rem_address   st\n"
                "   0: 0100007F:1F90 0100007F:D6A2 01 00000000:00000000\n"
                "   1: 0100007F:1F90 0100007F:D6A4 01 00000000:00000000\n"
                "   2: 0100007F:0805 00000000:0000 0A 00000000:00000000\n"
                "   3: 0100007F:4E21 0100007F:D6A6 06 00000000:00000000\n")
        self.assertEqual(es.parse_established(text, {0x1F90, 0x0805, 0x4E21}), {0x1F90: 2})

    def test_req_counter_and_truncate(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "req.log")
            with open(path, "w") as fh:
                fh.write("panel 200\ninbound 101\ninbound 499\nbroken\n")
            c = es.ReqCounter(path)
            kinds, statuses = c.read()
            self.assertEqual(kinds, {"panel": 1, "inbound": 2})
            self.assertEqual(statuses, {"200": 1, "101": 1, "499": 1})
            self.assertEqual(c.read(), ({}, {}))   # nothing new
            with open(path, "a") as fh:
                fh.write("sub 200\n")
            self.assertEqual(c.read()[0], {"sub": 1})

    def test_db_signature_changes(self):
        with tempfile.TemporaryDirectory() as d:
            es.DB_PATH = os.path.join(d, "x-ui.db")
            before = es.db_signature()
            with open(es.DB_PATH, "w") as fh:
                fh.write("a")
            self.assertNotEqual(es.db_signature(), before)

    def test_diag_nginx_config(self):
        routes, _ = es.build_routes({"webPort": "2053", "subPort": "2096", "subPath": "/sub/"},
                                    [inbound(1, 20001, stream("ws", "/a1"))])
        settings = {"webPort": "2053", "subPort": "2096", "subPath": "/sub/"}
        es.DIAG = False
        plain = es.render_nginx(settings, routes)
        self.assertNotIn("edge_req", plain)
        es.DIAG = True
        try:
            conf = es.render_nginx(settings, routes)
        finally:
            es.DIAG = False
        self.assertNotIn("access_log off;", conf)
        self.assertIn("access_log off;", plain)
        self.assertIn("log_format edge_req '$edge_kind $status';", conf)
        self.assertIn("set $edge_kind inbound;", conf)
        self.assertIn("set $edge_kind panel;", conf)
        self.assertIn("set $edge_kind sub;", conf)
        self.assertEqual(conf.count("{"), conf.count("}"))


class FakeCdnPanel(BaseHTTPRequestHandler):
    inbounds = []
    posts = []

    def log_message(self, *a):
        pass

    def _send(self, obj):
        body = json.dumps({"success": True, "msg": "", "obj": obj}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(list(FakeCdnPanel.inbounds))

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n))
        FakeCdnPanel.posts.append((self.path, body))
        FakeCdnPanel.inbounds.append(body)
        self._send({"id": len(FakeCdnPanel.inbounds)})


class Cdn(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        es.CDN_STATE = os.path.join(self.tmp.name, "edge-cdn.json")
        es.CDN_LINK_PATH = os.path.join(self.tmp.name, "links.txt")
        es.STATE_PATH = os.path.join(self.tmp.name, "edge-hosts.json")
        FakeCdnPanel.inbounds, FakeCdnPanel.posts = [], []
        self.srv = HTTPServer(("127.0.0.1", 0), FakeCdnPanel)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.shutdown)
        self.settings = {"webPort": str(self.srv.server_port), "webBasePath": "/", "subPort": "2096"}

    def make(self):
        api = es.HostSync()
        api.token = "tok"
        return es.CdnInbound(api, "jp-tk2.dexteryt.ir")

    def test_payload_and_links(self):
        cdn = self.make()
        cdn.run(self.settings)
        self.assertEqual(len(FakeCdnPanel.posts), 1)
        path, body = FakeCdnPanel.posts[0]
        self.assertEqual(path, "/panel/api/inbounds/add")
        self.assertEqual((body["port"], body["protocol"], body["remark"], body["listen"]),
                         (20001, "vless", "CDN-jp-tk2.dexteryt.ir", ""))
        stream = json.loads(body["streamSettings"])
        self.assertEqual((stream["network"], stream["security"]), ("ws", "none"))   # TLS is the platform's job
        self.assertEqual(stream["wsSettings"]["heartbeatPeriod"], 30)
        self.assertTrue(es.norm_path(stream["wsSettings"]["path"], []))            # routable by nginx
        settings = json.loads(body["settings"])
        self.assertEqual((settings["decryption"], settings["encryption"]), ("none", "none"))
        uid = settings["clients"][0]["id"]
        links = open(es.CDN_LINK_PATH).read()
        self.assertIn("vless://%s@jp-tk2.dexteryt.ir:443?" % uid, links)
        self.assertIn("@185.143.233.200:443?", links)
        for part in ["security=tls", "alpn=http%2F1.1", "fp=chrome", "type=ws", "sni=jp-tk2.dexteryt.ir",
                     "host=jp-tk2.dexteryt.ir"]:
            self.assertIn(part, links)
        self.assertTrue(cdn.announced)
        # the inbound is really routable: build_routes accepts it
        ib = {"id": 1, "enable": 1, "listen": "", "port": 20001, "protocol": "vless",
              "stream_settings": body["streamSettings"], "node_id": None}
        routes, skipped = es.build_routes(self.settings, [ib])
        self.assertEqual((len(routes), skipped), (1, []))

    def test_not_created_twice(self):
        self.make().run(self.settings)
        self.make().run(self.settings)       # next boot: inbound exists in the panel
        self.assertEqual(len(FakeCdnPanel.posts), 1)

    def test_deleted_inbound_is_not_recreated(self):
        self.make().run(self.settings)
        FakeCdnPanel.inbounds = []           # operator deleted it in the panel
        again = self.make()
        again.run(self.settings)
        self.assertEqual(len(FakeCdnPanel.posts), 1)
        self.assertTrue(again.announced)

    def test_port_conflict_picks_next_free(self):
        FakeCdnPanel.inbounds = [{"remark": "x", "port": 20001}, {"remark": "y", "port": 20002}]
        self.make().run(self.settings)
        self.assertEqual(FakeCdnPanel.posts[0][1]["port"], 20003)


class Hosts(unittest.TestCase):
    def test_creates_hosts_once(self):
        FakePanel.hosts, FakePanel.posts = [{"groupId": "g", "inboundIds": [2]}], []
        srv = HTTPServer(("127.0.0.1", 0), FakePanel)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as d:
            es.STATE_PATH = os.path.join(d, "edge-hosts.json")
            hs = es.HostSync()
            hs._mint_token = lambda: setattr(hs, "token", "tok123")
            settings = {"webPort": str(srv.server_port), "webBasePath": "/"}
            routes = [{"path": "/a1", "upstream": "x", "inbound_id": 1},
                      {"path": "/b2", "upstream": "y", "inbound_id": 2}]
            hs.run(settings, routes, "app.cloady.io")
            self.assertEqual(len(FakePanel.posts), 1)  # inbound 2 already had a host
            path, body = FakePanel.posts[0]
            self.assertEqual(path, "/panel/api/hosts/add")
            self.assertEqual(body["inboundIds"], [1])
            self.assertEqual((body["hosts"], body["port"], body["security"], body["sni"]),
                             (["app.cloady.io"], 443, "tls", "app.cloady.io"))
            hs.run(settings, routes, "app.cloady.io")      # nothing new
            self.assertEqual(len(FakePanel.posts), 1)
            # persisted: a fresh instance does not recreate a host the operator deleted
            FakePanel.hosts = []
            hs2 = es.HostSync()
            hs2._mint_token = lambda: setattr(hs2, "token", "tok123")
            hs2.run(settings, routes, "app.cloady.io")
            self.assertEqual(len(FakePanel.posts), 1)
        srv.shutdown()

    def test_no_domain_no_calls(self):
        hs = es.HostSync()
        hs.run({}, [{"path": "/a", "upstream": "x", "inbound_id": 1}], "")  # must not raise or call anything


if __name__ == "__main__":
    unittest.main()
