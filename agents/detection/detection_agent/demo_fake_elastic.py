"""A local stand-in for Elastic, for proving the paced replay and its
event stream with no key. It also plays the part of Elasticsearch's
security API and Kibana's rule import, for the setup script's offline
test.

  python -I -m detection_agent.demo_fake_elastic --port 9299 --record FILE"""
import argparse
import base64
import fnmatch
import json
import os
import re
import secrets
import ssl
import subprocess
import threading
import time
import urllib.parse
from pathlib import Path

from . import demo_fake_rule as fr
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TFMT = "%Y-%m-%dT%H:%M:%S.%fZ"
INDEX = re.compile(r"^/(demo-replay-[a-z0-9-]+)$")
BULK = re.compile(r"^/(demo-replay-[a-z0-9-]+)/_bulk$")
ALERTS = re.compile(r"^/\.(?:internal\.)?alerts-security\.alerts-[a-z0-9*.-]*/_search$")
REDIRECT = re.compile(r"^/app/security/alerts/redirect/([A-Za-z0-9_-]{8,128})$")


def _now():
    return datetime.now(timezone.utc).strftime(TFMT)


class _Handler(BaseHTTPRequestHandler):
    server_version = "fake-elastic"

    def log_message(self, *a):
        pass

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode("utf-8") if n else ""

    def _reply(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _record(self, rows):
        with self.server.lock:
            self.server.log.extend(rows)
            if self.server.record:
                with open(self.server.record, "a", encoding="utf-8") as f:
                    for r in rows:
                        f.write(json.dumps(r) + "\n")

    def _auth(self):
        """("basic", user) / ("apikey", key name) / (None, None)."""
        h = self.headers.get("Authorization") or ""
        scheme, _, val = h.partition(" ")
        if scheme == "Basic":
            try:
                user, _, pw = base64.b64decode(val).decode().partition(":")
            except (ValueError, UnicodeDecodeError):
                return None, None
            return ("basic", user) if self.server.users.get(user) == pw else (None, None)
        if scheme == "ApiKey":
            for name, k in self.server.api_keys.items():
                if k["encoded"] == val:
                    return "apikey", name
        return None, None

    def do_PUT(self):
        m = INDEX.match(self.path)
        self._body()
        if not m:
            return self._reply(404, {"error": "not here"})
        if m.group(1) in self.server.indexes:
            self._record([{"op": "create_refused", "index": m.group(1), "recv": _now()}])
            return self._reply(400, {"error": {
                "type": "resource_already_exists_exception",
                "reason": f"index [{m.group(1)}] already exists"}, "status": 400})
        self.server.indexes.add(m.group(1))
        self._record([{"op": "create", "index": m.group(1), "recv": _now()}])
        return self._reply(200, {"acknowledged": True, "index": m.group(1)})

    def do_DELETE(self):
        m = INDEX.match(self.path)
        if not m or m.group(1) not in self.server.indexes:
            return self._reply(404, {"error": "no such index"})
        self.server.indexes.discard(m.group(1))
        self._record([{"op": "delete", "index": m.group(1), "recv": _now()}])
        return self._reply(200, {"acknowledged": True})

    def do_GET(self):
        m = REDIRECT.match(self.path)
        if m:
            return self._page(m.group(1))
        u = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/_security/api_key":
            return self._list_keys(q)
        if u.path == "/api/detection_engine/rules":
            return self._rule(q)
        if u.path.startswith("/api/data_views/data_view/"):
            return self._get_view(u.path.rsplit("/", 1)[1])
        if self.path.startswith("/_cat/indices/demo-replay-*"):
            return self._reply(200, [{"index": i} for i in sorted(self.server.indexes)])
        return self._reply(404, {"error": "not here"})

    def do_POST(self):
        body = self._body()
        if self.path == "/_security/user/_has_privileges":
            kind, who = self._auth()
            if kind == "apikey":
                return self._reply(200, privileges(self.server.api_keys[who], json.loads(body)))
            return self._reply(200, {"has_all_requested": True, "fake": True})
        if self.path == "/_security/api_key":
            return self._create_key(body)
        if self.path.startswith("/api/detection_engine/rules/_import"):
            return self._import(body)
        if self.path == "/api/data_views/data_view":
            return self._make_view(body)
        if ALERTS.match(self.path):
            return self._alerts(body)
        m = BULK.match(self.path)
        if not m or m.group(1) not in self.server.indexes:
            return self._reply(404, {"error": "not here"})
        recv, lines = _now(), body.splitlines()
        rows, items = [], []
        stored = []
        for act, doc in zip(lines[0::2], lines[1::2]):
            a, d = json.loads(act), json.loads(doc)
            ix, did = a["create"]["_index"], fr.new_id()
            rows.append({"op": "doc", "index": ix, "recv": recv,
                         "@timestamp": d.get("@timestamp"),
                         "ingested": (d.get("event") or {}).get("ingested"),
                         "replay_original_time": (d.get("labels") or {}).get(
                             "replay_original_time")})
            items.append({"create": {"_index": ix, "_id": did, "status": 201}})
            stored.append((ix, did, d))
        with self.server.lock:
            self.server.docs.extend(stored)
        self._record(rows)
        return self._reply(200, {"errors": False, "items": items})


    def _alerts(self, body):
        try:
            with self.server.lock:
                reply = fr.search(list(self.server.alerts), json.loads(body or "{}"))
        except (fr.NotEvaluable, ValueError) as e:
            return self._reply(400, {"error": f"the fake does not read this search: {e}"})
        return self._reply(200, reply)

    def _page(self, alert_id):
        data = (f"<!doctype html><meta charset=utf-8><title>Fake Kibana</title>"
                f"<p>The fake Elastic's stand-in for Kibana. Alert {alert_id}.</p>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _create_key(self, body):
        kind, user = self._auth()
        if kind != "basic":
            return self._reply(401, {"error": "basic auth wanted"})
        d = json.loads(body)
        kid, secret = secrets.token_hex(10), "fakesecret-" + secrets.token_hex(12)
        enc = base64.b64encode(f"{kid}:{secret}".encode()).decode()
        self.server.api_keys[d["name"]] = {"id": kid, "role_descriptors": d["role_descriptors"],
                                           "by": user, "encoded": enc}
        self.server.secrets += [secret, enc]
        self.server.created.append(d["name"])
        self._record([{"op": "create_key", "name": d["name"]}])
        return self._reply(200, {"id": kid, "name": d["name"], "api_key": secret,
                                 "encoded": enc})

    def _list_keys(self, q):
        """All keys of the name, invalidated ones too, as Elasticsearch
        before 8.10 lists them (no active_only)."""
        if self._auth()[0] != "basic":
            return self._reply(401, {"error": "basic auth wanted"})
        self._record([{"op": "list_keys", "params": sorted(q)}])
        keys = [{"id": k["id"], "name": k["name"], "invalidated": True}
                for k in self.server.invalidated if k["name"] == q.get("name")]
        k = self.server.api_keys.get(q.get("name"))
        if k:
            keys.append({"id": k["id"], "name": q["name"], "invalidated": False})
        return self._reply(200, {"api_keys": keys})

    def _import(self, body):
        kind, user = self._auth()
        if kind != "basic":
            return self._reply(401, {"error": "basic auth wanted"})
        if self.headers.get("kbn-xsrf") is None:
            return self._reply(400, {"error": "kbn-xsrf wanted"})
        rules = [json.loads(x) for x in body.splitlines() if x.startswith('{"')]
        ids = [r.get("rule_id") for r in rules]
        self.server.rule_imports += 1
        errors, ok = [], 0
        for r in rules:
            rid = r.get("rule_id")
            if rid in self.server.rules:
                errors.append({"rule_id": rid, "error": {
                    "status_code": 409, "message": "rule_id already exists"}})
            else:
                self.server.rules[rid] = user
                self.server.rule_params[rid] = {
                    k: r[k] for k in ("timestamp_override",) if k in r}
                ok += 1
        self._record([{"op": "import", "rules": len(ids)}])
        return self._reply(200, {"success": not errors, "success_count": ok,
                                 "errors": errors})

    def _get_view(self, vid):
        if self._auth()[0] != "basic":
            return self._reply(401, {"error": "basic auth wanted"})
        v = self.server.data_views.get(vid)
        if v is None:
            return self._reply(404, {"error": "no such data view"})
        return self._reply(200, {"data_view": dict(v, id=vid)})

    def _make_view(self, body):
        kind, user = self._auth()
        if kind != "basic":
            return self._reply(401, {"error": "basic auth wanted"})
        if self.headers.get("kbn-xsrf") is None:
            return self._reply(400, {"error": "kbn-xsrf wanted"})
        d = json.loads(body).get("data_view") or {}
        vid = d.get("id")
        if not vid or vid in self.server.data_views:
            return self._reply(400, {"error": "a data view with this id exists"})
        self.server.data_views[vid] = {"title": d.get("title"),
                                       "timeFieldName": d.get("timeFieldName"), "by": user}
        self.server.data_view_creates += 1
        self._record([{"op": "data_view", "id": vid}])
        return self._reply(200, {"data_view": dict(self.server.data_views[vid], id=vid)})

    def _rule(self, q):
        if self._auth()[0] != "basic":
            return self._reply(401, {"error": "basic auth wanted"})
        rid = q.get("rule_id")
        if rid not in self.server.rules:
            return self._reply(404, {"error": "no such rule"})
        return self._reply(200, dict(self.server.rule_params.get(rid, {}),
                                     id="fake-" + rid[:8], rule_id=rid, enabled=True))

    def do_PATCH(self):
        body = self._body()
        if self.path != "/api/detection_engine/rules":
            return self._reply(404, {"error": "not here"})
        kind, _ = self._auth()
        if kind != "basic":
            return self._reply(401, {"error": "basic auth wanted"})
        if self.headers.get("kbn-xsrf") is None:
            return self._reply(400, {"error": "kbn-xsrf wanted"})
        d = json.loads(body)
        rid = d.pop("rule_id", None)
        if rid not in self.server.rules:
            return self._reply(404, {"error": "no such rule"})
        self.server.rule_params.setdefault(rid, {}).update(d)
        self.server.rule_patches += 1
        self._record([{"op": "rule_patch", "rule_id": rid, "fields": sorted(d)}])
        return self._reply(200, dict(self.server.rule_params[rid], rule_id=rid))


IMPLIED = {"all": {"*"}, "write": {"write", "index", "create", "create_doc", "delete",
                                   "update"},
           "manage": {"manage", "create_index", "delete_index", "view_index_metadata"}}


def _granted(have, want):
    return any(want == h or want in IMPLIED.get(h, ()) or "*" in IMPLIED.get(h, ())
               for h in have)


def privileges(key, ask):
    """_has_privileges for an API key, from its role descriptors."""
    rds = list(key["role_descriptors"].values())
    cluster = {p: any(_granted(rd.get("cluster", []), p) for rd in rds)
               for p in ask.get("cluster", [])}
    index = {}
    for item in ask.get("index", []):
        for name in item["names"]:
            index[name] = {p: any(_granted(ix["privileges"], p) for rd in rds
                                  for ix in rd.get("indices", [])
                                  if any(fnmatch.fnmatchcase(name, n) for n in ix["names"]))
                           for p in item["privileges"]}
    every = all(cluster.values()) and all(v for d in index.values() for v in d.values())
    return {"has_all_requested": every, "cluster": cluster, "index": index}


def _rule_loop(srv, interval_s):
    """The simulated rule: a run every interval, as Kibana schedules it."""
    while not srv.stop_rule.wait(interval_s):
        now = time.time()
        from datetime import datetime, timezone
        with srv.lock:
            new = []
            for r in srv.sim_rules:
                new += fr.run_rule(r, list(srv.docs), srv.seen.setdefault(r.rule_id, set()),
                                   datetime.fromtimestamp(now, timezone.utc))
            srv.alerts.extend(new)
        if new:
            srv.handler_record([{"op": "alerts", "n": len(new)}])


def serve(port=0, record=None, tls=None, users=None, rule=False, interval_s=None):
    """Start the fake on 127.0.0.1 in a thread: -> (server, url). tls:
    (certificate, key) files for https; users: {name: password}; rule: run
    the demo rule (demo/kibana-rule.ndjson) every interval_s seconds
    (default: the rule's own interval) over the replay documents."""
    srv = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    srv.record = str(record) if record else None
    srv.lock, srv.indexes, srv.log = threading.Lock(), set(), []
    srv.users, srv.api_keys, srv.secrets, srv.created = dict(users or {}), {}, [], []
    srv.rules, srv.rule_imports, srv.invalidated = {}, 0, []
    srv.data_views, srv.data_view_creates = {}, 0
    srv.rule_params, srv.rule_patches = {}, 0
    srv.docs, srv.alerts, srv.seen, srv.stop_rule = [], [], {}, threading.Event()
    srv.handler_record = lambda rows: _append(srv, rows)
    scheme = "http"
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(tls[0]), str(tls[1]))
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        scheme = "https"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    if rule:
        srv.sim_rules = fr.table_rules()
        srv.rule = srv.sim_rules[0]
        srv.interval_s = interval_s or srv.rule.interval_s
        threading.Thread(target=_rule_loop, args=(srv, srv.interval_s), daemon=True).start()
        stop = srv.shutdown

        def shutdown():
            srv.stop_rule.set()
            stop()
        srv.shutdown = shutdown
    return srv, f"{scheme}://127.0.0.1:{srv.server_address[1]}"


def _append(srv, rows):
    with srv.lock:
        srv.log.extend(rows)
        if srv.record:
            with open(srv.record, "a", encoding="utf-8") as f:
                for r in rows:
                    f.write(json.dumps(r) + "\n")


def _private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, 0o600)


def _make_key(srv, name_var):
    """One key with the setup script's own body, made inside the fake."""
    d = json.loads(fr.script_body(name_var))
    kid, secret = secrets.token_hex(10), "fakesecret-" + secrets.token_hex(12)
    enc = base64.b64encode(f"{kid}:{secret}".encode()).decode()
    srv.api_keys[d["name"]] = {"id": kid, "role_descriptors": d["role_descriptors"],
                               "by": "the fake", "encoded": enc}
    srv.secrets += [secret, enc]
    srv.created.append(d["name"])
    return enc


def start_with_keys(folder, port=0, rule=True, interval_s=None):
    """The fake over https with its own CA in FOLDER (mode 700), the two
    demo keys made as the setup script makes them, and their env files
    and the Kibana URL file there. -> (server, url, {name: path})."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    folder.chmod(0o700)
    crt, key = folder / "ca.crt", folder / "ca.key"
    if not crt.exists():
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days",
                        "30", "-subj", "/CN=127.0.0.1", "-addext",
                        "subjectAltName=IP:127.0.0.1", "-keyout", str(key), "-out", str(crt)],
                       check=True, capture_output=True)
    srv, url = serve(port, folder / "fake.jsonl", tls=(crt, key), rule=rule,
                     interval_s=interval_s)
    made = {"url": url, "ca": str(crt), "kibana_env": str(folder / "kibana.env")}
    for var, fname, label in (("KEY1_BODY", "elastic-write.env", "key1"),
                              ("KEY2_BODY", "elastic-read.env", "key2")):
        enc = _make_key(srv, var)
        _private(folder / fname, f"ELASTIC_URL={url}\nELASTIC_API_KEY={enc}\nELASTIC_CA={crt}\n")
        made[label] = str(folder / fname)
    _private(folder / "kibana.env", f"KIBANA_URL={url}\n")
    return srv, url, made


def main(argv=None):
    ap = argparse.ArgumentParser(prog="demo_fake_elastic")
    ap.add_argument("--port", type=int, default=9299)
    ap.add_argument("--record", help="plain http: the record file")
    ap.add_argument("--dir", help="https with its own CA, the two keys' files and "
                                  "kibana.env in this folder, and the simulated rule")
    ap.add_argument("--interval", type=float, default=None,
                    help="the simulated rule's interval in seconds (default: the rule's)")
    a = ap.parse_args(argv)
    if a.dir:
        srv, url, made = start_with_keys(a.dir, a.port, rule=True, interval_s=a.interval)
        print(json.dumps(dict(made, interval_s=srv.interval_s, rule_id=srv.rule.rule_id)),
              flush=True)
    else:
        if not a.record:
            ap.error("--record or --dir")
        srv, url = serve(a.port, a.record)
        print(json.dumps({"fake_elastic": url, "record": a.record}), flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        srv.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
