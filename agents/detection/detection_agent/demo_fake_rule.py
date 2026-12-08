r"""The fake Elastic's simulated rule, so the whole show runs
on the fake with the real watcher and the real replay."""
import fnmatch
import hashlib
import json
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .demo_replay import DEMO

RULE_NDJSON = DEMO / "kibana-rule.ndjson"
SETUP = DEMO / "operator-setup.sh"
ALERTS_INDEX = ".alerts-security.alerts-default"
TFMT = "%Y-%m-%dT%H:%M:%S.%fZ"


class NotEvaluable(ValueError):
    """A part of a query this evaluator does not evaluate."""


def _ts(s):
    return datetime.fromisoformat(str(s).replace("Z", "+00:00"))


def _iso(t):
    return t.astimezone(timezone.utc).strftime(TFMT)


def _seconds(spec):
    m = re.fullmatch(r"now-(\d+)([smhd])", spec) or re.fullmatch(r"(\d+)([smhd])", spec)
    if not m:
        raise NotEvaluable(f"a time I do not read: {spec!r}")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


_TOKEN = re.compile(r"\s*(?:(?P<re>/(?:\\.|[^/\\])*/)|(?P<op>AND|OR|NOT)(?=[\s(])|(?P<lp>\()|"
                    r"(?P<rp>\))|(?P<field>[\w.@]+):)")


def _tokens(q):
    out, i = [], 0
    while i < len(q):
        if q[i].isspace():
            i += 1
            continue
        m = _TOKEN.match(q, i)
        if not m:
            raise NotEvaluable(f"cannot evaluate the part at {q[i:i + 30]!r}")
        kind = m.lastgroup
        out.append((kind, m.group(kind)))
        i = m.end()
    return out


class _Parser:
    def __init__(self, q):
        self.t, self.i = _tokens(q), 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self, kind):
        k, v = self.peek()
        if k != kind:
            raise NotEvaluable(f"expected {kind}, found {v!r}")
        self.i += 1
        return v

    def expr(self):
        parts = [self.conj()]
        while self.peek() == ("op", "OR"):
            self.i += 1
            parts.append(self.conj())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def conj(self):
        parts = [self.term()]
        while self.peek() == ("op", "AND"):
            self.i += 1
            parts.append(self.term())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def term(self):
        k, v = self.peek()
        if (k, v) == ("op", "NOT"):
            self.i += 1
            return ("not", self.term())
        if k == "lp":
            self.i += 1
            e = self.expr()
            self.take("rp")
            return e
        if k == "field":
            self.i += 1
            return ("field", v, self.values())
        raise NotEvaluable(f"cannot evaluate the part {v!r}")

    def values(self):
        k, v = self.peek()
        if k == "re":
            self.i += 1
            return [_regex(v)]
        if k == "lp":
            self.i += 1
            out = [_regex(self.take("re"))]
            while self.peek() == ("op", "OR"):
                self.i += 1
                out.append(_regex(self.take("re")))
            self.take("rp")
            return out
        raise NotEvaluable(f"a field's value I do not read: {v!r}")


def _regex(tok):
    try:
        return re.compile(tok[1:-1], re.DOTALL)
    except re.error as e:
        raise NotEvaluable(f"a regex I cannot read: {tok!r}") from e


def compile_query(q):
    """The query's tree, or NotEvaluable naming the part."""
    p = _Parser(q)
    tree = p.expr()
    if p.i != len(p.t):
        raise NotEvaluable(f"cannot evaluate the part {p.t[p.i][1]!r}")
    return tree


def values_of(src, field):
    """The values at a dotted field in a document or a flat alert: a flat
    key first, then nested objects, lists walked."""
    if field in src:
        v = src[field]
        return v if isinstance(v, list) else [v]
    head, _, rest = field.partition(".")
    for k in sorted((k for k in src if field.startswith(k + ".")), key=len, reverse=True):
        return _walk(src[k], field[len(k) + 1:])
    return _walk(src.get(head), rest) if rest else []


def _walk(node, rest):
    if isinstance(node, list):
        return [v for n in node for v in _walk(n, rest)]
    if not rest:
        return [] if node is None else (node if isinstance(node, list) else [node])
    if not isinstance(node, dict):
        return []
    if rest in node:
        return _walk(node[rest], "")
    head, _, tail = rest.partition(".")
    return _walk(node.get(head), tail) if head in node else []


def evaluate(tree, doc):
    kind = tree[0]
    if kind == "and":
        return all(evaluate(t, doc) for t in tree[1])
    if kind == "or":
        return any(evaluate(t, doc) for t in tree[1])
    if kind == "not":
        return not evaluate(tree[1], doc)
    field, rxs = tree[1], tree[2]
    lower = field.endswith(".caseless")
    vals = values_of(doc, field[:-len(".caseless")] if lower else field)
    vals = [str(v).lower() if lower else str(v) for v in vals]
    return any(rx.fullmatch(v) for v in vals for rx in rxs)


_EQL_TOKEN = re.compile(r'\s*(?:(?P<str>"(?:[^"\\]|\\.)*")|(?P<op>==|:)|(?P<lp>\()|'
                        r'(?P<rp>\))|(?P<comma>,)|(?P<word>\??[A-Za-z_@][\w.@]*))')
_EQL_WORDS = ("and", "or", "not", "where", "in", "like", "regex", "sequence", "sample",
              "by", "with", "until", "true", "false", "null")


def _eql_tokens(q):
    out, i = [], 0
    while i < len(q):
        if q[i].isspace():
            i += 1
            continue
        m = _EQL_TOKEN.match(q, i)
        if not m:
            raise NotEvaluable(f"cannot evaluate the EQL part at {q[i:i + 30]!r}")
        out.append((m.lastgroup, m.group(m.lastgroup)))
        i = m.end()
    return out


def _wild(pattern):
    rx = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.compile(rx, re.IGNORECASE | re.DOTALL)


class _EqlParser:
    def __init__(self, q):
        self.t, self.i = _eql_tokens(q), 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self, kind, value=None):
        k, v = self.peek()
        if k != kind or (value is not None and v != value):
            raise NotEvaluable(f"expected {value or kind}, found {v!r}")
        self.i += 1
        return v

    def expr(self):
        parts = [self.conj()]
        while self.peek() == ("word", "or"):
            self.i += 1
            parts.append(self.conj())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def conj(self):
        parts = [self.atom()]
        while self.peek() == ("word", "and"):
            self.i += 1
            parts.append(self.atom())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def atom(self):
        k, v = self.peek()
        if k == "lp":
            self.i += 1
            e = self.expr()
            self.take("rp")
            return e
        if k != "word" or v.lstrip("?") in _EQL_WORDS:
            raise NotEvaluable(f"cannot evaluate the EQL part {v!r}")
        self.i += 1
        if self.peek()[0] == "lp":
            raise NotEvaluable(f"a function I do not evaluate: {v!r}")
        op = self.take("op")
        return ("cmp", v.lstrip("?"), op, self.values(op))

    def values(self, op):
        if op == ":" and self.peek()[0] == "lp":
            self.i += 1
            out = [self.string()]
            while self.peek()[0] == "comma":
                self.i += 1
                out.append(self.string())
            self.take("rp")
            return out
        return [self.string()]

    def string(self):
        return json.loads(self.take("str"))


def compile_eql(q):
    """("eql", category, tree) for the one shape above, or NotEvaluable."""
    p = _EqlParser(q)
    cat = p.take("word")
    if cat in _EQL_WORDS or cat == "any" or cat.startswith("?"):
        raise NotEvaluable(f"an EQL query I do not evaluate: {cat!r}")
    p.take("word", "where")
    tree = p.expr()
    if p.i != len(p.t):
        raise NotEvaluable(f"cannot evaluate the EQL part {p.t[p.i][1]!r}")
    return ("eql", cat, tree)


def _eql(tree, doc):
    kind = tree[0]
    if kind == "and":
        return all(_eql(t, doc) for t in tree[1])
    if kind == "or":
        return any(_eql(t, doc) for t in tree[1])
    _, field, op, wants = tree
    vals = [str(v) for v in values_of(doc, field) if v is not None]
    if op == "==":
        return any(v == w for v in vals for w in wants)
    return any(_wild(w).fullmatch(v) for v in vals for w in wants)


def evaluate_eql(compiled, doc):
    """Whether doc is of the query's category and its condition holds."""
    _, cat, tree = compiled
    return cat in [str(v) for v in values_of(doc, "event.category")] and _eql(tree, doc)


class Rule:
    def __init__(self, d):
        self.rule_id, self.name, self.index = d["rule_id"], d["name"], d["index"]
        self.severity, self.risk_score = d["severity"], d.get("risk_score")
        self.interval_s, self.lookback_s = _seconds(d["interval"]), _seconds(d["from"])
        self.max_signals = d.get("max_signals", 100)
        self.time_field = d.get("timestamp_override") or "@timestamp"
        self.uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, "fake-kibana/" + self.rule_id))
        self.language = d.get("language", "lucene")
        self.tree = (compile_eql(d["query"]) if self.language == "eql"
                     else compile_query(d["query"]))

    @classmethod
    def load(cls, path=RULE_NDJSON):
        rule = cls(json.loads(Path(path).read_text(encoding="utf-8").splitlines()[0]))
        rule.path = Path(path)
        return rule

    def matches(self, doc):
        if self.language == "eql":
            return evaluate_eql(self.tree, doc)
        return evaluate(self.tree, doc)


def table_rules():
    """One simulated rule per scenario of the demo's table, in its order,
    and the live rule, each from its own file in the demo data."""
    from .demo_replay import LIVE_RULE_NDJSON, load_scenarios
    rules = [Rule.load(DEMO / sc["rule"]["file"]) for sc in load_scenarios().values()]
    return rules + [Rule.load(LIVE_RULE_NDJSON)]


def run_rule(rule, docs, seen, now):
    """One run. docs: [(index, _id, doc)]; seen: (index, _id) already
    alerted (updated). -> new alerts, at most max_signals."""
    lo = now - timedelta(seconds=rule.lookback_s)
    out = []
    for ix, did, doc in docs:
        if (ix, did) in seen or not any(fnmatch.fnmatchcase(ix, p) for p in rule.index):
            continue
        try:
            t = _ts((values_of(doc, rule.time_field) or [doc["@timestamp"]])[0])
        except (KeyError, ValueError):
            continue
        if not (lo <= t <= now) or not rule.matches(doc):
            continue
        seen.add((ix, did))
        out.append(_alert(rule, ix, did, doc, now))
        if len(out) >= rule.max_signals:
            break
    return out


def _first(doc, field):
    v = values_of(doc, field)
    return v[0] if v else None


def _alert(rule, ix, did, doc, now):
    at = _iso(now)
    a = {"@timestamp": at, "kibana.alert.start": at,
         "kibana.alert.uuid": hashlib.sha256(f"{rule.uuid}/{ix}/{did}".encode()).hexdigest(),
         "kibana.alert.original_time": doc["@timestamp"],
         "kibana.alert.rule.rule_id": rule.rule_id, "kibana.alert.rule.uuid": rule.uuid,
         "kibana.alert.rule.name": rule.name, "kibana.alert.severity": rule.severity,
         "kibana.alert.risk_score": rule.risk_score, "kibana.alert.workflow_status": "open",
         "kibana.alert.ancestors": [{"id": did, "index": ix, "depth": 0, "type": "event"}],
         "kibana.space_ids": ["default"]}
    for f in ("host.name", "user.name", "process.executable", "process.parent.executable"):
        v = _first(doc, f)
        if v is not None:
            a[f] = v
    return a


def _time(v, now):
    return now - timedelta(seconds=_seconds(v)) if str(v).startswith("now") else _ts(v)


def _clause(c, src, now):
    (kind, arg), = c.items()
    if kind == "term":
        (f, v), = arg.items()
        v = v.get("value") if isinstance(v, dict) else v
        return v in values_of(src, f)
    if kind == "terms":
        (f, vs), = arg.items()
        return any(v in values_of(src, f) for v in vs)
    if kind == "wildcard":
        (f, v), = arg.items()
        v = v.get("value") if isinstance(v, dict) else v
        return any(fnmatch.fnmatchcase(str(x), v) for x in values_of(src, f))
    if kind == "range":
        (f, b), = arg.items()
        ts = [_ts(x) for x in values_of(src, f)]
        return any(all(_cmp(op, t, _time(lim, now)) for op, lim in b.items()
                       if op in ("gt", "gte", "lt", "lte")) for t in ts)
    raise NotEvaluable(f"a search clause I do not read: {kind}")


def _cmp(op, t, lim):
    return {"gt": t > lim, "gte": t >= lim, "lt": t < lim, "lte": t <= lim}[op]


def _includes(src, inc):
    if inc is None:
        return src
    inc = inc.get("includes") if isinstance(inc, dict) else inc
    inc = [inc] if isinstance(inc, str) else inc
    return {k: v for k, v in src.items()
            if any(k == f or k.startswith(f + ".") or fnmatch.fnmatchcase(k, f) for f in inc)}


def search(alerts, body, now=None):
    """An Elasticsearch-shaped reply for a _search over the alerts."""
    now = now or datetime.now(timezone.utc)
    q = (body.get("query") or {}).get("bool", {}).get("filter", [])
    if body.get("query") and not (body["query"].get("bool") or {}).keys() <= {"filter"}:
        raise NotEvaluable("only a bool filter query is read")
    hits = [a for a in alerts if all(_clause(c, a, now) for c in q)]
    for s in body.get("sort") or []:
        (f, o), = s.items()
        desc = (o.get("order") if isinstance(o, dict) else o) == "desc"
        hits.sort(key=lambda a, f=f: str(a.get(f, "")), reverse=desc)
    size = body.get("size", 10)
    return {"took": 1, "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "skipped": 0, "failed": 0},
            "hits": {"total": {"value": len(hits), "relation": "eq"},
                     "hits": [{"_index": ".internal" + ALERTS_INDEX + "-000001",
                               "_id": a["kibana.alert.uuid"],
                               "_source": _includes(a, body.get("_source"))}
                              for a in hits[:size]]}}


def new_id():
    return secrets.token_urlsafe(15)


def script_body(name, path=SETUP):
    """A key's request body, as the setup script holds it (one source)."""
    m = re.search(name + r"='(.*?)'", Path(path).read_text(encoding="utf-8"), re.DOTALL)
    if not m:
        raise ValueError(f"{name} not in the setup script")
    return m.group(1)
