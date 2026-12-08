"""The query log and the result store, one per hunt."""
import hashlib
import json
import time
from pathlib import Path

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from . import guard


def canon(row):
    return json.dumps(row, sort_keys=True, default=str,
                      separators=(",", ":"))


def rows_hash(rows):
    h = hashlib.sha256()
    for r in rows:
        h.update(canon(r).encode())
        h.update(b"\n")
    return h.hexdigest()


class Store:
    def __init__(self, folder):
        self.dir = Path(folder)
        self.results = self.dir / "results"
        self.results.mkdir(parents=True, exist_ok=True)
        self.log_path = self.dir / "queries.jsonl"
        self._n = sum(1 for _ in open(self.log_path)) \
            if self.log_path.exists() else 0

    def next_id(self):
        self._n += 1
        return f"Q{self._n:03d}"

    def log(self):
        if not self.log_path.exists():
            return []
        return [json.loads(l) for l in open(self.log_path) if l.strip()]

    def entry(self, qid):
        return next((e for e in self.log() if e["id"] == qid), None)

    def count(self, kinds=None):
        return sum(1 for e in self.log()
                   if not kinds or e["kind"] in kinds)

    def save(self, qid, kind, text, window, rows, started,
             source, tag, template=None, params=None, note=None,
             truncated=False, parent=None):
        """Store rows and append the log line. rows: dicts,
        each with a row_id."""
        dur = round((time.monotonic() - started) * 1000)
        jsons = [canon(r) for r in rows]
        cols = {"row_id": [r.get("row_id") for r in rows],
                "row_json": jsons}
        scal = set()
        for r in rows:
            scal |= {k for k, v in r.items()
                     if isinstance(v, (str, int, float))
                     and k != "row_id"}
        for k in sorted(scal):
            vals = [r.get(k) for r in rows]
            kinds = {type(v) for v in vals if v is not None}
            if len(kinds) > 1:
                vals = [None if v is None else str(v) for v in vals]
            cols[k] = vals
        table = pa.table(cols) if rows else pa.table(
            {"row_id": pa.array([], pa.string()),
             "row_json": pa.array([], pa.string())})
        path = self.results / f"{qid}.parquet"
        pq.write_table(table, path)
        e = {"id": qid, "kind": kind, "source": source,
             "template": template, "params": params,
             "text": text, "window": window, "rows": len(rows),
             "truncated": truncated, "duration_ms": dur,
             "result_hash": rows_hash(rows), "tag": tag,
             "parent": parent, "note": note,
             "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        with open(self.log_path, "a") as f:
            f.write(json.dumps(e, default=str) + "\n")
        return e

    def rows(self, qid):
        path = self.results / f"{qid}.parquet"
        if not path.exists():
            return None
        con = duckdb.connect()
        got = con.execute("select row_json from read_parquet(?)",
                          [str(path)]).fetchall()
        con.close()
        return [json.loads(r[0]) for r in got]

    def row(self, qid, row_id):
        for r in self.rows(qid) or []:
            if r.get("row_id") == row_id:
                return r
        return None

    def sql(self, qid, query):
        """DuckDB over one result set: the table is `t`."""
        path = self.results / f"{qid}.parquet"
        con = duckdb.connect()
        lit = str(path).replace("'", "''")
        con.execute(f"create view t as select * from "
                    f"read_parquet('{lit}')")
        out = con.execute(query).fetchall()
        con.close()
        return out


def ref(entry, rows, sample=5, order=None):
    """What the model sees of one result: by reference."""
    stats = {"rows": len(rows)}
    if rows and "count" in rows[0]:
        cs = sorted(int(r.get("count") or 0) for r in rows)
        stats.update(events=sum(cs), min_count=cs[0],
                     median_count=cs[len(cs) // 2],
                     max_count=cs[-1],
                     rows_count_le_3=sum(1 for c in cs if c <= 3))
    pick = sorted(rows, key=order) if order else rows
    return {"query_id": entry["id"], "kind": entry["kind"],
            "template": entry.get("template"),
            "window": entry["window"], "row_count": len(rows),
            "truncated": entry.get("truncated", False),
            "stats": stats,
            "sample": [guard.fence_row(r) for r in pick[:sample]]}
