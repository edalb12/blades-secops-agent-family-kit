"""The attack path for the report: one inline SVG and the tables under it."""
import html

E = html.escape
COL, ROW, PAD, BOX_W, BOX_H = 170, 90, 30, 140, 34


def _layout(doc):
    path_hosts, seen = [], set()
    edges = {e["id"]: e for e in doc["edges"]}
    for nid in doc["seed"]["nodes"]:
        if nid not in seen:
            path_hosts.append(nid)
            seen.add(nid)
    for eid in doc["path"]:
        for end in (edges[eid]["from"], edges[eid]["to"]):
            if end not in seen:
                path_hosts.append(end)
                seen.add(end)
    rows = [path_hosts, [], [], []]
    for n in doc["nodes"]:
        if n["id"] in seen:
            continue
        rows[{"account": 1, "group": 2, "host": 3}[n["kind"]]].append(n["id"])
    pos = {}
    for r, ids in enumerate(rows):
        for c, nid in enumerate(ids):
            pos[nid] = (PAD + c * COL, PAD + r * ROW)
    width = PAD * 2 + max(1, max(len(r) for r in rows)) * COL
    return pos, width, PAD * 2 + 4 * ROW


def svg(doc):
    pos, w, h = _layout(doc)
    names = {n["id"]: n["name"] for n in doc["nodes"]}
    out = [f"<svg viewBox=\"0 0 {w} {h + 30}\" "
           f"width=\"100%\" role=\"img\" aria-label=\"Attack path\" "
           "style=\"max-width:100%;color:inherit;font:12px system-ui,sans-serif\">",
           "<defs><marker id=\"ah\" viewBox=\"0 0 10 10\" refX=\"10\" refY=\"5\" "
           "markerWidth=\"7\" markerHeight=\"7\" orient=\"auto-start-reverse\">"
           "<path d=\"M0,0 L10,5 L0,10 z\" fill=\"currentColor\"/></marker></defs>"]
    for e in doc["edges"]:
        if e["from"] not in pos or e["to"] not in pos:
            continue
        (x1, y1), (x2, y2) = pos[e["from"]], pos[e["to"]]
        x1, y1, x2, y2 = x1 + BOX_W / 2, y1 + BOX_H, x2 + BOX_W / 2, y2
        if y1 - BOX_H == y2:
            y1 = y2 = y2 + BOX_H / 2
            x1, x2 = (x1 + BOX_W / 2, x2 - BOX_W / 2) if x2 > x1 else (x1 - BOX_W / 2,
                                                                        x2 + BOX_W / 2)
        if e["state"] == "observed":
            style = "stroke=\"currentColor\" stroke-width=\"2\" marker-end=\"url(#ah)\""
            label = f"{e['id']} {e['kind']} x{e['count']} ({e['join']})"
        else:
            style = ("stroke=\"currentColor\" stroke-width=\"1\" stroke-dasharray=\"5 4\" "
                     "opacity=\"0.6\"")
            label = f"{e['id']} {e['kind']}: possible, by rights"
        out.append(f"<line x1=\"{x1:.0f}\" y1=\"{y1:.0f}\" x2=\"{x2:.0f}\" y2=\"{y2:.0f}\" "
                   f"{style}/>")
        out.append(f"<text x=\"{(x1 + x2) / 2:.0f}\" y=\"{(y1 + y2) / 2 - 4:.0f}\" "
                   f"text-anchor=\"middle\" fill=\"currentColor\" font-size=\"10\">"
                   f"{E(label)}</text>")
    for nid, (x, y) in pos.items():
        out.append(f"<rect x=\"{x}\" y=\"{y}\" width=\"{BOX_W}\" height=\"{BOX_H}\" rx=\"5\" "
                   "fill=\"none\" stroke=\"currentColor\"/>")
        out.append(f"<text x=\"{x + BOX_W / 2:.0f}\" y=\"{y + 21}\" text-anchor=\"middle\" "
                   f"fill=\"currentColor\">{E(names[nid][:22])}</text>")
    out.append(f"<text x=\"{PAD}\" y=\"{h + 18}\" fill=\"currentColor\">Solid: observed in "
               "events. Dashed: possible, by rights; never counted as found.</text></svg>")
    return "\n".join(out)


def section(doc):
    edges = {e["id"]: e for e in doc["edges"]}
    names = {n["id"]: n["name"] for n in doc["nodes"]}
    c = doc["counts"]
    rows = "".join(
        f"<tr><td><code>{E(i)}</code></td><td>{E(names[edges[i]['from']])}</td>"
        f"<td>{E(names[edges[i]['to']])}</td><td>{E(names[edges[i]['via']])}</td>"
        f"<td>{E(edges[i]['kind'])}</td><td>{E(edges[i]['first_seen'])}</td>"
        f"<td>{int(edges[i]['count'])}</td><td>{E(edges[i]['join'])}</td></tr>"
        for i in doc["path"])
    poss = "".join(
        f"<li><code>{E(i)}</code> {E(names[edges[i]['from']])} {E(edges[i]['kind'])} "
        f"{E(names[edges[i]['to']])}</li>" for i in doc["reachable"])
    nc = "".join(f"<li>{E(x['what'])} ({E(x['why'])})</li>" for x in doc["not_checked"])
    return "\n".join([
        f"<p><b>{int(c['on_path'])}</b> edges found on the path ({int(c['weak_on_path'])} "
        f"on a weak join). <b>{int(c['possible'])}</b> more are possible by rights and are "
        "not counted as found.</p>",
        f"<div class=\"wrap\">{svg(doc)}</div>",
        "<h3>Found: the path, in time order</h3>",
        "<div class=\"wrap\"><table><tr><th>Edge</th><th>From</th><th>To</th><th>Account</th>"
        "<th>Kind</th><th>First seen</th><th>Count</th><th>Join</th></tr>"
        f"{rows}</table></div>" if rows else "<p class=\"mute\">No path from the seed.</p>",
        "<h3>Possible, by rights (not found)</h3>",
        f"<ul>{poss}</ul>" if poss else "<p class=\"mute\">None.</p>",
        f"<h3>Not checked</h3><ul>{nc}</ul>",
    ])
