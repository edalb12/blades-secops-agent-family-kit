"""The hunt report: plain markdown, written by code. Every
line in it comes from a hunt's result; nothing is inferred
here."""
from collections import Counter
from datetime import datetime, timezone

from .common import short

from secops_agent_core.readers.correlate import NOT_PEOPLE, short_user

DFIR_CMD = "python ~/lab/dfir-agent/agent/triage.py"


def _shared(leads):
    """For each lead, the leads from other hunts that name the
    same file, service or address, or the same person on the
    same host. A host alone joins everything on a small
    estate, so it never joins on its own."""
    def low(xs):
        return {str(v).lower().split("\\")[-1].removesuffix(".exe")
                for v in xs if v}

    def people(xs):
        return {short_user(v) for v in xs} - NOT_PEOPLE - {""}

    out = []
    for i, a in enumerate(leads):
        hits = []
        for j, b in enumerate(leads):
            if i == j or a.hunt == b.hunt:
                continue
            why = sorted(low(a.names) & low(b.names)) + sorted(
                a.ips & b.ips)
            hs, us = low(a.hosts) & low(b.hosts), people(
                a.users) & people(b.users)
            if hs and us:
                why.append(f"{', '.join(sorted(us))} on "
                           f"{', '.join(sorted(hs))}")
            if why:
                hits.append(f"{j + 1} ({'; '.join(why)})")
        if hits:
            out.append(f"- {i + 1} touches {', '.join(hits)}")
    return out


def write(evidence, estate, notes, results, packages):
    leads = sorted((l for r in results for l in r.leads),
                   key=lambda l: (-l.score, l.first))
    c = Counter(l.confidence for l in leads)
    times = [e.time for e in estate.events if e.time not in ("", "?")]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    L = [f"# Hunt report: {evidence}", "",
         f"Run {now}. Code only: no model has read this yet.", ""]
    L += [f"- Hosts: {', '.join(f'{h} ({n})' for h, n in estate.hosts.most_common())}",
          f"- Window: {short(min(times)) if times else '?'} to "
          f"{short(max(times)) if times else '?'}",
          f"- Sources read: {', '.join(f'{k} {v}' for k, v in estate.coverage.items()) or 'none'}",
          f"- Leads: {len(leads)} ({c['high']} high, "
          f"{c['medium']} medium)", ""]
    for n in notes:
        L.append(f"- {n}")
    L += ["", "## Hypotheses run", "",
          "| Hunt | ATT&CK | Read | Leads | Low |",
          "|---|---|---|---|---|"]
    for p, r in zip(packages, results):
        L.append(f"| {p.TITLE} | {', '.join(p.ATTACK)} | {r.read} "
                 f"| {len(r.leads)} | {len(r.benign)} |")
    L += ["", "## Leads, ranked", ""]
    if not leads:
        L.append("None. Every hunt's findings are below, under "
                 "\"Checked and found benign or low\".")
    pk = {p.NAME: p for p in packages}
    for i, l in enumerate(leads, 1):
        L += [f"### {i}. [{l.confidence} {l.score}] {l.title}", "",
              f"Hunt: {pk[l.hunt].TITLE}. "
              f"{short(l.first)} to {short(l.last)}.", "", "Why:"]
        L += [f"- {w}" for w in l.reasons]
        L += ["", "Evidence:", "```"] + l.evidence[:25]
        if len(l.evidence) > 25:
            L.append(f"... {len(l.evidence) - 25} more lines")
        L += ["```", "", f"To escalate: {pk[l.hunt].ESCALATE}", "",
              f"Pivot (KQL): `{l.pivot}`", ""]
    shared = _shared(leads)
    if shared:
        L += ["## Leads that touch each other", ""]
        L += shared
        L.append("")
    L += ["## Checked and found benign or low", ""]
    for p, r in zip(packages, results):
        L += [f"### {p.TITLE}", "", f"Benign looks like: {p.BENIGN}", ""]
        L += [f"- {b}" for b in r.benign] or ["- Nothing scored low."]
        L.append("")
    L += ["## Data coverage and gaps", ""]
    for p, r in zip(packages, results):
        L += [f"### {p.TITLE}", "",
              f"Needs: {'; '.join(p.NEEDS)}.", ""]
        L += [f"- {n}" for n in r.notes] or ["- No gaps noted."]
        L.append("")
    L += ["## Hunting queries to rerun", ""]
    for p in packages:
        L += [f"### {p.TITLE}", "", f"Hypothesis: {p.HYPOTHESIS}", "",
              "KQL (Defender advanced hunting):", "```", p.KQL, "```"]
        if p.SIGMA.startswith("("):
            L += ["", f"Sigma: {p.SIGMA}", ""]
        else:
            L += ["", "Sigma:", "```yaml", p.SIGMA, "```", ""]
    L += ["## Hand-off to the DFIR agent", ""]
    hot = [l for l in leads if l.confidence in ("high", "medium")]
    if not hot:
        L.append("Nothing to hand off.")
    else:
        L += ["Investigate with:", "```",
              f"{DFIR_CMD} {evidence}", "```", "",
              "Leads to name in the case notes:"]
        for i, l in enumerate(leads, 1):
            if l in hot:
                L.append(f"- {i}. {l.title} "
                         f"({', '.join(sorted(l.hosts))}, "
                         f"{short(l.first)})")
    return "\n".join(L) + "\n", leads
