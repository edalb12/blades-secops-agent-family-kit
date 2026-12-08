#!/usr/bin/env python3
"""Word and PDF copies of a finished report. Code only: no
model is involved, so every report comes out the same way.

  python agent/export.py ~/cases/<case> [model]
"""
import datetime
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

NAVY = "1E2A4A"
INDIGO = "4F57C9"
ZEBRA = "F3F5FA"
LINE = "C9CFDD"
RISK = {"high": "F8D7DA", "critical": "F8D7DA",
        "medium": "FDEFC8", "low": "DDF3E4"}
SECTIONS = (r"scope|summary|(key )?findings|att&ck[\w \-]*"
            r"|gaps[\w &,\-]*|(recommended )?next steps"
            r"|recommendations[\w ()\-]*")
BOLD_HEAD = re.compile(
    rf"(?im)^\s*\*\*\s*((?:\d+[.)]\s*)?(?:{SECTIONS}))"
    r"\s*:?\s*\*\*\s*:?\s*$")
ANY_HEAD = re.compile(r"(?m)^(#{1,6} )(.*)$")
SEP = re.compile(r"^\s*\|?[\s:|-]+\|?\s*$")


def tidy(md):
    """Markdown the converter reads the same way every time."""
    md = md.replace("\r\n", "\n")
    md = BOLD_HEAD.sub(lambda m: f"## {m.group(1)}", md)
    md = ANY_HEAD.sub(
        lambda m: m.group(1) + m.group(2).replace("**", ""), md)
    md = re.sub(r"\A\s*(?:# [^\n]*|\*\*[^\n]*\*\*)\n", "", md,
                count=1)
    out = []
    lines = md.split("\n")
    for i, line in enumerate(lines):
        start = (line.lstrip().startswith("|")
                 and i + 1 < len(lines)
                 and SEP.match(lines[i + 1])
                 and "-" in lines[i + 1])
        if start and out and out[-1].strip():
            out.append("")
        out.append(line)
    return "\n".join(out)


def _shade(cell, colour):
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    props = cell._tc.get_or_add_tcPr()
    for old in props.findall(qn("w:shd")):
        props.remove(old)
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), colour)
    props.append(shd)


def _borders(table):
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    props = table._tbl.tblPr
    for old in props.findall(qn("w:tblBorders")):
        props.remove(old)
    box = OxmlElement("w:tblBorders")
    for side in ("top", "left", "bottom", "right",
                 "insideH", "insideV"):
        e = OxmlElement(f"w:{side}")
        e.set(qn("w:val"), "single")
        e.set(qn("w:sz"), "4")
        e.set(qn("w:color"), LINE)
        box.append(e)
    props.append(box)


def _flag(row, name):
    from docx.oxml import OxmlElement
    props = row._tr.get_or_add_trPr()
    e = OxmlElement(f"w:{name}")
    props.append(e)


def _field(par, code):
    """A page number or page count."""
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    for kind, text in (("begin", None), (None, code),
                       ("end", None)):
        run = par.add_run()
        if kind:
            e = OxmlElement("w:fldChar")
            e.set(qn("w:fldCharType"), kind)
        else:
            e = OxmlElement("w:instrText")
            e.text = text
        run._r.append(e)
    return par


def _widths(table, total):
    """Column widths by content, so a time column stays narrow
    and a description gets the room."""
    from docx.oxml.ns import qn
    from docx.shared import Emu
    cols = len(table.columns)
    weight = [0.0] * cols
    for row in table.rows:
        for i, cell in enumerate(row.cells[:cols]):
            text = cell.text
            word = max(map(len, text.split()), default=1)
            weight[i] = max(weight[i],
                            min(len(text) ** 0.6, 30),
                            min(word, 26) * 0.7)
    weight = [max(w, 1.5) for w in weight]
    size = [int(total * w / sum(weight)) for w in weight]
    table.autofit = False
    grid = table._tbl.tblGrid.findall(qn("w:gridCol"))
    for i, g in enumerate(grid[:cols]):
        g.set(qn("w:w"), str(size[i] // 635))
    for row in table.rows:
        for i, cell in enumerate(row.cells[:cols]):
            cell.width = Emu(size[i])


def _table(table, total):
    from docx.shared import Pt, RGBColor
    _borders(table)
    _widths(table, total)
    for r, row in enumerate(table.rows):
        _flag(row, "cantSplit")
        if r == 0:
            _flag(row, "tblHeader")
        for cell in row.cells:
            word = cell.text.strip().lower()
            if r == 0:
                _shade(cell, NAVY)
            elif word in RISK:
                _shade(cell, RISK[word])
            elif r % 2 == 0:
                _shade(cell, ZEBRA)
            for par in cell.paragraphs:
                par.paragraph_format.space_before = Pt(2)
                par.paragraph_format.space_after = Pt(2)
                for run in par.runs:
                    run.font.size = Pt(8.5)
                    if r == 0:
                        run.font.bold = True
                        run.font.color.rgb = RGBColor.from_string(
                            "FFFFFF")


def _styles(doc):
    from docx.oxml.ns import qn
    from docx.shared import Pt, RGBColor
    base = doc.styles["Normal"]
    base.font.name = "Calibri"
    base.font.size = Pt(10.5)
    for name, size, colour, before in (
            ("Heading 1", 17, NAVY, 18),
            ("Heading 2", 15, NAVY, 18),
            ("Heading 3", 12, INDIGO, 12)):
        if name in doc.styles:
            st = doc.styles[name]
            st.font.name = "Calibri"
            st.font.size = Pt(size)
            st.font.bold = True
            st.font.italic = False
            st.font.color.rgb = RGBColor.from_string(colour)
            for c in st.element.iter(qn("w:color")):
                for key in list(c.attrib):
                    if "theme" in key:
                        del c.attrib[key]
            st.paragraph_format.space_before = Pt(before)
            st.paragraph_format.space_after = Pt(6)
            st.paragraph_format.keep_with_next = True
    for name in ("Body Text", "First Paragraph", "Compact"):
        if name in doc.styles:
            doc.styles[name].font.name = "Calibri"
    if "Verbatim Char" in doc.styles:
        st = doc.styles["Verbatim Char"]
        st.font.name = "Consolas"
        st.font.size = Pt(9)


def _cover(doc, meta):
    """A title page, put in front of the report's first line."""
    from docx.enum.text import WD_BREAK
    from docx.shared import Pt, RGBColor
    first = doc.paragraphs[0] if doc.paragraphs else (
        doc.add_paragraph())

    def line(text, size, colour=NAVY, bold=False, after=4):
        par = first.insert_paragraph_before()
        par.paragraph_format.space_after = Pt(after)
        run = par.add_run(text)
        run.font.size = Pt(size)
        run.font.bold = bold
        run.font.color.rgb = RGBColor.from_string(colour)
        return par

    band = doc.add_table(rows=1, cols=1)
    cell = band.cell(0, 0)
    _shade(cell, NAVY)
    top = cell.paragraphs[0]
    top.paragraph_format.space_before = Pt(30)
    top.paragraph_format.space_after = Pt(6)
    run = top.add_run("DFIR TRIAGE REPORT")
    run.font.size = Pt(12)
    run.font.bold = True
    run.font.color.rgb = RGBColor.from_string("AEB4FF")
    name = cell.add_paragraph()
    name.paragraph_format.space_after = Pt(30)
    run = name.add_run(meta["case"])
    run.font.size = Pt(28)
    run.font.bold = True
    run.font.color.rgb = RGBColor.from_string("FFFFFF")
    first._p.addprevious(band._tbl)
    line("", 10, after=14)
    line("AI-generated draft. Verify every finding against "
         "the evidence before relying on it.",
         12, "A61B1B", True, 18)
    for key in ("Evidence", "Generated", "Model",
                "Agent version"):
        if meta.get(key):
            par = first.insert_paragraph_before()
            par.paragraph_format.space_after = Pt(3)
            a = par.add_run(f"{key}:  ")
            a.font.bold = True
            a.font.size = Pt(10.5)
            b = par.add_run(str(meta[key]))
            b.font.size = Pt(10.5)
    brk = first.insert_paragraph_before()
    brk.add_run().add_break(WD_BREAK.PAGE)


def _page(doc, case):
    """A4 landscape: these reports are mostly wide tables."""
    from docx.enum.section import WD_ORIENT
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.shared import Cm, Pt, RGBColor
    sec = doc.sections[0]
    sec.orientation = WD_ORIENT.LANDSCAPE
    sec.page_width, sec.page_height = Cm(29.7), Cm(21.0)
    sec.left_margin = sec.right_margin = Cm(1.8)
    sec.top_margin, sec.bottom_margin = Cm(1.8), Cm(1.6)
    sec.different_first_page_header_footer = True
    head = sec.header.paragraphs[0]
    run = head.add_run(f"{case}  |  AI-generated draft: verify "
                       "before relying on it")
    run.font.size = Pt(8)
    run.font.color.rgb = RGBColor.from_string("667085")
    foot = sec.footer.paragraphs[0]
    foot.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    foot.add_run("Page ")
    _field(foot, "PAGE")
    foot.add_run(" of ")
    _field(foot, "NUMPAGES")
    for run in foot.runs:
        run.font.size = Pt(8)
    return sec.page_width - sec.left_margin - sec.right_margin


def build_docx(md, out, meta):
    """Write the Word copy from report text."""
    from docx import Document
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "r.md"
        src.write_text(tidy(md))
        subprocess.run(
            ["pandoc", "-f", "gfm", str(src), "-o", str(out)],
            check=True, capture_output=True, timeout=120)
    doc = Document(str(out))
    _styles(doc)
    width = _page(doc, meta["case"])
    for table in doc.tables:
        _table(table, width)
    _cover(doc, meta)
    doc.save(str(out))


def build_pdf(docx, outdir):
    """Word to PDF. Each call gets its own LibreOffice profile,
    or runs side by side would fail on the shared one."""
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(
            ["soffice", f"-env:UserInstallation=file://{tmp}",
             "--headless", "--convert-to", "pdf", "--outdir",
             str(outdir), str(docx)],
            check=True, capture_output=True, timeout=180)
    return Path(outdir) / (Path(docx).stem + ".pdf")


def _version():
    try:
        return subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=Path(__file__).parent, capture_output=True,
            text=True, timeout=10).stdout.strip()
    except Exception:
        return ""


def home_tilde(text):
    """text with this host's home folder written as ~ (the sweep covers everything a run writes, and
    the core's guard refuses this host's home in a request). Not
    inside a longer path (/srv/home/<login>) or name: as the core's
    guard reads it."""
    home = re.escape(str(Path.home()).rstrip("/"))
    return re.sub(rf"(?<![\w.-]){home}(?![\w.-])", "~", str(text or ""))


def export(case_dir, evidence="", model=""):
    """Word and PDF beside report.md. Returns what went wrong
    as text, or "" if all of it worked. Never raises."""
    case_dir = Path(case_dir)
    if os.environ.get("DFIR_EXPORT") == "0":
        return ""
    problems = []
    docx = case_dir / "report.docx"
    try:
        if not shutil.which("pandoc"):
            raise RuntimeError("pandoc not installed")
        now = datetime.datetime.now(datetime.timezone.utc)
        build_docx((case_dir / "report.md").read_text(), docx, {
            "case": case_dir.name,
            "Evidence": home_tilde(evidence),
            "Generated": now.strftime("%Y-%m-%d %H:%M UTC"),
            "Model": model,
            "Agent version": _version()})
    except Exception as e:
        return f"Word copy not made: {e}"
    try:
        if not shutil.which("soffice"):
            raise RuntimeError("LibreOffice not installed")
        build_pdf(docx, case_dir)
    except Exception as e:
        problems.append(f"PDF copy not made: {e}")
    return "; ".join(problems)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    trouble = export(sys.argv[1], model=" ".join(sys.argv[2:]))
    print(trouble or f"Saved report.docx and report.pdf in "
                     f"{sys.argv[1]}")
