#!/usr/bin/env python3
"""Merge docs/netreport/M1..M6 (+ README evidence checklist) into BaoCaoKyThuatMang.pdf with reportlab.

    python tools/build_netreport_pdf.py [--out BaoCaoKyThuatMang.pdf] [--title "..."]

A small hand-written Markdown subset converter: headings, paragraphs, bullet/numbered lists, tables, fenced code, images, block quotes.
Every `TO BE FILLED` is highlighted yellow so unfinished spots are impossible to miss.  Needs only `reportlab` (pip install reportlab);
for Unicode text it uses DejaVu Sans if found (Linux, or the copy shipped with matplotlib), else Arial/Segoe UI on Windows,
else the built-in Helvetica (non-ASCII characters then degrade).
"""
from __future__ import annotations

import argparse
import datetime
import html
import re
import sys
import textwrap
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (BaseDocTemplate, Frame, Image, KeepTogether, PageBreak, PageTemplate, Paragraph, Preformatted,
                                Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

ROOT = Path(__file__).resolve().parents[1]
NET = ROOT / "docs" / "netreport"
SECTIONS = ["M1_packet_flow.md", "M2_blocking_methods.md", "M3_bypass_analysis.md", "M4_performance.md",
            "M5_fault_tolerance.md", "M6_time_sync.md"]
MARK = "TO BE FILLED"

FONT_SETS = [
    ("DejaVuSans.ttf", "DejaVuSans-Bold.ttf", "DejaVuSans-Oblique.ttf", "DejaVuSans-BoldOblique.ttf", "DejaVuSansMono.ttf"),
    ("arial.ttf", "arialbd.ttf", "ariali.ttf", "arialbi.ttf", "consola.ttf"),
    ("segoeui.ttf", "segoeuib.ttf", "segoeuii.ttf", "segoeuiz.ttf", "consola.ttf"),
]


def _font_dirs() -> list[Path]:
    dirs = [Path("/usr/share/fonts/truetype/dejavu"), Path("/usr/share/fonts/dejavu"), Path("C:/Windows/Fonts"),
            Path("/Library/Fonts"), Path("/System/Library/Fonts/Supplemental")]
    try:
        import matplotlib
        dirs.append(Path(matplotlib.get_data_path()) / "fonts" / "ttf")
    except Exception:
        pass
    return dirs


def register_fonts() -> tuple[str, str, str, str, str]:
    for files in FONT_SETS:
        for d in _font_dirs():
            if all((d / f).exists() for f in files):
                names = ("OG", "OG-B", "OG-I", "OG-BI", "OG-M")
                for n, f in zip(names, files):
                    pdfmetrics.registerFont(TTFont(n, str(d / f)))
                pdfmetrics.registerFontFamily("OG", normal="OG", bold="OG-B", italic="OG-I", boldItalic="OG-BI")
                return names
    print("WARNING: no Unicode TTF font found; falling back to Helvetica (non-ASCII text will degrade).", file=sys.stderr)
    return ("Helvetica", "Helvetica-Bold", "Helvetica-Oblique", "Helvetica-BoldOblique", "Courier")


F, FB, FI, FBI, FM = register_fonts()
UNI = F.startswith("OG")


def styles():
    s = {}
    s["body"] = ParagraphStyle("body", fontName=F, fontSize=9.5, leading=13, spaceAfter=5, alignment=TA_LEFT)
    s["h1"] = ParagraphStyle("h1", fontName=FB, fontSize=18, leading=22, spaceBefore=0, spaceAfter=10, textColor=colors.HexColor("#12355b"))
    s["h2"] = ParagraphStyle("h2", fontName=FB, fontSize=13, leading=16, spaceBefore=10, spaceAfter=5, textColor=colors.HexColor("#12355b"))
    s["h3"] = ParagraphStyle("h3", fontName=FB, fontSize=11, leading=14, spaceBefore=8, spaceAfter=4)
    s["h4"] = ParagraphStyle("h4", fontName=FB, fontSize=10, leading=13, spaceBefore=6, spaceAfter=3)
    s["li"] = ParagraphStyle("li", parent=s["body"], leftIndent=14, bulletIndent=3, spaceAfter=2)
    s["quote"] = ParagraphStyle("quote", parent=s["body"], leftIndent=10, textColor=colors.HexColor("#444444"), borderPadding=3)
    s["cell"] = ParagraphStyle("cell", fontName=F, fontSize=7.6, leading=9.6)
    s["cellh"] = ParagraphStyle("cellh", fontName=FB, fontSize=7.6, leading=9.6, textColor=colors.white)
    s["code"] = ParagraphStyle("code", fontName=FM, fontSize=7.2, leading=8.8, backColor=colors.HexColor("#f3f3f3"), borderPadding=4,
                               spaceBefore=3, spaceAfter=6)
    s["cap"] = ParagraphStyle("cap", parent=s["body"], fontSize=8.5, textColor=colors.HexColor("#555555"), spaceAfter=8)
    s["toc1"] = ParagraphStyle("toc1", fontName=FB, fontSize=10.5, leading=15, leftIndent=0)
    s["toc2"] = ParagraphStyle("toc2", fontName=F, fontSize=9, leading=12, leftIndent=14)
    return s


ST = styles()


def clean(t: str) -> str:
    """Drop characters the PDF font cannot show (emoji) and normalise a few symbols."""
    t = "".join(ch for ch in t if ord(ch) <= 0xFFFF and ch not in "\ufe0f\u200d")
    if not UNI:
        t = t.replace("→", "->").replace("←", "<-").replace("≥", ">=").replace("≤", "<=").replace("–", "-").replace("—", "-") \
             .replace("“", '"').replace("”", '"').replace("’", "'").replace("×", "x").replace("…", "...")
        t = t.encode("latin-1", "replace").decode("latin-1")
    return t


def inline(text: str) -> str:
    text = clean(text)
    codes: list[str] = []

    def keep(m):
        codes.append(m.group(1))
        return f"\x00{len(codes) - 1}\x00"

    text = re.sub(r"`([^`]+)`", keep, text)
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1", text)
    text = html.escape(text, quote=False)
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"<i>\1</i>", text)
    text = text.replace(MARK, f'<font backColor="#fff176">{MARK}</font>')

    def restore(m):
        c = html.escape(codes[int(m.group(1))], quote=False).replace(MARK, f'</font><font backColor="#fff176">{MARK}</font><font name="{FM}">')
        return f'<font name="{FM}" size="8.4">{c}</font>'

    return re.sub(r"\x00(\d+)\x00", restore, text)


class Doc(BaseDocTemplate):
    def __init__(self, path, title, **kw):
        super().__init__(path, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm,
                         title=title, author="OpenGuard Kids team", **kw)
        frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="f")
        self.addPageTemplates([PageTemplate(id="p", frames=[frame], onPage=self._footer)])
        self.title_text = title

    def _footer(self, canv, doc):
        canv.saveState()
        canv.setFont(F, 8)
        canv.setFillColor(colors.HexColor("#666666"))
        canv.drawString(18 * mm, 10 * mm, self.title_text)
        canv.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canv.restoreState()

    def afterFlowable(self, fl):
        if isinstance(fl, Paragraph) and fl.style.name in ("h1", "h2"):
            level = 0 if fl.style.name == "h1" else 1
            text = re.sub(r"<[^>]+>", "", fl.getPlainText())
            key = f"h{self.page}-{abs(hash(text)) % 100000}"
            self.canv.bookmarkPage(key)
            self.notify("TOCEntry", (level, text, self.page, key))


def table_flowable(rows: list[list[str]], width: float):
    ncol = max(len(r) for r in rows)
    rows = [r + [""] * (ncol - len(r)) for r in rows]
    lens = [max(6, min(60, max(len(r[i]) for r in rows[1:] or rows))) for i in range(ncol)]
    hl = [max(len(rows[0][i]), 6) for i in range(ncol)]
    weights = [max(l, min(h, 14)) for l, h in zip(lens, hl)]
    tot = sum(weights)
    widths = [max(16 * mm, width * w / tot) for w in weights]
    k = width / sum(widths)
    widths = [w * k for w in widths]
    data = []
    for ri, r in enumerate(rows):
        data.append([Paragraph(inline(c.strip()), ST["cellh"] if ri == 0 else ST["cell"]) for c in r])
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#12355b")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa5b1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f4f7fa")]),
        ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]))
    return t


def split_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]
    cells, cur, tick = [], "", False
    for ch in line:
        if ch == "`":
            tick = not tick
        if ch == "|" and not tick:
            cells.append(cur)
            cur = ""
        else:
            cur += ch
    cells.append(cur)
    return cells


def md_to_flowables(text: str, base: Path, width: float, first_h1_pagebreak=True) -> list:
    out: list = []
    lines = text.splitlines()
    i = 0
    para: list[str] = []
    seen_h1 = False

    def flush():
        nonlocal para
        if para:
            out.append(Paragraph(inline(" ".join(p.strip() for p in para)), ST["body"]))
            para = []

    while i < len(lines):
        ln = lines[i]
        s = ln.strip()
        if s.startswith("```"):
            flush()
            i += 1
            buf = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            wrapped = []
            for b in buf:
                b = clean(b).expandtabs(4)
                wrapped += textwrap.wrap(b, 105, subsequent_indent="    ", drop_whitespace=False, replace_whitespace=False) or [""]
            out.append(Preformatted("\n".join(wrapped), ST["code"]))
            i += 1
            continue
        m = re.match(r"^(#{1,4})\s+(.*)$", s)
        if m:
            flush()
            lvl = len(m.group(1))
            if lvl == 1:
                if first_h1_pagebreak or seen_h1:
                    out.append(PageBreak())
                seen_h1 = True
            out.append(Paragraph(inline(m.group(2)), ST[f"h{lvl}"]))
            i += 1
            continue
        im = re.match(r"^!\[([^\]]*)\]\(([^)]+)\)\s*$", s)
        if im:
            flush()
            p = (base / im.group(2)).resolve()
            if p.exists():
                from reportlab.lib.utils import ImageReader
                iw, ih = ImageReader(str(p)).getSize()
                w = min(width, 170 * mm)
                out.append(KeepTogether([Image(str(p), width=w, height=w * ih / iw), Paragraph(inline(im.group(1)), ST["cap"])]))
            else:
                out.append(Paragraph(f"[missing image: {html.escape(im.group(2))}]", ST["cap"]))
            i += 1
            continue
        if s.startswith("|") and i + 1 < len(lines) and re.match(r"^\|?\s*:?-{2,}", lines[i + 1].strip()):
            flush()
            rows = [split_row(ln)]
            i += 2
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(split_row(lines[i]))
                i += 1
            out.append(table_flowable(rows, width))
            out.append(Spacer(1, 6))
            continue
        lm = re.match(r"^(\s*)([-*]|\d+\.)\s+(.*)$", ln)
        if lm:
            flush()
            ind = len(lm.group(1)) // 2
            bullet = "•" if lm.group(2) in "-*" else lm.group(2)
            item = lm.group(3)
            i += 1
            while i < len(lines) and lines[i].strip() and not re.match(r"^(\s*)([-*]|\d+\.)\s+", lines[i]) and lines[i].startswith("  ") \
                    and not lines[i].strip().startswith(("|", "```")):
                item += " " + lines[i].strip()
                i += 1
            st = ParagraphStyle("li2", parent=ST["li"], leftIndent=14 + 12 * ind, bulletIndent=3 + 12 * ind)
            out.append(Paragraph(inline(item), st, bulletText=bullet if UNI or bullet != "•" else "-"))
            continue
        if s.startswith(">"):
            flush()
            out.append(Paragraph(inline(s.lstrip("> ")), ST["quote"]))
            i += 1
            continue
        if re.match(r"^(-{3,}|\*{3,})$", s):
            flush()
            out.append(Spacer(1, 6))
            i += 1
            continue
        if not s:
            flush()
            i += 1
            continue
        para.append(ln)
        i += 1
    flush()
    return out


def build(out_path: Path, title: str, team: str) -> int:
    doc = Doc(str(out_path), title)
    story: list = []
    story.append(Spacer(1, 50 * mm))
    story.append(Paragraph(inline("Technical Network Report"), ParagraphStyle("t", fontName=FB, fontSize=28, leading=34, textColor=colors.HexColor("#12355b"))))
    story.append(Paragraph(inline("OpenGuard Kids - sections M1 to M6"), ParagraphStyle("t2", fontName=F, fontSize=15, leading=20, spaceAfter=24)))
    meta = [["Course", "Computer Networks"], ["Team", team], ["Student A", f"[STUDENT A NAME / ID] {MARK}"],
            ["Student B", f"[STUDENT B NAME / ID] {MARK}"], ["Lecturer", f"[LECTURER] {MARK}"],
            ["Generated", datetime.date.today().isoformat()]]
    story.append(table_flowable([["Item", "Value"]] + meta, 110 * mm))
    story.append(Spacer(1, 12 * mm))
    n_marks = 0
    texts = []
    for name in SECTIONS:
        p = NET / name
        if not p.exists():
            print(f"WARNING: missing {p}", file=sys.stderr)
            continue
        t = p.read_text(encoding="utf-8")
        n_marks += t.count(MARK)
        texts.append((p, t))
    story.append(Paragraph(inline(
        f"**Reading guide.** Yellow `{MARK}` marks a value that must come from the student's own Windows VM test. "
        f"At the time of generation this report contains **{n_marks}** such markers. Results labelled *simulation* or *loopback* were "
        "produced in a Linux build sandbox and are not Windows measurements."), ST["body"]))
    story.append(PageBreak())
    story.append(Paragraph("Contents", ParagraphStyle("hc", parent=ST["h1"])))
    toc = TableOfContents()
    toc.levelStyles = [ST["toc1"], ST["toc2"]]
    story.append(toc)
    for p, t in texts:
        story += md_to_flowables(t, p.parent, doc.width)
    doc.multiBuild(story)
    return n_marks


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(ROOT / "BaoCaoKyThuatMang.pdf"))
    ap.add_argument("--title", default="OpenGuard Kids - Technical Network Report (M1-M6)")
    ap.add_argument("--team", default="Team of 2")
    a = ap.parse_args()
    n = build(Path(a.out), a.title, a.team)
    print(f"wrote {a.out}  ({n} 'TO BE FILLED' markers remain)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
