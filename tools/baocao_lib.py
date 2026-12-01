"""Small python-docx helpers for tools/build_baocao.py (kept separate so the content file stays readable)."""
from __future__ import annotations

import re

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_BREAK, WD_COLOR_INDEX, WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

MARK = "TO BE FILLED"
NAVY = RGBColor(0x12, 0x35, 0x5B)


def new_document() -> Document:
    d = Document()
    sec = d.sections[0]
    sec.page_width, sec.page_height = Cm(21.0), Cm(29.7)
    sec.left_margin = sec.right_margin = Cm(2.2)
    sec.top_margin = sec.bottom_margin = Cm(2.2)
    st = d.styles
    st["Normal"].font.name = "Calibri"
    st["Normal"].font.size = Pt(11)
    st["Normal"].element.rPr.rFonts.set(qn("w:eastAsia"), "Calibri")
    st["Normal"].paragraph_format.space_after = Pt(6)
    st["Normal"].paragraph_format.line_spacing = 1.12
    for name, size, before, after in (("Heading 1", 18, 18, 8), ("Heading 2", 14, 12, 4), ("Heading 3", 12, 8, 3)):
        h = st[name]
        h.font.name = "Cambria"
        h.element.rPr.rFonts.set(qn("w:eastAsia"), "Cambria")
        h.font.size = Pt(size)
        h.font.bold = True
        h.font.color.rgb = NAVY
        h.paragraph_format.space_before = Pt(before)
        h.paragraph_format.space_after = Pt(after)
        h.paragraph_format.keep_with_next = True
    st["Caption"].font.size = Pt(9)
    st["Caption"].font.italic = True
    st["Caption"].font.color.rgb = RGBColor(0x55, 0x55, 0x55)
    return d


def _runs(par, text: str, size: float | None = None, bold=False, italic=False):
    """Add text with **bold**, `code` and TO BE FILLED highlight."""
    parts = re.split(r"(\*\*.+?\*\*|`[^`]+`)", text)
    for part in parts:
        if not part:
            continue
        b, code = bold, False
        if part.startswith("**") and part.endswith("**"):
            part, b = part[2:-2], True
        elif part.startswith("`") and part.endswith("`"):
            part, code = part[1:-1], True
        for j, seg in enumerate(re.split(f"({MARK})", part)):
            if not seg:
                continue
            r = par.add_run(seg)
            r.bold = b
            r.italic = italic
            if size:
                r.font.size = Pt(size)
            if code:
                r.font.name = "Consolas"
                r._element.rPr.rFonts.set(qn("w:eastAsia"), "Consolas")
                r.font.size = Pt((size or 11) - 1)
            if seg == MARK:
                r.font.highlight_color = WD_COLOR_INDEX.YELLOW


def para(d, text: str, style: str | None = None, bold=False, italic=False, align=None, size=None, after=None):
    p = d.add_paragraph(style=style)
    _runs(p, text, size=size, bold=bold, italic=italic)
    if align == "center":
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    if after is not None:
        p.paragraph_format.space_after = Pt(after)
    return p


def bullets(d, items, style="List Bullet"):
    for it in items:
        p = d.add_paragraph(style=style)
        p.paragraph_format.space_after = Pt(2)
        _runs(p, it)


def numbered(d, items):
    """Manually numbered (Word's automatic numbering would continue across separate lists)."""
    for n, it in enumerate(items, 1):
        p = d.add_paragraph()
        p.paragraph_format.left_indent = Cm(0.9)
        p.paragraph_format.first_line_indent = Cm(-0.6)
        p.paragraph_format.space_after = Pt(2)
        _runs(p, f"{n}.  " + it)


def code(d, text: str):
    for line in text.strip("\n").splitlines():
        p = d.add_paragraph()
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.left_indent = Cm(0.4)
        r = p.add_run(line if line else " ")
        r.font.name = "Consolas"
        r._element.rPr.rFonts.set(qn("w:eastAsia"), "Consolas")
        r.font.size = Pt(8.5)
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear"); shd.set(qn("w:color"), "auto"); shd.set(qn("w:fill"), "F2F2F2")
        p._p.get_or_add_pPr().append(shd)
    d.add_paragraph().paragraph_format.space_after = Pt(2)


def _shade(cell, fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear"); shd.set(qn("w:color"), "auto"); shd.set(qn("w:fill"), fill)
    tcPr.append(shd)


def table(d, header, rows, widths_cm=None, size=9, caption: str | None = None):
    if caption:
        cp = d.add_paragraph(style="Caption")
        cp.paragraph_format.keep_with_next = True
        _runs(cp, caption, italic=True)
    t = d.add_table(rows=1, cols=len(header))
    t.style = "Table Grid"
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, h in enumerate(header):
        c = t.rows[0].cells[i]
        c.text = ""
        _runs(c.paragraphs[0], h, size=size, bold=True)
        for r in c.paragraphs[0].runs:
            r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        _shade(c, "12355B")
    trPr = t.rows[0]._tr.get_or_add_trPr()
    th = OxmlElement("w:tblHeader"); th.set(qn("w:val"), "true"); trPr.append(th)
    for ri, row in enumerate(rows):
        cells = t.add_row().cells
        for i, v in enumerate(row):
            cells[i].text = ""
            _runs(cells[i].paragraphs[0], str(v), size=size)
            cells[i].paragraphs[0].paragraph_format.space_after = Pt(1)
            if ri % 2 == 1:
                _shade(cells[i], "F4F7FA")
        cant = OxmlElement("w:cantSplit"); cant.set(qn("w:val"), "true"); t.rows[-1]._tr.get_or_add_trPr().append(cant)
    if widths_cm:
        t.autofit = False
        tblPr = t._tbl.tblPr
        lay = OxmlElement("w:tblLayout"); lay.set(qn("w:type"), "fixed"); tblPr.append(lay)
        grid = t._tbl.tblGrid
        for i, gc in enumerate(grid.findall(qn("w:gridCol"))):
            gc.set(qn("w:w"), str(int(widths_cm[i] * 567)))
        for row in t.rows:
            for i, w in enumerate(widths_cm):
                row.cells[i].width = Cm(w)
    d.add_paragraph().paragraph_format.space_after = Pt(2)
    return t


def figure(d, path, width_cm, caption):
    d.add_picture(str(path), width=Cm(width_cm))
    d.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER
    d.paragraphs[-1].paragraph_format.keep_with_next = True
    cp = d.add_paragraph(style="Caption")
    cp.alignment = WD_ALIGN_PARAGRAPH.CENTER
    _runs(cp, caption, italic=True)


def page_break(d):
    d.add_paragraph().add_run().add_break(WD_BREAK.PAGE)


def _field(par, instr):
    r = par.add_run()
    for kind, txt in (("begin", None), (None, instr), ("separate", None), (None, "1"), ("end", None)):
        if kind:
            el = OxmlElement("w:fldChar"); el.set(qn("w:fldCharType"), kind)
        elif txt == instr:
            el = OxmlElement("w:instrText"); el.set(qn("xml:space"), "preserve"); el.text = instr
        else:
            el = OxmlElement("w:t"); el.text = txt
        r._r.append(el)
    return r


def toc(d):
    p = d.add_paragraph()
    r = p.add_run()
    for kind in ("begin",):
        el = OxmlElement("w:fldChar"); el.set(qn("w:fldCharType"), kind); r._r.append(el)
    it = OxmlElement("w:instrText"); it.set(qn("xml:space"), "preserve"); it.text = 'TOC \\o "1-2" \\h \\z \\u'; r._r.append(it)
    el = OxmlElement("w:fldChar"); el.set(qn("w:fldCharType"), "separate"); r._r.append(el)
    t = OxmlElement("w:t"); t.text = "(Table of contents: in Word press F9 or right-click and choose Update field to build it with page numbers.) Chapters: 1 Introduction; 2 Requirements coverage; 3 Architecture; 4 Data model and protocol; 5 Key algorithms; 6 Security and privacy; 7 Testing; 8 Network evaluation; 9 Limitations; 10 Team split; 11 AI statement; Appendices A-F."; r._r.append(t)
    el = OxmlElement("w:fldChar"); el.set(qn("w:fldCharType"), "end"); r._r.append(el)
    # ask Word to refresh fields when opening
    settings = d.settings.element
    uf = OxmlElement("w:updateFields"); uf.set(qn("w:val"), "true"); settings.append(uf)


def footer_page_numbers(d, text):
    sec = d.sections[0]
    p = sec.footer.paragraphs[0]
    p.text = ""
    r = p.add_run(text + "    |    Page ")
    r.font.size = Pt(9)
    f = _field(p, "PAGE")
    f.font.size = Pt(9)
    p.alignment = WD_ALIGN_PARAGRAPH.CENTER
