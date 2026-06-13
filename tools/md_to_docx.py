"""
Convert docs/bao_cao.md → docs/bao_cao.docx
PTIT standard formatting: Times New Roman 13pt, margins 3/2/2.5/2.5 cm, 1.5 line spacing
"""

import re
import sys
from pathlib import Path

from docx import Document
from docx.shared import Pt, Cm, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_LINE_SPACING
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

# ── constants ────────────────────────────────────────────────────────────────
FONT_BODY    = "Times New Roman"
FONT_CODE    = "Courier New"
SIZE_BODY    = 13
SIZE_H1      = 14
SIZE_H2      = 13
SIZE_H3      = 13
SIZE_H4      = 13
SIZE_CODE    = 10
SIZE_CAPTION = 11


# ── helpers ──────────────────────────────────────────────────────────────────

def _set_run_font(run, name=FONT_BODY, size=SIZE_BODY, bold=False, italic=False, color=None):
    run.font.name = name
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    if color:
        run.font.color.rgb = RGBColor(*color)
    rPr = run._r.get_or_add_rPr()
    rFonts = rPr.find(qn("w:rFonts"))
    if rFonts is None:
        rFonts = OxmlElement("w:rFonts")
        rPr.insert(0, rFonts)
    for attr in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
        rFonts.set(qn(attr), name)


def _set_para_fmt(para, align=WD_ALIGN_PARAGRAPH.JUSTIFY,
                  before=0, after=6, ls=1.5, indent_first=0.0, keep_next=False):
    pf = para.paragraph_format
    pf.alignment = align
    pf.space_before = Pt(before)
    pf.space_after  = Pt(after)
    pf.line_spacing_rule = WD_LINE_SPACING.MULTIPLE
    pf.line_spacing = ls
    if indent_first:
        pf.first_line_indent = Cm(indent_first)
    if keep_next:
        pf.keep_with_next = True


def _set_cell_borders(cell):
    tc   = cell._tc
    tcPr = tc.get_or_add_tcPr()
    borders = OxmlElement("w:tcBorders")
    for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"),   "single")
        el.set(qn("w:sz"),    "4")
        el.set(qn("w:color"), "000000")
        borders.append(el)
    tcPr.append(borders)


def _parse_inline(para, text, default_size=SIZE_BODY, default_font=FONT_BODY):
    """Handle **bold**, *italic*, `code`, and plain text in one paragraph."""
    # Pattern: **bold**, *italic* (not **), `code`, plain
    pattern = re.compile(r'(\*\*.*?\*\*|\*[^*]+?\*|`[^`]+?`)')
    parts = pattern.split(text)
    for part in parts:
        if part.startswith("**") and part.endswith("**"):
            run = para.add_run(part[2:-2])
            _set_run_font(run, size=default_size, bold=True)
        elif part.startswith("*") and part.endswith("*"):
            run = para.add_run(part[1:-1])
            _set_run_font(run, size=default_size, italic=True)
        elif part.startswith("`") and part.endswith("`"):
            run = para.add_run(part[1:-1])
            _set_run_font(run, name=FONT_CODE, size=SIZE_CODE)
        else:
            if part:
                run = para.add_run(part)
                _set_run_font(run, name=default_font, size=default_size)


# ── page setup ───────────────────────────────────────────────────────────────

def _setup_page(doc):
    """A4, margins: left 3cm right 2cm top 2.5cm bottom 2.5cm"""
    for section in doc.sections:
        section.page_height = Cm(29.7)
        section.page_width  = Cm(21.0)
        section.left_margin   = Cm(3.0)
        section.right_margin  = Cm(2.0)
        section.top_margin    = Cm(2.5)
        section.bottom_margin = Cm(2.5)


# ── add paragraph types ──────────────────────────────────────────────────────

def add_heading1(doc, text):
    """CHƯƠNG X — bold 14pt, uppercase, centered, space before 18pt after 12pt"""
    p = doc.add_paragraph()
    _set_para_fmt(p, align=WD_ALIGN_PARAGRAPH.CENTER, before=18, after=12, ls=1.5, keep_next=True)
    run = p.add_run(text.upper())
    _set_run_font(run, size=SIZE_H1, bold=True)
    return p


def add_heading2(doc, text):
    p = doc.add_paragraph()
    _set_para_fmt(p, align=WD_ALIGN_PARAGRAPH.LEFT, before=12, after=6, ls=1.5, keep_next=True)
    _parse_inline(p, text, default_size=SIZE_H2)
    for run in p.runs:
        run.bold = True
    return p


def add_heading3(doc, text):
    p = doc.add_paragraph()
    _set_para_fmt(p, align=WD_ALIGN_PARAGRAPH.LEFT, before=6, after=3, ls=1.5, keep_next=True)
    _parse_inline(p, text, default_size=SIZE_H3)
    for run in p.runs:
        run.bold = True
    return p


def add_heading4(doc, text):
    p = doc.add_paragraph()
    _set_para_fmt(p, align=WD_ALIGN_PARAGRAPH.LEFT, before=6, after=3, ls=1.5, keep_next=True)
    _parse_inline(p, text, default_size=SIZE_H4)
    for run in p.runs:
        run.bold  = True
        run.italic = True
    return p


def add_body(doc, text, indent_first=1.27):
    p = doc.add_paragraph()
    _set_para_fmt(p, before=0, after=6, ls=1.5, indent_first=indent_first)
    _parse_inline(p, text)
    return p


def add_bullet(doc, text, level=0):
    p = doc.add_paragraph()
    _set_para_fmt(p, align=WD_ALIGN_PARAGRAPH.JUSTIFY, before=0, after=3, ls=1.5)
    indent_cm = 0.75 + level * 0.5
    p.paragraph_format.left_indent     = Cm(indent_cm)
    p.paragraph_format.first_line_indent = Cm(-0.5)
    bullet_run = p.add_run("• " if level == 0 else "◦ ")
    _set_run_font(bullet_run, size=SIZE_BODY)
    _parse_inline(p, text)
    return p


def add_code_block(doc, lines):
    """Grey-background code block, Courier New 10pt"""
    for line in lines:
        p = doc.add_paragraph()
        _set_para_fmt(p, align=WD_ALIGN_PARAGRAPH.LEFT, before=0, after=0, ls=1.15)
        p.paragraph_format.left_indent = Cm(1.0)
        # light grey shading
        pPr = p._p.get_or_add_pPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"),   "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"),  "F2F2F2")
        pPr.append(shd)
        run = p.add_run(line if line else " ")
        _set_run_font(run, name=FONT_CODE, size=SIZE_CODE)


def add_separator(doc):
    p = doc.add_paragraph()
    _set_para_fmt(p, before=6, after=6, ls=1.0)
    pPr = p._p.get_or_add_pPr()
    pBdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"),   "single")
    bottom.set(qn("w:sz"),    "4")
    bottom.set(qn("w:space"), "1")
    bottom.set(qn("w:color"), "AAAAAA")
    pBdr.append(bottom)
    pPr.append(pBdr)


def add_table(doc, header_row, data_rows):
    ncols = len(header_row)
    tbl = doc.add_table(rows=1 + len(data_rows), cols=ncols)
    tbl.style = "Table Grid"

    # header
    hdr_cells = tbl.rows[0].cells
    for i, cell_text in enumerate(header_row):
        cell = hdr_cells[i]
        cell.text = ""
        p = cell.paragraphs[0]
        _set_para_fmt(p, align=WD_ALIGN_PARAGRAPH.CENTER, before=2, after=2, ls=1.15)
        run = p.add_run(cell_text.strip())
        _set_run_font(run, size=SIZE_CAPTION, bold=True)
        _set_cell_borders(cell)
        # header bg
        tcPr = cell._tc.get_or_add_tcPr()
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"),   "clear")
        shd.set(qn("w:color"), "auto")
        shd.set(qn("w:fill"),  "D9D9D9")
        tcPr.append(shd)

    # data rows
    for ri, row_data in enumerate(data_rows):
        row_cells = tbl.rows[ri + 1].cells
        for ci, cell_text in enumerate(row_data):
            if ci >= ncols:
                break
            cell = row_cells[ci]
            cell.text = ""
            p = cell.paragraphs[0]
            _set_para_fmt(p, align=WD_ALIGN_PARAGRAPH.LEFT, before=2, after=2, ls=1.15)
            _parse_inline(p, cell_text.strip(), default_size=SIZE_CAPTION)
            _set_cell_borders(cell)

    # add space after table
    doc.add_paragraph().paragraph_format.space_after = Pt(6)
    return tbl


# ── parse table rows ──────────────────────────────────────────────────────────

def _parse_table_row(line):
    line = line.strip().strip("|")
    return [c.strip() for c in line.split("|")]


def _is_separator_row(row):
    return all(re.match(r"^[-:]+$", c.replace(" ", "")) for c in row if c.strip())


# ── main parser ───────────────────────────────────────────────────────────────

def convert(md_path: Path, docx_path: Path):
    doc = Document()
    _setup_page(doc)

    # remove default empty paragraph that Document() adds
    for p in doc.paragraphs:
        p._element.getparent().remove(p._element)

    lines = md_path.read_text(encoding="utf-8").splitlines()
    i = 0
    n = len(lines)

    # table accumulator
    tbl_header = None
    tbl_data   = []
    in_table   = False

    # code block accumulator
    in_code  = False
    code_buf = []

    def flush_table():
        nonlocal tbl_header, tbl_data, in_table
        if tbl_header is not None:
            add_table(doc, tbl_header, tbl_data)
        tbl_header = None
        tbl_data   = []
        in_table   = False

    while i < n:
        line = lines[i]
        raw  = line

        # ── code fence ────────────────────────────────
        if line.strip().startswith("```"):
            if in_table:
                flush_table()
            if not in_code:
                in_code  = True
                code_buf = []
            else:
                add_code_block(doc, code_buf)
                in_code  = False
                code_buf = []
            i += 1
            continue

        if in_code:
            code_buf.append(line)
            i += 1
            continue

        # ── table row ─────────────────────────────────
        if line.strip().startswith("|"):
            row = _parse_table_row(line)
            if not in_table:
                # first row = header
                tbl_header = row
                in_table   = True
            elif _is_separator_row(row):
                pass  # skip separator row
            else:
                tbl_data.append(row)
            i += 1
            continue
        else:
            if in_table:
                flush_table()

        stripped = line.strip()

        # ── skip YAML-like front matter / blank --------
        if stripped == "":
            i += 1
            continue

        # ── horizontal rule ────────────────────────────
        if re.match(r"^-{3,}$", stripped) or re.match(r"^\*{3,}$", stripped):
            add_separator(doc)
            i += 1
            continue

        # ── headings ──────────────────────────────────
        h_match = re.match(r"^(#{1,4})\s+(.*)", stripped)
        if h_match:
            level = len(h_match.group(1))
            text  = h_match.group(2)
            if level == 1:
                # page break before each chapter (except first)
                if doc.paragraphs:
                    doc.add_page_break()
                add_heading1(doc, text)
            elif level == 2:
                add_heading2(doc, text)
            elif level == 3:
                add_heading3(doc, text)
            else:
                add_heading4(doc, text)
            i += 1
            continue

        # ── bullet list ────────────────────────────────
        b_match = re.match(r"^(\s*)[-*]\s+(.*)", line)
        if b_match:
            level = len(b_match.group(1)) // 2
            add_bullet(doc, b_match.group(2), level=level)
            i += 1
            continue

        # ── numbered list ──────────────────────────────
        num_match = re.match(r"^\s*\d+\.\s+(.*)", line)
        if num_match:
            p = doc.add_paragraph()
            _set_para_fmt(p, before=0, after=3, ls=1.5)
            p.paragraph_format.left_indent      = Cm(0.75)
            p.paragraph_format.first_line_indent = Cm(-0.75)
            _parse_inline(p, num_match.group(1))
            i += 1
            continue

        # ── blockquote > ──────────────────────────────
        if stripped.startswith(">"):
            text = stripped.lstrip(">").strip()
            p = doc.add_paragraph()
            _set_para_fmt(p, align=WD_ALIGN_PARAGRAPH.JUSTIFY, before=3, after=3, ls=1.3)
            p.paragraph_format.left_indent  = Cm(1.0)
            p.paragraph_format.right_indent = Cm(1.0)
            pPr = p._p.get_or_add_pPr()
            shd = OxmlElement("w:shd")
            shd.set(qn("w:val"),   "clear")
            shd.set(qn("w:color"), "auto")
            shd.set(qn("w:fill"),  "FFF8DC")
            pPr.append(shd)
            _parse_inline(p, text, default_size=SIZE_CAPTION)
            i += 1
            continue

        # ── inline math blocks $$ ... $$ (display) ────
        if stripped.startswith("$$"):
            math_lines = [stripped]
            if not stripped.endswith("$$") or len(stripped) == 2:
                i += 1
                while i < n and not lines[i].strip().endswith("$$"):
                    math_lines.append(lines[i].strip())
                    i += 1
                if i < n:
                    math_lines.append(lines[i].strip())
            full_math = " ".join(math_lines).replace("$$", "").strip()
            p = doc.add_paragraph()
            _set_para_fmt(p, align=WD_ALIGN_PARAGRAPH.CENTER, before=4, after=4, ls=1.2)
            run = p.add_run(full_math)
            _set_run_font(run, name=FONT_CODE, size=SIZE_CODE, italic=True)
            i += 1
            continue

        # ── normal paragraph ───────────────────────────
        # check if it's a "label: value" bold-prefix line
        add_body(doc, stripped, indent_first=1.27)
        i += 1

    # flush any remaining table
    if in_table:
        flush_table()
    if in_code:
        add_code_block(doc, code_buf)

    doc.save(str(docx_path))
    print(f"✓ Saved: {docx_path}")
    print(f"  Pages (estimated): {len(doc.paragraphs) // 35 + 1}+")


# ── entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    base = Path(__file__).parent.parent / "docs"
    src  = base / (sys.argv[1] if len(sys.argv) > 1 else "bao_cao.md")
    dst  = src.with_suffix(".docx")
    print(f"Converting: {src}")
    convert(src, dst)
