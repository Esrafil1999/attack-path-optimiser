"""HTML report -> PDF report (v0.5).

Every command writes an HTML report and a PDF report automatically.
The PDF is rendered from the same HTML with fpdf2 (pure Python, no
browser, no network). If fpdf2 is not installed, the caller prints a
clear message and keeps the HTML — the command never crashes for a
missing PDF library.

The converter is deliberately small: it understands the tags our own
report writers produce (h1/h2/h3, p, table, ul/li, dl/dt/dd, code,
strong/b, br) and renders them as clean black-on-white pages.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

try:
    from fpdf import FPDF

    _FPDF_AVAILABLE = True
except Exception:  # ImportError or a broken install
    FPDF = None  # type: ignore
    _FPDF_AVAILABLE = False


def pdf_available() -> bool:
    """True when fpdf2 can be imported (PDF reports possible)."""
    return _FPDF_AVAILABLE


class _Blocks(HTMLParser):
    """Collect the report HTML into renderable blocks."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks: list[tuple] = []
        self._text: list[str] = []
        self._table: list[list[str]] | None = None
        self._row: list[str] | None = None
        self._cell: list[str] | None = None
        self._in_heading: str | None = None
        self._in_para = False
        self._in_li = False
        self._in_dt = False
        self._in_dd = False

    def _flush_text(self, kind: str):
        text = re.sub(r"\s+", " ", "".join(self._text)).strip()
        self._text = []
        if text:
            self.blocks.append((kind, text))

    def handle_starttag(self, tag, attrs):
        if tag in ("h1", "h2", "h3"):
            self._in_heading = tag
        elif tag == "p":
            self._in_para = True
        elif tag == "li":
            self._in_li = True
        elif tag == "dt":
            self._in_dt = True
        elif tag == "dd":
            self._in_dd = True
        elif tag == "table":
            self._table = []
        elif tag == "tr":
            self._row = []
        elif tag in ("td", "th"):
            self._cell = []
        elif tag == "br":
            self._text.append("\n")

    def handle_endtag(self, tag):
        if tag in ("h1", "h2", "h3") and self._in_heading == tag:
            self._flush_text(tag)
            self._in_heading = None
        elif tag == "p" and self._in_para:
            self._flush_text("p")
            self._in_para = False
        elif tag == "li" and self._in_li:
            self._flush_text("li")
            self._in_li = False
        elif tag == "dt" and self._in_dt:
            self._flush_text("dt")
            self._in_dt = False
        elif tag == "dd" and self._in_dd:
            self._flush_text("dd")
            self._in_dd = False
        elif tag in ("td", "th") and self._cell is not None:
            cell = re.sub(r"\s+", " ", "".join(self._cell)).strip()
            if self._row is not None:
                self._row.append(cell)
            self._cell = None
        elif tag == "tr" and self._row is not None:
            if self._table is not None:
                self._table.append(self._row)
            self._row = None
        elif tag == "table" and self._table is not None:
            self.blocks.append(("table", self._table))
            self._table = None

    def handle_data(self, data):
        if self._cell is not None:
            self._cell.append(data)
        elif self._in_heading or self._in_para or self._in_li or self._in_dt or self._in_dd:
            self._text.append(data)
        # Text outside a known block (e.g. inside <div>) is ignored.


def html_to_blocks(html_text: str) -> list[tuple]:
    parser = _Blocks()
    parser.feed(html_text)
    parser.close()
    return parser.blocks


# fpdf2 core fonts (Helvetica) are latin-1 only: an em dash or curly
# quote in a report title would crash the whole PDF. Translate the
# common punctuation to ASCII and drop anything else unrepresentable.
_LATIN1_TABLE = str.maketrans({
    "\u2014": "-",   # em dash
    "\u2013": "-",   # en dash
    "\u2018": "'", "\u2019": "'",
    "\u201c": '"', "\u201d": '"',
    "\u2022": "-",   # bullet
    "\u2026": "...",  # ellipsis
    "\u00a0": " ",   # non-breaking space
})


def _latin1(text: str) -> str:
    return text.translate(_LATIN1_TABLE).encode("latin-1", "replace").decode("latin-1")


if _FPDF_AVAILABLE:
    class _ReportPDF(FPDF):
        def __init__(self, title: str):
            super().__init__()
            self._title = _latin1(title)
            self.set_auto_page_break(auto=True, margin=18)
            self.alias_nb_pages()

        def header(self):
            if self.page_no() == 1:
                return
            self.set_font("Helvetica", "", 8)
            self.set_text_color(120, 120, 120)
            self.cell(0, 6, self._title, align="L", new_x="LMARGIN", new_y="NEXT")
            self.set_text_color(0, 0, 0)

        def footer(self):
            self.set_y(-15)
            self.set_font("Helvetica", "", 8)
            self.set_text_color(120, 120, 120)
            self.cell(0, 10, f"Page {self.page_no()}/{{nb}}", align="C")
else:
    # Never instantiated: html_to_pdf() returns False first when fpdf2
    # is missing. Kept so the module imports cleanly without fpdf2.
    _ReportPDF = None  # type: ignore


def _render_table(pdf: _ReportPDF, rows: list[list[str]]) -> None:
    rows = [[_latin1(c) for c in r] for r in rows]
    if not rows:
        return
    ncols = max(len(r) for r in rows)
    if ncols == 0:
        return
    usable = pdf.w - pdf.l_margin - pdf.r_margin
    # Column width from the longest cell, capped so the table fits.
    maxlen = [0] * ncols
    for r in rows:
        for i, cell in enumerate(r):
            maxlen[i] = max(maxlen[i], len(cell))
    total = sum(maxlen) or 1
    widths = [max(12.0, usable * (m / total)) for m in maxlen]
    scale = usable / sum(widths)
    widths = [w * scale for w in widths]
    for ri, row in enumerate(rows):
        cells = list(row) + [""] * (ncols - len(row))
        # Row height: longest wrapped cell.
        line_h = 5.0
        heights = []
        for cell, w in zip(cells, widths):
            n = max(1, len(cell) * 4.5 / max(w - 2, 1))
            heights.append(max(1, int(n + 0.99)) * line_h)
        h = max(heights)
        if pdf.get_y() + h > pdf.h - 20:
            pdf.add_page()
        x0 = pdf.get_x()
        y0 = pdf.get_y()
        for cell, w in zip(cells, widths):
            pdf.set_xy(x0, y0)
            pdf.set_font("Helvetica", "B" if ri == 0 else "", 8.5)
            if ri == 0:
                pdf.set_fill_color(230, 230, 230)
            pdf.multi_cell(w, line_h, cell, border=1, fill=(ri == 0),
                         new_x="LMARGIN", new_y="NEXT")
            x0 += w
        # Reset X to the left margin: the last cell's multi_cell leaves
        # the cursor at the right edge, and the next block would get
        # zero width and crash ("not enough horizontal space").
        pdf.set_xy(pdf.l_margin, y0 + h)
    pdf.set_x(pdf.l_margin)
    pdf.ln(2)


def html_to_pdf(html_path: str, pdf_path: str, title: str = "") -> bool:
    """Render an HTML report file to PDF. Returns False if fpdf2 is missing."""
    if not _FPDF_AVAILABLE:
        return False
    Path(pdf_path).parent.mkdir(parents=True, exist_ok=True)
    html_text = Path(html_path).read_text(encoding="utf-8")
    blocks = html_to_blocks(html_text)
    pdf = _ReportPDF(title or Path(html_path).stem)
    pdf.add_page()
    for kind, content in blocks:
        if kind == "table":
            _render_table(pdf, content)
            continue
        content = _latin1(content)
        if kind == "h1":
            pdf.set_font("Helvetica", "B", 15)
            pdf.multi_cell(0, 8, content, new_x="LMARGIN", new_y="NEXT")
            pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
            pdf.ln(3)
        elif kind == "h2":
            pdf.set_font("Helvetica", "B", 12)
            pdf.multi_cell(0, 7, content, new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1)
        elif kind == "h3":
            pdf.set_font("Helvetica", "B", 10.5)
            pdf.multi_cell(0, 6, content, new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1)
        elif kind == "dt":
            pdf.set_font("Helvetica", "B", 9.5)
            pdf.multi_cell(0, 5.5, content, new_x="LMARGIN", new_y="NEXT")
        elif kind == "dd":
            pdf.set_font("Helvetica", "", 9.5)
            pdf.set_x(pdf.l_margin + 6)
            pdf.multi_cell(pdf.w - pdf.l_margin - pdf.r_margin - 6, 5.5, content,
                         new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1)
        elif kind == "li":
            pdf.set_font("Helvetica", "", 9.5)
            pdf.multi_cell(0, 5.5, "- " + content, new_x="LMARGIN", new_y="NEXT")
        elif kind == "p":
            pdf.set_font("Helvetica", "", 9.5)
            pdf.multi_cell(0, 5.5, content, new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1)
    Path(pdf_path).parent.mkdir(parents=True, exist_ok=True)
    pdf.output(pdf_path)
    return True


def write_pdf_for_html(html_path: str, pdf_path: str, title: str = "") -> bool:
    """Write the PDF next to its HTML. Prints a clear note when fpdf2 is missing."""
    ok = html_to_pdf(html_path, pdf_path, title=title)
    if ok:
        print(f"PDF report written to {pdf_path}")
    else:
        print("PDF report skipped: fpdf2 is not installed "
              "(run `pip install fpdf2` to enable PDF reports). "
              f"HTML report is at {html_path}.")
    return ok
