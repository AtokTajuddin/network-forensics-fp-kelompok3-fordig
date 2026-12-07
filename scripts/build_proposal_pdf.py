#!/usr/bin/env python3
"""
Build script for Kelompok 3 Final Project Proposal PDF:
"Rencana Proyek Akhir Network Forensics Pipeline.pdf"
Digital Forensics (ET234712) - Sarjana Teknologi Informasi, FTEIC ITS.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import List, Sequence, Tuple

from reportlab.graphics.shapes import (
    Drawing,
    Line,
    Polygon,
    Rect,
    String,
)
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.pdfmetrics import registerFontFamily
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

# ---------------------------------------------------------------------------
# Paths & Palette
# ---------------------------------------------------------------------------
REPO_ROOT = Path(__file__).resolve().parent.parent
OUTPUT_PDF = REPO_ROOT / "Rencana Proyek Akhir Network Forensics Pipeline.pdf"

FONT_DIR_USER = Path(r"C:\Users\arya4\AppData\Local\Microsoft\Windows\Fonts")
FONT_DIR_WIN = Path(r"C:\Windows\Fonts")

NAVY = colors.HexColor("#0F2942")
TEAL = colors.HexColor("#0E7490")
SLATE_INK = colors.HexColor("#1E293B")
MUTED_SLATE = colors.HexColor("#475569")
LIGHT_MUTED = colors.HexColor("#64748B")
ICE_FILL = colors.HexColor("#F1F5F9")
SOFT_ROW = colors.HexColor("#F8FAFC")
TEAL_TINT = colors.HexColor("#ECFEFF")
TEAL_BORDER = colors.HexColor("#A5F3FC")
SKY_TINT = colors.HexColor("#E0F2FE")
BORDER = colors.HexColor("#CBD5E1")
WHITE = colors.HexColor("#FFFFFF")

PAGE_W, PAGE_H = A4
MARGIN_L = 20 * mm
MARGIN_R = 20 * mm
MARGIN_T = 24 * mm
MARGIN_B = 21 * mm
CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R  # ~481.89 pt


# ---------------------------------------------------------------------------
# Font Registration
# ---------------------------------------------------------------------------
def register_fonts() -> None:
    font_map = {
        "Poppins": FONT_DIR_USER / "Poppins-Regular.ttf",
        "Poppins-Medium": FONT_DIR_USER / "Poppins-Medium.ttf",
        "Poppins-SemiBold": FONT_DIR_USER / "Poppins-SemiBold.ttf",
        "Poppins-Bold": FONT_DIR_USER / "Poppins-Bold.ttf",
        "Poppins-Italic": FONT_DIR_USER / "Poppins-Italic.ttf",
        "Consolas": FONT_DIR_WIN / "consola.ttf",
        "Consolas-Bold": FONT_DIR_WIN / "consolab.ttf",
    }
    for name, path in font_map.items():
        if not path.exists():
            raise FileNotFoundError(f"Font tidak ditemukan: {path}")
        pdfmetrics.registerFont(TTFont(name, str(path)))

    registerFontFamily(
        "Poppins",
        normal="Poppins",
        bold="Poppins-Bold",
        italic="Poppins-Italic",
        boldItalic="Poppins-Bold",
    )
    registerFontFamily(
        "Consolas",
        normal="Consolas",
        bold="Consolas-Bold",
        italic="Consolas",
        boldItalic="Consolas-Bold",
    )


# ---------------------------------------------------------------------------
# Helper markup for inline monospace code
# ---------------------------------------------------------------------------
def code(text: str) -> str:
    escaped = (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    return f'<font name="Consolas" size="8.4" color="#0F2942">{escaped}</font>'


# ---------------------------------------------------------------------------
# Custom Heading Paragraph with crisp bottom hairline + teal accent segment
# ---------------------------------------------------------------------------
class SectionHeading(Paragraph):
    def draw(self) -> None:
        super().draw()
        self.canv.saveState()
        y_line = -3.5
        self.canv.setStrokeColor(BORDER)
        self.canv.setLineWidth(0.7)
        self.canv.line(0, y_line, self.width, y_line)
        self.canv.setStrokeColor(TEAL)
        self.canv.setLineWidth(1.8)
        self.canv.line(0, y_line, 38, y_line)
        self.canv.restoreState()


# ---------------------------------------------------------------------------
# Styles
# ---------------------------------------------------------------------------
def build_styles() -> dict[str, ParagraphStyle]:
    styles: dict[str, ParagraphStyle] = {}

    styles["Body"] = ParagraphStyle(
        "Body",
        fontName="Poppins",
        fontSize=9.4,
        leading=14.0,
        alignment=TA_JUSTIFY,
        textColor=SLATE_INK,
        spaceBefore=0,
        spaceAfter=5.5,
    )
    styles["BodyLeft"] = ParagraphStyle(
        "BodyLeft",
        parent=styles["Body"],
        alignment=TA_LEFT,
    )
    styles["BulletItem"] = ParagraphStyle(
        "BulletItem",
        fontName="Poppins",
        fontSize=9.2,
        leading=13.6,
        alignment=TA_LEFT,
        textColor=SLATE_INK,
        leftIndent=14,
        firstLineIndent=-9,
        spaceBefore=0,
        spaceAfter=3.2,
    )
    styles["H1"] = ParagraphStyle(
        "H1",
        fontName="Poppins-Bold",
        fontSize=12.6,
        leading=16.5,
        alignment=TA_LEFT,
        textColor=NAVY,
        spaceBefore=14,
        spaceAfter=8.5,
        keepWithNext=True,
    )
    styles["H1Plain"] = ParagraphStyle(
        "H1Plain",
        parent=styles["H1"],
        spaceBefore=4,
    )
    styles["H2"] = ParagraphStyle(
        "H2",
        fontName="Poppins-SemiBold",
        fontSize=10.3,
        leading=14.2,
        alignment=TA_LEFT,
        textColor=TEAL,
        spaceBefore=10,
        spaceAfter=4,
        keepWithNext=True,
    )
    styles["SubLabel"] = ParagraphStyle(
        "SubLabel",
        fontName="Poppins-SemiBold",
        fontSize=9.2,
        leading=13.0,
        alignment=TA_LEFT,
        textColor=NAVY,
        spaceBefore=4,
        spaceAfter=2,
        keepWithNext=True,
    )
    styles["TableCaption"] = ParagraphStyle(
        "TableCaption",
        fontName="Poppins-SemiBold",
        fontSize=8.8,
        leading=12.2,
        alignment=TA_LEFT,
        textColor=NAVY,
        spaceBefore=8,
        spaceAfter=4,
        keepWithNext=True,
    )
    styles["FigureCaption"] = ParagraphStyle(
        "FigureCaption",
        fontName="Poppins-SemiBold",
        fontSize=8.7,
        leading=12.2,
        alignment=TA_CENTER,
        textColor=NAVY,
        spaceBefore=5,
        spaceAfter=8,
    )
    styles["CellHeader"] = ParagraphStyle(
        "CellHeader",
        fontName="Poppins-SemiBold",
        fontSize=8.3,
        leading=11.0,
        alignment=TA_LEFT,
        textColor=WHITE,
    )
    styles["CellHeaderCenter"] = ParagraphStyle(
        "CellHeaderCenter",
        parent=styles["CellHeader"],
        alignment=TA_CENTER,
    )
    styles["Cell"] = ParagraphStyle(
        "Cell",
        fontName="Poppins",
        fontSize=8.2,
        leading=11.5,
        alignment=TA_LEFT,
        textColor=SLATE_INK,
    )
    styles["CellBold"] = ParagraphStyle(
        "CellBold",
        parent=styles["Cell"],
        fontName="Poppins-SemiBold",
        textColor=NAVY,
    )
    styles["CellCenter"] = ParagraphStyle(
        "CellCenter",
        parent=styles["Cell"],
        alignment=TA_CENTER,
    )
    styles["CellMono"] = ParagraphStyle(
        "CellMono",
        fontName="Consolas",
        fontSize=7.9,
        leading=11.0,
        alignment=TA_LEFT,
        textColor=NAVY,
    )
    styles["CellMonoCenter"] = ParagraphStyle(
        "CellMonoCenter",
        parent=styles["CellMono"],
        alignment=TA_CENTER,
    )
    styles["CalloutTitle"] = ParagraphStyle(
        "CalloutTitle",
        fontName="Poppins-SemiBold",
        fontSize=9.2,
        leading=12.8,
        alignment=TA_LEFT,
        textColor=NAVY,
        spaceAfter=3.5,
    )
    styles["CalloutBody"] = ParagraphStyle(
        "CalloutBody",
        fontName="Poppins",
        fontSize=8.7,
        leading=12.8,
        alignment=TA_LEFT,
        textColor=SLATE_INK,
        spaceAfter=2.5,
    )
    styles["CodeBlock"] = ParagraphStyle(
        "CodeBlock",
        fontName="Consolas",
        fontSize=8.0,
        leading=11.8,
        alignment=TA_LEFT,
        textColor=NAVY,
    )
    styles["RefItem"] = ParagraphStyle(
        "RefItem",
        fontName="Poppins",
        fontSize=8.4,
        leading=12.2,
        alignment=TA_LEFT,
        textColor=SLATE_INK,
        leftIndent=22,
        firstLineIndent=-22,
        spaceBefore=0,
        spaceAfter=4.5,
    )
    # TOC styles
    styles["TOC1"] = ParagraphStyle(
        "TOC1",
        fontName="Poppins-SemiBold",
        fontSize=8.7,
        leading=11.4,
        leftIndent=0,
        firstLineIndent=0,
        spaceBefore=1.2,
        spaceAfter=0.8,
        textColor=NAVY,
    )
    styles["TOC2"] = ParagraphStyle(
        "TOC2",
        fontName="Poppins",
        fontSize=8.1,
        leading=10.6,
        leftIndent=14,
        firstLineIndent=0,
        spaceBefore=0.2,
        spaceAfter=0.5,
        textColor=MUTED_SLATE,
    )
    styles["LOFT"] = ParagraphStyle(
        "LOFT",
        fontName="Poppins",
        fontSize=8.0,
        leading=10.6,
        leftIndent=0,
        firstLineIndent=0,
        spaceBefore=0.5,
        spaceAfter=0.6,
        textColor=SLATE_INK,
    )
    # Cover styles
    styles["CoverEyebrow"] = ParagraphStyle(
        "CoverEyebrow",
        fontName="Poppins-SemiBold",
        fontSize=8.4,
        leading=11.5,
        textColor=TEAL,
        alignment=TA_LEFT,
    )
    styles["CoverTag"] = ParagraphStyle(
        "CoverTag",
        fontName="Poppins-SemiBold",
        fontSize=8.8,
        leading=12.0,
        textColor=NAVY,
        alignment=TA_LEFT,
    )
    styles["CoverTitle"] = ParagraphStyle(
        "CoverTitle",
        fontName="Poppins-Bold",
        fontSize=24.5,
        leading=30.0,
        textColor=NAVY,
        alignment=TA_LEFT,
        spaceAfter=6,
    )
    styles["CoverSubtitle"] = ParagraphStyle(
        "CoverSubtitle",
        fontName="Poppins-Medium",
        fontSize=11.4,
        leading=16.2,
        textColor=MUTED_SLATE,
        alignment=TA_LEFT,
        spaceAfter=8,
    )
    styles["CoverSectionTitle"] = ParagraphStyle(
        "CoverSectionTitle",
        fontName="Poppins-SemiBold",
        fontSize=9.8,
        leading=13.2,
        textColor=NAVY,
        alignment=TA_LEFT,
        spaceAfter=5,
    )
    styles["CoverMetaLabel"] = ParagraphStyle(
        "CoverMetaLabel",
        fontName="Poppins-SemiBold",
        fontSize=8.6,
        leading=12.0,
        textColor=MUTED_SLATE,
    )
    styles["CoverMetaVal"] = ParagraphStyle(
        "CoverMetaVal",
        fontName="Poppins",
        fontSize=8.8,
        leading=12.2,
        textColor=SLATE_INK,
    )
    styles["CoverAbstract"] = ParagraphStyle(
        "CoverAbstract",
        fontName="Poppins",
        fontSize=8.5,
        leading=12.8,
        textColor=MUTED_SLATE,
        alignment=TA_JUSTIFY,
    )
    return styles


# ---------------------------------------------------------------------------
# Document Template with Multi-Pass TOC + LOFT Hooks
# ---------------------------------------------------------------------------
class ProposalDocTemplate(BaseDocTemplate):
    def __init__(self, filename: str, **kwargs) -> None:
        super().__init__(filename, pagesize=A4, **kwargs)

        cover_frame = Frame(
            22 * mm,
            22 * mm,
            PAGE_W - 44 * mm,
            PAGE_H - 44 * mm,
            leftPadding=0,
            rightPadding=0,
            topPadding=6,
            bottomPadding=0,
            id="cover_frame",
        )
        content_frame = Frame(
            MARGIN_L,
            MARGIN_B,
            CONTENT_W,
            PAGE_H - MARGIN_T - MARGIN_B,
            leftPadding=0,
            rightPadding=0,
            topPadding=0,
            bottomPadding=0,
            id="content_frame",
        )

        self.addPageTemplates(
            [
                PageTemplate(
                    id="CoverPage",
                    frames=[cover_frame],
                    onPage=self._draw_cover_chrome,
                ),
                PageTemplate(
                    id="ContentPage",
                    frames=[content_frame],
                    onPage=self._draw_content_chrome,
                ),
            ]
        )

    @staticmethod
    def _draw_cover_chrome(canvas, doc) -> None:
        canvas.saveState()
        # Top architectural navy band + forensic teal bar
        canvas.setFillColor(NAVY)
        canvas.rect(0, PAGE_H - 34, PAGE_W, 34, stroke=0, fill=1)
        canvas.setFillColor(TEAL)
        canvas.rect(0, PAGE_H - 39, PAGE_W, 5, stroke=0, fill=1)

        # Subtle header label inside top navy bar
        canvas.setFont("Poppins-Medium", 7.8)
        canvas.setFillColor(colors.HexColor("#CBD5E1"))
        canvas.drawString(
            22 * mm,
            PAGE_H - 21,
            "FAKULTAS TEKNOLOGI ELEKTRO DAN INFORMATIKA CERDAS (FTEIC)  |  ITS SURABAYA",
        )

        # Bottom anchor strip
        canvas.setFillColor(NAVY)
        canvas.rect(0, 0, PAGE_W, 11, stroke=0, fill=1)
        canvas.setFillColor(TEAL)
        canvas.rect(0, 11, 145, 2.5, stroke=0, fill=1)

        canvas.setFont("Poppins", 7.6)
        canvas.setFillColor(LIGHT_MUTED)
        canvas.drawString(22 * mm, 22, "Proyek Akhir Digital Forensics (ET234712)  |  Semester Gasal 2026/2027")
        canvas.setFont("Poppins-Medium", 7.6)
        canvas.setFillColor(MUTED_SLATE)
        canvas.drawRightString(PAGE_W - 22 * mm, 22, "Surabaya, 7 Desember 2026")
        canvas.restoreState()

    @staticmethod
    def _draw_content_chrome(canvas, doc) -> None:
        canvas.saveState()
        # Running header
        header_y = PAGE_H - 14.5 * mm
        canvas.setFont("Poppins-Medium", 7.8)
        canvas.setFillColor(MUTED_SLATE)
        canvas.drawString(MARGIN_L, header_y, "Rencana Proyek Akhir: Network Forensics Pipeline")

        canvas.setFont("Poppins-SemiBold", 7.8)
        canvas.setFillColor(TEAL)
        canvas.drawRightString(PAGE_W - MARGIN_R, header_y, "Kelompok 3")

        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.55)
        canvas.line(MARGIN_L, PAGE_H - 17.5 * mm, PAGE_W - MARGIN_R, PAGE_H - 17.5 * mm)

        # Running footer
        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.55)
        canvas.line(MARGIN_L, 15.5 * mm, PAGE_W - MARGIN_R, 15.5 * mm)

        canvas.setFont("Poppins", 7.5)
        canvas.setFillColor(LIGHT_MUTED)
        canvas.drawString(MARGIN_L, 10.8 * mm, "Digital Forensics (ET234712)  |  Sarjana Teknologi Informasi, FTEIC ITS")

        canvas.setFont("Poppins-Medium", 7.8)
        canvas.setFillColor(SLATE_INK)
        canvas.drawRightString(PAGE_W - MARGIN_R, 10.8 * mm, f"Halaman {doc.page}")
        canvas.restoreState()

    def afterFlowable(self, flowable) -> None:
        if isinstance(flowable, Paragraph):
            style_name = flowable.style.name
            text = flowable.getPlainText().strip()
            if style_name == "H1":
                self.notify("TOCEntry", (0, text, self.page))
            elif style_name == "H2":
                self.notify("TOCEntry", (1, text, self.page))
            elif style_name in ("TableCaption", "FigureCaption"):
                self.notify("LOFTEntry", (0, text, self.page))


# ---------------------------------------------------------------------------
# UI / Layout Builders
# ---------------------------------------------------------------------------
def make_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    col_widths: Sequence[float],
    styles: dict[str, ParagraphStyle],
    center_cols: Sequence[int] = (),
    mono_cols: Sequence[int] = (),
    bold_cols: Sequence[int] = (0,),
) -> Table:
    header_row = [
        Paragraph(
            h,
            styles["CellHeaderCenter"] if i in center_cols else styles["CellHeader"],
        )
        for i, h in enumerate(headers)
    ]
    data = [header_row]
    for r in rows:
        row_cells = []
        for idx, val in enumerate(r):
            if idx in mono_cols and idx in center_cols:
                st = styles["CellMonoCenter"]
            elif idx in mono_cols:
                st = styles["CellMono"]
            elif idx in center_cols:
                st = styles["CellCenter"]
            elif idx in bold_cols:
                st = styles["CellBold"]
            else:
                st = styles["Cell"]
            row_cells.append(Paragraph(val, st))
        data.append(row_cells)

    tbl = Table(data, colWidths=list(col_widths), repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, SOFT_ROW]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, 0), 6),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
                ("TOPPADDING", (0, 1), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 1), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("LINEBELOW", (0, 0), (-1, 0), 1.2, TEAL),
                ("LINEBELOW", (0, 1), (-1, -1), 0.45, BORDER),
                ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
            ]
        )
    )
    return tbl


def make_callout(
    title: str,
    paragraphs: Sequence[str],
    styles: dict[str, ParagraphStyle],
    bg=TEAL_TINT,
    accent=TEAL,
    border_col=TEAL_BORDER,
) -> Table:
    inner = [Paragraph(title, styles["CalloutTitle"])]
    for p in paragraphs:
        inner.append(Paragraph(p, styles["CalloutBody"]))
    tbl = Table([[inner]], colWidths=[CONTENT_W])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("LINEBEFORE", (0, 0), (0, -1), 3.0, accent),
                ("LINEABOVE", (0, 0), (-1, 0), 0.5, border_col),
                ("LINEBELOW", (0, -1), (-1, -1), 0.5, border_col),
                ("LINEAFTER", (-1, 0), (-1, -1), 0.5, border_col),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    return tbl


def make_code_block(lines: Sequence[str], styles: dict[str, ParagraphStyle]) -> Table:
    formatted = []
    for line in lines:
        escaped = line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        # Preserve leading indentation and consecutive spaces inside ReportLab Paragraph
        escaped = escaped.replace("  ", "&nbsp;&nbsp;")
        if escaped.startswith(" "):
            escaped = "&nbsp;" + escaped[1:]
        formatted.append(escaped)
    html = "<br/>".join(formatted)
    tbl = Table([[Paragraph(html, styles["CodeBlock"])]], colWidths=[CONTENT_W])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), SOFT_ROW),
                ("LINEBEFORE", (0, 0), (0, -1), 2.5, NAVY),
                ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    return tbl


def bullet(text: str, styles: dict[str, ParagraphStyle]) -> Paragraph:
    return Paragraph(f'<font color="#0E7490">&#8226;</font>&nbsp;&nbsp;{text}', styles["BulletItem"])


# ---------------------------------------------------------------------------
# Vector Architecture Diagram (Gambar 1)
# ---------------------------------------------------------------------------
def _draw_arrow(
    d: Drawing,
    x1: float,
    y1: float,
    x2: float,
    y2: float,
    color=NAVY,
    width: float = 1.0,
    dashed: bool = False,
    head_len: float = 5.2,
    head_half_w: float = 2.6,
) -> None:
    dx = x2 - x1
    dy = y2 - y1
    dist = (dx * dx + dy * dy) ** 0.5
    if dist < 1e-6:
        return
    ux, uy = dx / dist, dy / dist
    line_end_x = x2 - ux * (head_len * 0.7)
    line_end_y = y2 - uy * (head_len * 0.7)

    line_kwargs = {"strokeColor": color, "strokeWidth": width}
    if dashed:
        line_kwargs["strokeDashArray"] = [2.5, 2.0]
    d.add(Line(x1, y1, line_end_x, line_end_y, **line_kwargs))

    px, py = -uy, ux
    base_x = x2 - ux * head_len
    base_y = y2 - uy * head_len
    d.add(
        Polygon(
            [
                x2,
                y2,
                base_x + px * head_half_w,
                base_y + py * head_half_w,
                base_x - px * head_half_w,
                base_y - py * head_half_w,
            ],
            fillColor=color,
            strokeColor=color,
            strokeWidth=0.2,
        )
    )


def _draw_module_box(
    d: Drawing,
    x: float,
    y: float,
    w: float,
    h: float,
    title: str,
    body_lines: Sequence[str],
    pill_text: str,
    header_color=NAVY,
    pill_color=TEAL,
) -> None:
    # Main card background
    d.add(
        Rect(
            x,
            y,
            w,
            h,
            rx=4,
            ry=4,
            fillColor=WHITE,
            strokeColor=colors.HexColor("#94A3B8"),
            strokeWidth=0.75,
        )
    )
    # Header strip
    hh = 15.5
    d.add(
        Rect(
            x,
            y + h - hh,
            w,
            hh,
            rx=3,
            ry=3,
            fillColor=header_color,
            strokeColor=header_color,
            strokeWidth=0.5,
        )
    )
    # Square off bottom corners of header strip
    d.add(
        Rect(
            x,
            y + h - hh,
            w,
            4,
            fillColor=header_color,
            strokeColor=header_color,
            strokeWidth=0,
        )
    )
    cx = x + w / 2.0
    d.add(
        String(
            cx,
            y + h - 11.2,
            title,
            fontName="Poppins-Bold",
            fontSize=7.2,
            fillColor=WHITE,
            textAnchor="middle",
        )
    )
    # Body lines
    start_y = y + h - hh - 10.5
    for idx, ln in enumerate(body_lines):
        d.add(
            String(
                cx,
                start_y - idx * 9.5,
                ln,
                fontName="Poppins",
                fontSize=6.4,
                fillColor=SLATE_INK,
                textAnchor="middle",
            )
        )
    # Artifact pill at bottom
    pill_pad = 5.0
    pill_h = 12.5
    pill_y = y + 4.0
    d.add(
        Rect(
            x + pill_pad,
            pill_y,
            w - 2 * pill_pad,
            pill_h,
            rx=2.5,
            ry=2.5,
            fillColor=ICE_FILL,
            strokeColor=BORDER,
            strokeWidth=0.45,
        )
    )
    d.add(
        String(
            cx,
            pill_y + 3.8,
            pill_text,
            fontName="Consolas-Bold",
            fontSize=5.9,
            fillColor=pill_color,
            textAnchor="middle",
        )
    )


def build_architecture_diagram() -> Drawing:
    W = 480.0
    H = 332.0
    d = Drawing(W, H)

    # ------------------------------------------------------------------
    # ZONE A: Deterministic Offline-First Core Pipeline (y = 144..330)
    # ------------------------------------------------------------------
    d.add(
        Rect(
            2,
            144,
            W - 4,
            186,
            rx=6,
            ry=6,
            fillColor=SOFT_ROW,
            strokeColor=NAVY,
            strokeWidth=0.9,
            strokeDashArray=[4, 2.5],
        )
    )
    d.add(
        String(
            12,
            317,
            "ZONA A: LAPISAN INTI DETERMINISTIK (OFFLINE-FIRST, READ-ONLY)",
            fontName="Poppins-Bold",
            fontSize=7.4,
            fillColor=NAVY,
        )
    )

    # Top input banner (left-aligned above 1. Collect & 3. Extract)
    d.add(
        Rect(
            12,
            286,
            258,
            22,
            rx=3.5,
            ry=3.5,
            fillColor=SKY_TINT,
            strokeColor=TEAL,
            strokeWidth=0.8,
        )
    )
    d.add(
        String(
            141,
            294.2,
            "Bukti Masukan (Read-Only): .pcap / .pcapng + TLS Key Log (opsional)",
            fontName="Poppins-SemiBold",
            fontSize=6.8,
            fillColor=NAVY,
            textAnchor="middle",
        )
    )

    # UTC & Case Directory banner (top right)
    d.add(
        Rect(
            282,
            286,
            186,
            22,
            rx=3.5,
            ry=3.5,
            fillColor=TEAL_TINT,
            strokeColor=TEAL,
            strokeWidth=0.7,
        )
    )
    d.add(
        String(
            375,
            294.2,
            "Normalisasi UTC | 1 Direktori Kasus",
            fontName="Poppins-SemiBold",
            fontSize=6.7,
            fillColor=TEAL,
            textAnchor="middle",
        )
    )

    # 4 Main Core Module Boxes (y = 198..266, h = 68)
    box_y = 198.0
    box_h = 68.0
    box_w = 102.0
    gap = 16.0
    xs = [12.0 + i * (box_w + gap) for i in range(4)]  # 12, 130, 248, 366

    # Input arrow into 1. Collect
    _draw_arrow(d, xs[0] + box_w / 2.0, 286, xs[0] + box_w / 2.0, box_y + box_h, color=TEAL, width=1.1)

    _draw_module_box(
        d,
        xs[0],
        box_y,
        box_w,
        box_h,
        "1. Collect",
        ["Validasi magic, capinfos,", "muat key log & salinan"],
        "manifest.json",
        header_color=NAVY,
    )
    _draw_module_box(
        d,
        xs[1],
        box_y,
        box_w,
        box_h,
        "3. Extract",
        ["Zeek JSON, tshark TLS,", "profil host & indeks"],
        "zeek/, hosts, sqlite",
        header_color=NAVY,
    )
    _draw_module_box(
        d,
        xs[2],
        box_y,
        box_w,
        box_h,
        "4. Detect",
        ["Beacon, DNS tunnel,", "eksfiltrasi & biner"],
        "alerts.json",
        header_color=NAVY,
    )
    _draw_module_box(
        d,
        xs[3],
        box_y,
        box_w,
        box_h,
        "5. Report",
        ["Linimasa UTC, filter", "Wireshark & PDF"],
        "timeline.html, .pdf",
        header_color=NAVY,
    )

    # Sequential arrows 1 -> 3 -> 4 -> 5
    mid_y = box_y + box_h / 2.0
    for i in range(3):
        _draw_arrow(d, xs[i] + box_w, mid_y, xs[i + 1], mid_y, color=NAVY, width=1.15)

    # Cross-cutting Module 2: Protect band (y = 152..180, h = 28)
    prot_y = 152.0
    prot_h = 28.0
    d.add(
        Rect(
            12,
            prot_y,
            456,
            prot_h,
            rx=3.5,
            ry=3.5,
            fillColor=TEAL_TINT,
            strokeColor=TEAL,
            strokeWidth=0.85,
        )
    )
    d.add(
        Rect(
            12,
            prot_y,
            78,
            prot_h,
            rx=3.0,
            ry=3.0,
            fillColor=NAVY,
            strokeColor=NAVY,
            strokeWidth=0.5,
        )
    )
    d.add(
        String(
            51,
            prot_y + 11.2,
            "2. Protect",
            fontName="Poppins-Bold",
            fontSize=7.4,
            fillColor=WHITE,
            textAnchor="middle",
        )
    )
    d.add(
        String(
            279,
            prot_y + 16.5,
            "SHA-256 Bukti Awal/Akhir & Seluruh Artefak  |  Append-Only Chained Log: custody.jsonl",
            fontName="Poppins-SemiBold",
            fontSize=6.6,
            fillColor=NAVY,
            textAnchor="middle",
        )
    )
    d.add(
        String(
            279,
            prot_y + 6.0,
            "Verifikasi Mandiri (LULUS / GAGAL) atas Bukti Asli, Log Ekstraksi, Trace Agen, dan Laporan Akhir",
            fontName="Poppins",
            fontSize=6.2,
            fillColor=MUTED_SLATE,
            textAnchor="middle",
        )
    )

    # Dashed audit arrows between Core Boxes and 2. Protect
    _draw_arrow(d, xs[0] + box_w / 2.0, box_y, xs[0] + box_w / 2.0, prot_y + prot_h, color=TEAL, width=0.85, dashed=True)
    _draw_arrow(d, xs[1] + box_w / 2.0, box_y, xs[1] + box_w / 2.0, prot_y + prot_h, color=TEAL, width=0.85, dashed=True)
    _draw_arrow(d, xs[2] + box_w / 2.0, box_y, xs[2] + box_w / 2.0, prot_y + prot_h, color=TEAL, width=0.85, dashed=True)
    # Verification status UP to 5. Report
    _draw_arrow(d, xs[3] + box_w / 2.0, prot_y + prot_h, xs[3] + box_w / 2.0, box_y, color=NAVY, width=0.95, dashed=True)
    d.add(
        String(
            xs[3] + box_w / 2.0 + 5.5,
            prot_y + prot_h + 6.5,
            "LULUS/GAGAL",
            fontName="Poppins-SemiBold",
            fontSize=5.6,
            fillColor=NAVY,
        )
    )

    # ------------------------------------------------------------------
    # INTER-ZONE CORRIDOR (y = 118..144)
    # ------------------------------------------------------------------
    # 1. Read-only artifacts DOWN into 5b-1 Agent
    _draw_arrow(d, 30, 144, 30, 118, color=TEAL, width=1.05)
    d.add(
        String(
            35,
            128.5,
            "Artefak read-only",
            fontName="Poppins-SemiBold",
            fontSize=6.0,
            fillColor=NAVY,
        )
    )

    # 2. Agent trace UP into 2. Protect
    _draw_arrow(d, 134, 118, 134, 152, color=TEAL, width=0.9, dashed=True)
    d.add(
        String(
            139,
            128.5,
            "Hash trace -> Protect",
            fontName="Poppins-SemiBold",
            fontSize=6.0,
            fillColor=TEAL,
        )
    )

    # 3. Ground truth DOWN into 5b-2 Citation Verifier
    _draw_arrow(d, 244, 144, 244, 118, color=NAVY, width=0.9, dashed=True)
    d.add(
        String(
            249,
            128.5,
            "Acuan uid/frame/SHA",
            fontName="Poppins-SemiBold",
            fontSize=6.0,
            fillColor=NAVY,
        )
    )

    # 4. Verified output UP into 5. Report
    _draw_arrow(d, 417, 118, 417, 144, color=NAVY, width=1.15)
    d.add(
        String(
            411,
            128.5,
            "Temuan -> 5. Report",
            fontName="Poppins-SemiBold",
            fontSize=6.0,
            fillColor=NAVY,
            textAnchor="end",
        )
    )

    # ------------------------------------------------------------------
    # ZONE B: Layer 5b Evidence-Grounded Forensic Triage Agent (y = 4..118)
    # ------------------------------------------------------------------
    d.add(
        Rect(
            2,
            4,
            W - 4,
            114,
            rx=6,
            ry=6,
            fillColor=TEAL_TINT,
            strokeColor=TEAL,
            strokeWidth=0.9,
            strokeDashArray=[4, 2.5],
        )
    )
    d.add(
        String(
            12,
            105,
            "ZONA B: LAPISAN 5b (OPSIONAL) | EVIDENCE-GROUNDED FORENSIC TRIAGE AGENT (--ai-mode local | api | off)",
            fontName="Poppins-Bold",
            fontSize=6.9,
            fillColor=TEAL,
        )
    )

    b_y = 33.0
    b_h = 66.0
    # 3 horizontal boxes across 456pt: 152 + 16 + 150 + 16 + 122 = 456
    bx1, bw1 = 12.0, 152.0
    bx2, bw2 = 180.0, 150.0
    bx3, bw3 = 346.0, 122.0

    _draw_module_box(
        d,
        bx1,
        b_y,
        bw1,
        b_h,
        "5b-1. Forensic Triage Agent",
        ["Loop tool read-only (maks 8 iter.)", "5 tool: alerts, host, zeek, paket, http", "Ollama lokal (default) / API opt-in"],
        "agent_trace.jsonl",
        header_color=TEAL,
        pill_color=NAVY,
    )
    _draw_module_box(
        d,
        bx2,
        b_y,
        bw2,
        b_h,
        "5b-2. Citation Verifier",
        ["Gerbang validasi deterministik", "Cek uid, frame.number, IP, SHA", "Tolak / tandai klaim tak cocok"],
        "agent_findings.json",
        header_color=NAVY,
        pill_color=TEAL,
    )
    _draw_module_box(
        d,
        bx3,
        b_y,
        bw3,
        b_h,
        "5b-3. Sintesis & Q&A",
        ["Narasi kill-chain ATT&CK", "Tanya jawab interaktif", "Filter frame.number"],
        "Lampiran 5. Report",
        header_color=TEAL,
        pill_color=NAVY,
    )

    b_mid = b_y + b_h / 2.0
    _draw_arrow(d, bx1 + bw1, b_mid, bx2, b_mid, color=NAVY, width=1.1)
    _draw_arrow(d, bx2 + bw2, b_mid, bx3, b_mid, color=NAVY, width=1.1)

    # Bottom auto-fallback badge
    d.add(
        Rect(
            12,
            10,
            456,
            16,
            rx=3,
            ry=3,
            fillColor=WHITE,
            strokeColor=TEAL,
            strokeWidth=0.65,
        )
    )
    d.add(
        String(
            240,
            15.5,
            "Auto-Fallback (--ai-mode off / model luring tidak aktif): Zona B dilewati otomatis, Zona A tetap selesai 100% luring.",
            fontName="Poppins-Medium",
            fontSize=6.4,
            fillColor=NAVY,
            textAnchor="middle",
        )
    )

    return d


# ---------------------------------------------------------------------------
# Story Content
# ---------------------------------------------------------------------------
def build_story(styles: dict[str, ParagraphStyle]) -> list:
    story = []

    # =========================================================================
    # PAGE 1: COVER PAGE
    # =========================================================================
    story.append(Spacer(1, 22))
    story.append(
        Paragraph(
            "INSTITUT TEKNOLOGI SEPULUH NOPEMBER &nbsp;&bull;&nbsp; FTEIC &nbsp;&bull;&nbsp; SARJANA TEKNOLOGI INFORMASI",
            styles["CoverEyebrow"],
        )
    )
    story.append(Spacer(1, 14))

    # Crisp classification bar
    tag_tbl = Table(
        [[Paragraph("RENCANA PROYEK AKHIR &nbsp;|&nbsp; DIGITAL FORENSICS (ET234712)", styles["CoverTag"])]],
        colWidths=[PAGE_W - 44 * mm],
    )
    tag_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), TEAL_TINT),
                ("LINEBEFORE", (0, 0), (0, -1), 3.0, TEAL),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("RIGHTPADDING", (0, 0), (-1, -1), 9),
            ]
        )
    )
    story.append(tag_tbl)
    story.append(Spacer(1, 16))

    story.append(Paragraph("Network Forensics Pipeline", styles["CoverTitle"]))
    story.append(
        Paragraph(
            "Rekonstruksi Linimasa Serangan Berbasis Bukti Jaringan Deterministik "
            "dengan Lapisan Evidence-Grounded Forensic Triage Agent",
            styles["CoverSubtitle"],
        )
    )

    # Accent divider
    div = Drawing(PAGE_W - 44 * mm, 6)
    div.add(Line(0, 3, PAGE_W - 44 * mm, 3, strokeColor=BORDER, strokeWidth=0.75))
    div.add(Line(0, 3, 96, 3, strokeColor=TEAL, strokeWidth=2.2))
    story.append(div)
    story.append(Spacer(1, 16))

    # Metadata panel
    meta_rows = [
        ("Mata Kuliah", "Digital Forensics (ET234712)"),
        ("Program Studi", "Sarjana Teknologi Informasi, FTEIC, Institut Teknologi Sepuluh Nopember"),
        ("Semester", "Gasal 2026/2027"),
        (
            "Dosen Pengampu",
            "Dr. Ir. Henning Titi Ciptaningtyas, S.Kom., M.Kom. dan Deka Julian Arrizki, S.Kom., M.Kom.",
        ),
        (
            "Topik Proyek",
            "Proyek 5: Network Forensics Pipeline (dengan Evidence-Grounded Forensic Triage Agent)",
        ),
        ("Kelompok", "Kelompok 3"),
        ("Tanggal Penyusunan", "7 Desember 2026"),
    ]
    cover_w = PAGE_W - 44 * mm
    meta_data = [
        [Paragraph(k, styles["CoverMetaLabel"]), Paragraph(v, styles["CoverMetaVal"])]
        for k, v in meta_rows
    ]
    meta_tbl = Table(meta_data, colWidths=[116, cover_w - 116])
    meta_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), SOFT_ROW),
                ("BOX", (0, 0), (-1, -1), 0.7, BORDER),
                ("LINEBELOW", (0, 0), (-1, -2), 0.4, BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5.5),
                ("LEFTPADDING", (0, 0), (-1, -1), 9),
                ("RIGHTPADDING", (0, 0), (-1, -1), 9),
            ]
        )
    )
    story.append(meta_tbl)
    story.append(Spacer(1, 20))

    # Kelompok 3 Team Table
    story.append(Paragraph("Tim Penyusun: Kelompok 3", styles["CoverSectionTitle"]))
    team_headers = ["No.", "Nama Lengkap", "NRP", "Alokasi Awal Domain Modul"]
    team_rows = [
        ["1", "Mochammad Atha Tajuddin", "5027241093", "Modul 1 &amp; 3: Collect &amp; Extract"],
        ["2", "Oscaryavat Viryavan", "5027241053", "Modul 4: Detect &amp; Evaluasi Ground Truth"],
        ["3", "Nisrina Atiqah Dwiputri Ridzki", "5027231075", "Modul 2 &amp; 5: Protect, Report &amp; CLI"],
        ["4", "Arya Bisma Putra Refman", "5027241036", "Lapisan 5b: Forensic Triage Agent &amp; Verifier"],
    ]
    team_tbl = make_table(
        team_headers,
        team_rows,
        [32, 158, 74, cover_w - 264],
        styles,
        center_cols=(0, 2),
        mono_cols=(2,),
        bold_cols=(1,),
    )
    story.append(team_tbl)
    story.append(Spacer(1, 18))

    story.append(
        Paragraph(
            "<b>Ringkasan Rancangan:</b> Dokumen ini merumuskan arsitektur, kontrak data, pembagian peran, "
            "matriks pengujian, dan jadwal implementasi sepuluh hari untuk perangkat lunak forensik jaringan "
            "luring yang memproses berkas bukti <font name='Consolas' size='8.1'>.pcap</font>/<font name='Consolas' size='8.1'>.pcapng</font> "
            "secara deterministik serta menyediakan lapisan agen triase berbasis bukti dengan verifikasi sitasi otomatis.",
            styles["CoverAbstract"],
        )
    )

    # Switch to ContentPage for Page 2+
    story.append(NextPageTemplate("ContentPage"))
    story.append(PageBreak())

    # =========================================================================
    # PAGE 2: DAFTAR ISI & DAFTAR GAMBAR DAN TABEL
    # =========================================================================
    compact_toc_style = TableStyle(
        [
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 1.4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 1.4),
        ]
    )

    story.append(SectionHeading("Daftar Isi", styles["H1Plain"]))
    story.append(Spacer(1, 2))

    toc = TableOfContents(
        notifyKind="TOCEntry",
        dotsMinLevel=0,
        rightColumnWidth=28,
        tableStyle=compact_toc_style,
    )
    toc.levelStyles = [styles["TOC1"], styles["TOC2"]]
    story.append(toc)

    story.append(Spacer(1, 10))
    story.append(SectionHeading("Daftar Gambar dan Tabel", styles["H1Plain"]))
    story.append(Spacer(1, 2))

    loft = TableOfContents(
        notifyKind="LOFTEntry",
        dotsMinLevel=0,
        rightColumnWidth=28,
        tableStyle=compact_toc_style,
    )
    loft.levelStyles = [styles["LOFT"]]
    story.append(loft)

    story.append(PageBreak())

    # =========================================================================
    # BAB 1: RINGKASAN EKSEKUTIF
    # =========================================================================
    story.append(SectionHeading("1. Ringkasan Eksekutif", styles["H1"]))
    story.append(
        Paragraph(
            "Analisis lalu lintas jaringan secara manual atas berkas rekaman paket sering memakan waktu lama, "
            "rentan terhadap perbedaan interpretasi antar analis, dan sulit direproduksi pada saat verifikasi bukti. "
            "Untuk menjawab persoalan tersebut dalam Proyek Akhir mata kuliah Digital Forensics (ET234712), Kelompok 3 "
            "merancang <b>Network Forensics Pipeline</b> (Proyek 5) yang mengolah rekaman lalu lintas jaringan berformat "
            f"{code('.pcap')} atau {code('.pcapng')} beserta berkas TLS key log apabila tersedia, menjadi satu linimasa serangan "
            "dalam zona waktu UTC dan laporan investigasi yang menautkan setiap temuan ke bukti paket aslinya [1].",
            styles["Body"],
        )
    )
    story.append(
        Paragraph(
            "Arsitektur sistem terdiri atas dua lapisan yang terpisah secara tegas. Pertama, <b>Lapisan Inti Deterministik</b> "
            "yang mencakup lima modul berurutan sesuai spesifikasi proyek, yaitu Collect, Protect, Extract, Detect, dan Report [1]. "
            "Seluruh tahapan inti berjalan seratus persen secara luring (offline-first), membuka bukti asli dalam mode hanya baca, "
            "menjaga rantai penguasaan bukti berbasis SHA-256 sesuai prinsip RFC 3227 [8], dan menghasilkan alert berbasis aturan "
            "yang dapat dijelaskan sampai ke nomor paket dan pengenal koneksi Zeek. Kedua, <b>Lapisan 5b: Evidence-Grounded "
            "Forensic Triage Agent</b> beserta <b>Deterministic Citation Verifier</b> yang bersifat opsional dan dikendalikan lewat "
            f"opsi {code('--ai-mode')}. Lapisan ini membaca artefak deterministik secara read-only untuk menyusun sintesis kill-chain "
            "berpeta MITRE ATT&amp;CK serta mendukung tanya jawab forensik interaktif, dengan seluruh sitasi diverifikasi secara "
            "programatis sebelum ditampilkan pada laporan.",
            styles["Body"],
        )
    )
    story.append(
        Paragraph(
            "Pengembangan dilaksanakan oleh empat anggota Kelompok 3 dengan pembagian beban kerja seimbang (~25% per "
            "anggota) pada empat domain rekayasa yang saling ortogonal: akuisisi dan ekstraksi (Modul 1 dan 3), deteksi "
            "dan evaluasi ground truth (Modul 4), proteksi integritas, pelaporan, serta orkestrator CLI (Modul 2 dan 5), "
            "dan lapisan agen triase forensik beserta verifikator sitasi (Lapisan 5b). Seluruh modul dikawal mekanisme "
            "telaah silang melingkar. Luaran utama sistem meliputi arsip integritas "
            f"{code('custody.jsonl')}, berkas deteksi {code('alerts.json')}, dasbor HTML luring {code('timeline.html')}, "
            f"laporan otomatis {code('report.pdf')}, serta jejak dan hasil triase terverifikasi "
            f"({code('agent_trace.jsonl')} dan {code('agent_findings.json')}) apabila lapisan agen diaktifkan. "
            "Pada demonstrasi Week 16, seluruh pipeline dijalankan lewat satu perintah pada rekaman publik baru yang belum "
            "pernah dianalisis tim sebelumnya [1].",
            styles["Body"],
        )
    )
    story.append(Spacer(1, 2))
    story.append(
        make_callout(
            "Tiga Prinsip Pagar Forensik Sistem",
            [
                "<b>1. Integritas Bukti Mutlak:</b> Bukti asli dibuka hanya baca, disalin ke ruang kerja setelah hash SHA-256 "
                "awal dicatat, dan diverifikasi ulang pada akhir eksekusi dengan log berantai hash.",
                "<b>2. Inti Deterministik dan Mandiri Luring:</b> Modul 1 sampai 5 tidak bergantung pada koneksi internet maupun "
                "model bahasa; setiap alert berasal dari aturan eksplisit yang tertaut ke nomor paket dan uid Zeek.",
                "<b>3. Sintesis AI Berbasis Bukti Terverifikasi:</b> Lapisan agen hanya mengakses tool read-only, mencatat "
                "seluruh jejak panggilan ke dalam rantai hash, dan melewati verifikasi sitasi deterministik sebelum tampil.",
            ],
            styles,
        )
    )

    # =========================================================================
    # BAB 2: TUJUAN, RUANG LINGKUP, DAN PRINSIP FORENSIK
    # =========================================================================
    story.append(SectionHeading("2. Tujuan, Ruang Lingkup, dan Prinsip Forensik", styles["H1"]))
    story.append(
        Paragraph(
            "Proyek ini bertujuan membangun perangkat lunak forensik jaringan yang mengubah rekaman paket mentah menjadi "
            "rekonstruksi kronologis serangan yang dapat diverifikasi secara independen. Secara spesifik, sistem ditargetkan "
            "untuk mencapai empat sasaran teknis berikut:",
            styles["Body"],
        )
    )
    story.append(
        bullet(
            "<b>Rekonstruksi Sesi dan Artefak:</b> Membangun ulang sesi HTTP, DNS, dan HTTPS yang telah didekripsi "
            "(bila TLS key log tersedia) menggunakan Zeek dan tshark, lengkap dengan profil host dan hash objek terekspor [1][2][3].",
            styles,
        )
    )
    story.append(
        bullet(
            "<b>Deteksi Indikator Serangan Deterministik:</b> Mengidentifikasi aktivitas beacon command-and-control (C2), "
            "DNS tunneling, eksfiltrasi data, serta unduhan berkas eksekusi atau sertifikat TLS yang janggal melalui aturan "
            "dengan ambang yang dapat dikonfigurasi [1].",
            styles,
        )
    )
    story.append(
        bullet(
            "<b>Pelaporan Linimasa UTC Terpadu:</b> Menyajikan seluruh kejadian penting dalam satu linimasa UTC pada dasbor "
            "HTML luring dan laporan PDF otomatis yang menyertakan filter Wireshark siap salin dan status verifikasi integritas.",
            styles,
        )
    )
    story.append(
        bullet(
            "<b>Triase Berbantuan Agen yang Terverifikasi:</b> Menyediakan korelasi kill-chain MITRE ATT&amp;CK dan fitur tanya "
            "jawab forensik berbasis bukti tanpa mengorbankan reproduksibilitas, privasi bukti, maupun keandalan luring.",
            styles,
        )
    )

    story.append(Paragraph("2.1 Batasan Ruang Lingkup", styles["H2"]))
    story.append(
        Paragraph(
            "Ruang lingkup proyek mencakup analisis luring atas berkas bukti berformat "
            f"{code('.pcap')} dan {code('.pcapng')}, protokol utama HTTP, DNS, dan TLS, deteksi berbasis aturan dengan konfigurasi "
            "eksternal, ekstraksi objek HTTP, pembangunan indeks paket SQLite, pelaporan HTML/PDF mandiri, serta lapisan agen "
            "triase pascadeteksi yang dikendalikan verifikator sitasi deterministik. Penangkapan paket secara langsung "
            "(live packet capture), analisis balik biner malware secara dinamis, dan penggunaan model pembelajaran mesin sebagai "
            "mesin klasifikasi primer berada di luar ruang lingkup. Deteksi primer tetap berbasis aturan agar hasilnya deterministik "
            "pada rekaman asing dan alasan setiap temuan dapat dipertanggungjawabkan langsung pada tingkat paket.",
            styles["Body"],
        )
    )

    story.append(Paragraph("2.2 Landasan Prinsip Forensik (RFC 3227)", styles["H2"]))
    story.append(
        Paragraph(
            "Seluruh tahapan penanganan bukti dirancang selaras dengan pedoman RFC 3227 (Guidelines for Evidence Collection "
            "and Archiving, BCP 55) [8]. Berkas bukti asli tidak pernah dimodifikasi atau ditulis ulang oleh program; seluruh "
            "pemrosesan dijalankan pada salinan kerja di direktori kasus terpisah setelah hash SHA-256 bukti asli dicatat. "
            "Setiap tindakan pemrosesan dicatat pada berkas "
            f"{code('custody.jsonl')} berformat append-only yang saling merantai menggunakan hash entri sebelumnya. "
            "Seluruh stempel waktu dinormalisasi ke UTC (ISO 8601) disertai pencatatan selisih jam sistem lokal terhadap UTC "
            "sebagaimana disarankan RFC 3227 [8], sehingga urutan kejadian tetap konsisten saat ditelaah di mesin berbeda.",
            styles["Body"],
        )
    )

    # =========================================================================
    # BAB 3: KRITERIA KEBERHASILAN DAN STANDAR KUALITAS SISTEM
    # =========================================================================
    story.append(SectionHeading("3. Kriteria Keberhasilan dan Standar Kualitas Sistem", styles["H1"]))
    story.append(
        Paragraph(
            "Keberhasilan implementasi Network Forensics Pipeline diukur berdasarkan lima dimensi kualitas rekayasa yang "
            "mencakup keandalan prosedur forensik, akurasi deteksi pada rekaman uji, keterlacakan laporan, keterverifikasian "
            "lapisan agen, serta penguasaan teknis setiap anggota tim [1]. Tabel 1 merinci standar teknis dan bukti verifikasi "
            "yang ditetapkan Kelompok 3 sebagai acuan pengembangan hingga demonstrasi akhir.",
            styles["Body"],
        )
    )
    story.append(
        Paragraph("Tabel 1. Kriteria Keberhasilan dan Standar Kualitas Sistem", styles["TableCaption"])
    )
    t1_headers = ["Dimensi Kualitas", "Sasaran Rekayasa", "Implementasi dan Bukti Verifikasi"]
    t1_rows = [
        [
            "Kepatuhan Prosedur dan Integritas Bukti",
            "Pipeline berjalan otomatis pada bukti baru tanpa mengubah berkas asli sedikit pun [1][8].",
            f"Eksekusi satu perintah tanpa konfigurasi manual; bukti dibuka read-only dan diproses pada salinan kerja; "
            f"perbandingan SHA-256 pra/pasca-analisis menghasilkan status {code('LULUS')} pada {code('custody.jsonl')}; "
            "lulus uji minimal lima rekaman latihan termasuk skenario tanpa key log dan berkas ~20 MB.",
        ],
        [
            "Akurasi Deteksi dan Rekonstruksi Artefak",
            "Temuan host terinfeksi, domain berbahaya, payload, dan pola serangan sesuai kunci jawaban latihan publik [1][7].",
            f"Modul Extract membangun profil host otomatis ({code('hosts.json')}) dan mengekspor objek HTTP beserta hash; "
            "ambang empat detektor dituning pada data latihan dan divalidasi terpisah pada rekaman asing dengan target "
            "internal kecocokan indikator inti minimal 90%.",
        ],
        [
            "Kualitas Laporan dan Keterlacakan Bukti",
            "Setiap temuan pada dasbor dan laporan dapat ditelusuri langsung ke paket dan log aslinya [1].",
            f"Laporan PDF dan dasbor HTML luring dibangkitkan otomatis dari {code('alerts.json')}; setiap temuan memuat "
            f"waktu UTC, host terlibat, alasan deteksi, {code('zeek_uid')}, {code('frame.number')}, filter Wireshark siap "
            "salin, status verifikasi hash, serta lampiran rantai penguasaan bukti.",
        ],
        [
            "Keterverifikasian Sintesis Agen Forensik",
            "Narasi kill-chain dan jawaban Q&amp;A bebas halusinasi sitasi, menjaga privasi bukti, dan aman bila luring.",
            f"Lapisan 5b memakai 5 tool read-only (maks 8 iterasi), mencatat {code('agent_trace.jsonl')} ke dalam rantai "
            "SHA-256, memvalidasi seluruh sitasi via Deterministic Citation Verifier, mengutamakan Ollama lokal, dan "
            f"otomatis beralih ke {code('--ai-mode off')} apabila model tidak tersedia.",
        ],
        [
            "Penguasaan Teknis dan Kolaborasi Tim",
            "Setiap anggota menguasai kode modulnya dan kontribusi tercatat transparan pada riwayat Git [1].",
            "Pengembangan pada repositori GitHub privat dengan cabang per modul, pull request bertelaah silang melingkar, "
            "dokumen ringkas satu halaman per modul, pemenuhan checkpoint Week 15, serta latihan tanya jawab teknis.",
        ],
    ]
    story.append(make_table(t1_headers, t1_rows, [98, 134, CONTENT_W - 232], styles, bold_cols=(0,)))

    # =========================================================================
    # BAB 4: ARSITEKTUR SISTEM DAN KONTRAK DATA
    # =========================================================================
    story.append(SectionHeading("4. Arsitektur Sistem dan Kontrak Data", styles["H1"]))
    story.append(
        Paragraph(
            "Arsitektur Network Forensics Pipeline memisahkan secara fisik dan logis antara pemrosesan bukti inti yang "
            "deterministik (Zona A) dengan lapisan triase berbantuan agen LLM yang bersifat opsional (Zona B). Seluruh berkas "
            "keluaran ditulis ke dalam satu direktori kasus baru agar bukti masukan tidak pernah tersentuh. Modul 2 (Protect) "
            "bekerja lintas tahap untuk menghitung hash SHA-256 bukti asli, artefak ekstraksi, berkas deteksi, jejak panggilan "
            "agen, hingga laporan akhir, lalu mencatat setiap kejadian secara berantai pada "
            f"{code('custody.jsonl')}. Gambar 1 memperlihatkan alur data menyeluruh dari kedua zona tersebut.",
            styles["Body"],
        )
    )

    # Keep Gambar 1 and its caption together on one page
    story.append(
        KeepTogether(
            [
                Spacer(1, 3),
                build_architecture_diagram(),
                Paragraph(
                    "Gambar 1. Arsitektur Network Forensics Pipeline (Zona A Deterministik) dan "
                    "Lapisan 5b Evidence-Grounded Forensic Triage Agent (Zona B Opsional)",
                    styles["FigureCaption"],
                ),
            ]
        )
    )

    story.append(
        Paragraph(
            "Untuk menjamin pengoperasian yang konsisten baik saat pengujian maupun demonstrasi, seluruh pipeline "
            "diorkestrasi melalui satu antarmuka baris perintah (CLI) dengan tiga subperintah utama sebagai berikut:",
            styles["Body"],
        )
    )
    story.append(
        make_code_block(
            [
                "# 1. Jalankan pipeline (default --ai-mode local, fallback otomatis ke off bila Ollama mati)",
                "python -m nfp run --pcap evidence/case.pcapng [--keylog evidence/sslkeys.log] \\",
                "                  --out cases/case_01 --ai-mode local",
                "# 2. Memverifikasi integritas bukti asli dan rantai hash custody.jsonl secara mandiri",
                "python -m nfp verify --case cases/case_01",
                "# 3. Tanya jawab forensik berbasis bukti terverifikasi atas direktori kasus",
                'python -m nfp ask --case cases/case_01 --query "Host mana yang pertama mengunduh payload?"',
            ],
            styles,
        )
    )
    story.append(Spacer(1, 5))

    story.append(
        Paragraph(
            "Antarmuka antarmodul ditetapkan berbasis berkas terstruktur dengan skema JSON dan SQLite yang dibekukan pada "
            "Hari 2 (Tabel 2). Dengan kontrak data yang eksplisit ini, setiap anggota dapat membangun dan menguji modulnya "
            "secara paralel menggunakan berkas sampel (fixture), sehingga tahap integrasi pada Hari 8 berjalan terprediksi.",
            styles["Body"],
        )
    )
    story.append(Paragraph("Tabel 2. Kontrak Data Antarmodul dan Lapisan Agen", styles["TableCaption"]))
    t2_headers = ["Berkas / Direktori", "Ditulis Oleh", "Dibaca Oleh", "Isi Pokok dan Skema Utama"]
    t2_rows = [
        [
            "manifest.json",
            "Modul 1 (Collect)",
            "Modul 2, 3, 5",
            "Nama berkas, ukuran, format (pcap/pcapng), jumlah paket, rentang waktu UTC, selisih jam lokal, status key log.",
        ],
        [
            "custody.jsonl",
            "Modul 2 (Protect)",
            "Modul 5, Verifier",
            "Entri JSON per baris (append-only): waktu UTC ISO 8601, aksi, modul, jalur berkas, SHA-256, versi alat, prev_hash.",
        ],
        [
            "zeek/*.log (JSON)",
            "Modul 3 (Extract)",
            "Modul 4, Lapisan 5b",
            "Log terstruktur conn.log, dns.log, http.log, ssl.log, dan files.log dalam format JSON bertanda waktu UTC.",
        ],
        [
            "hosts.json",
            "Modul 3 (Extract)",
            "Modul 4, 5, Lapisan 5b",
            "Profil setiap host: alamat IP, alamat MAC, nama host (DHCP/NetBIOS/Kerberos), daftar User-Agent, peran trafik.",
        ],
        [
            "http_objects/",
            "Modul 3 (Extract)",
            "Modul 4, Lapisan 5b",
            "Objek HTTP/HTTPS terekspor (ekstensi netral .bin.quarantine) beserta indeks metadata MIME, ukuran, dan SHA-256.",
        ],
        [
            "packets.sqlite",
            "Modul 3 (Extract)",
            "Modul 4, Lapisan 5b",
            "Indeks paket sekali bangun: frame.number, ts_utc, src_ip, dst_ip, src_port, dst_port, proto untuk pencarian cepat.",
        ],
        [
            "alerts.json",
            "Modul 4 (Detect)",
            "Modul 5, Lapisan 5b",
            "Daftar temuan deterministik: alert_id, jenis, skor/keparahan, host, waktu awal/akhir UTC, alasan, zeek_uid, frame.number.",
        ],
        [
            "agent_trace.jsonl",
            "Lapisan 5b (Agent)",
            "Modul 2, Audit",
            "Rekaman lengkap setiap iterasi tool-calling (nama tool, argumen, ringkasan hasil, stempel UTC); di-hash Modul 2.",
        ],
        [
            "agent_findings.json",
            "Lapisan 5b (Verifier)",
            "Modul 5 (Report)",
            "Narasi kill-chain berpeta MITRE ATT&amp;CK, sitasi terverifikasi (uid, frame, IP, SHA-256), dan status klaim tertolak.",
        ],
        [
            "timeline.html, report.pdf",
            "Modul 5 (Report)",
            "Analis dan Dosen",
            "Dasbor linimasa UTC luring interaktif serta laporan investigasi PDF lengkap dengan bukti dan status verifikasi hash.",
        ],
    ]
    story.append(
        make_table(
            t2_headers,
            t2_rows,
            [98, 76, 78, CONTENT_W - 252],
            styles,
            mono_cols=(0,),
            bold_cols=(),
        )
    )

    # =========================================================================
    # BAB 5: RANCANGAN MODUL DAN LAPISAN AGEN FORENSIK
    # =========================================================================
    story.append(SectionHeading("5. Rancangan Modul dan Lapisan Agen Forensik", styles["H1"]))
    story.append(
        Paragraph(
            "Bagian ini merinci masukan, mekanisme pemrosesan, keluaran, perangkat pendukung, serta kriteria penyelesaian "
            "untuk lima modul inti dan Lapisan 5b secara berurutan mengikuti alur pipeline. Setiap subbagian mencantumkan "
            "penanggung jawab domain beserta ruang lingkup direktori pada repositori tim.",
            styles["Body"],
        )
    )

    # 5.1 Collect
    story.append(Paragraph("5.1 Modul 1: Collect", styles["H2"]))
    story.append(
        Paragraph(
            f"<b>Penanggung jawab:</b> Mochammad Atha Tajuddin ({code('5027241093')}) &nbsp;|&nbsp; "
            f"<b>Ruang lingkup:</b> {code('src/nfp/collect/')}",
            styles["SubLabel"],
        )
    )
    story.append(
        Paragraph(
            f"Modul 1 menerima berkas bukti {code('.pcap')} atau {code('.pcapng')} serta berkas TLS key log opsional. "
            f"Validasi format dilakukan dengan memeriksa magic number berkas ({code('0xa1b2c3d4')}/{code('0xd4c3b2a1')} "
            f"untuk pcap dan {code('0x0a0d0d0a')} untuk pcapng), dilanjutkan pembacaan ringkasan jumlah paket dan rentang "
            f"waktu UTC menggunakan {code('capinfos')}. Modul turut memeriksa keberadaan Decryption Secrets Block (DSB) "
            "tertanam dalam pcapng yang didukung Wireshark sejak versi 3.0 [3] serta memuat key log eksternal bila tersedia. "
            "Berkas bukti asli hanya dibuka dalam mode baca; salinan kerja ke direktori kasus baru dibuat setelah Modul 2 "
            f"mencatat hash SHA-256 awal [8]. Keluaran modul berupa {code('manifest.json')}. Kriteria selesai: kedua format "
            "terbaca otomatis, berkas rusak ditolak dengan pesan galat eksplisit, dan hash bukti asli identik sebelum maupun "
            "sesudah eksekusi.",
            styles["Body"],
        )
    )

    # 5.2 Protect
    story.append(Paragraph("5.2 Modul 2: Protect", styles["H2"]))
    story.append(
        Paragraph(
            f"<b>Penanggung jawab:</b> Nisrina Atiqah Dwiputri Ridzki ({code('5027231075')}) &nbsp;|&nbsp; "
            f"<b>Ruang lingkup:</b> {code('src/nfp/protect/')}",
            styles["SubLabel"],
        )
    )
    story.append(
        Paragraph(
            f"Modul 2 memanfaatkan pustaka standar Python ({code('hashlib')} dan {code('json')}) untuk menghitung digest "
            "SHA-256 atas bukti asli, berkas key log, seluruh keluaran artefak Modul 1, 3, 4, dan 5, serta jejak panggilan "
            f"agen ({code('agent_trace.jsonl')}) dari Lapisan 5b. Setiap tindakan pemrosesan direkam ke "
            f"{code('custody.jsonl')} secara append-only dengan memuat waktu UTC ISO 8601, jenis tindakan, modul pelaksana, "
            f"jalur berkas, nilai SHA-256, versi alat, serta {code('prev_hash')} (hash SHA-256 baris sebelumnya) sehingga "
            "membentuk rantai integritas kriptografis [8]. Pada akhir pipeline, modul menghitung ulang hash bukti asli dan "
            f"memverifikasi keutuhan rantai untuk menetapkan status {code('LULUS')} atau {code('GAGAL')}. Kriteria selesai: "
            f"subperintah {code('nfp verify')} berjalan mandiri dan mendeteksi perubahan satu byte pada bukti maupun "
            "manipulasi satu entri pada rantai log.",
            styles["Body"],
        )
    )

    # 5.3 Extract
    story.append(Paragraph("5.3 Modul 3: Extract", styles["H2"]))
    story.append(
        Paragraph(
            f"<b>Penanggung jawab:</b> Mochammad Atha Tajuddin ({code('5027241093')}) &nbsp;|&nbsp; "
            f"<b>Ruang lingkup:</b> {code('src/nfp/extract/')}, {code('Dockerfile')}",
            styles["SubLabel"],
        )
    )
    story.append(
        Paragraph(
            "Modul 3 menerima salinan kerja rekaman dan berkas key log (bila tersedia) dari Modul 1, lalu memadukan Zeek, "
            "tshark, dan Python di dalam lingkungan kontainer seragam untuk membangun artefak terstruktur. Zeek dijalankan "
            f"dalam mode luring untuk menghasilkan {code('conn.log')}, {code('dns.log')}, {code('http.log')}, "
            f"{code('ssl.log')}, dan {code('files.log')} dalam format JSON (opsi {code('LogAscii::use_json=T')} yang "
            "diverifikasi pada versi Zeek terpasang) [2], dengan seluruh stempel waktu diseragamkan ke UTC.",
            styles["Body"],
        )
    )
    story.append(
        Paragraph(
            f"Apabila TLS key log eksternal tersedia atau DSB tertanam ditemukan, {code('tshark')} dijalankan dengan opsi "
            f"{code('-o tls.keylog_file:<path>')} [4] dan {code('--export-objects http,<dir>')} untuk mendekripsi sesi HTTPS "
            "serta mengekspor objek web. Mekanisme key log tetap dapat mendekripsi sesi berpertukaran kunci Diffie-Hellman "
            "(DHE/ECDHE) karena rahasia sesi diekspor langsung oleh ujung koneksi, bukan diturunkan oleh tshark [3][5]. "
            "Reassembly TCP dibiarkan aktif sesuai bawaan agar dekripsi berjalan utuh [3]. Apabila key log tidak diberikan, "
            "pipeline tetap berjalan tanpa galat dan memanfaatkan metadata "
            f"{code('ssl.log')} (SNI, versi TLS, cipher suite, subjek dan penerbit sertifikat X.509).",
            styles["Body"],
        )
    )
    story.append(
        Paragraph(
            f"Modul ini juga menyusun profil host ({code('hosts.json')}: korelasi IP, MAC, nama host DHCP/NetBIOS/Kerberos, "
            "dan User-Agent), menghitung SHA-256 setiap objek terekspor sambil memberinya ekstensi netral "
            f"{code('.bin.quarantine')}, serta membangun indeks paket satu kali lewat {code('tshark')} ke dalam basis data "
            f"{code('packets.sqlite')} ({code('frame.number')}, timestamp UTC, IP/port sumber-tujuan, protokol). Kriteria "
            "selesai: rekaman puluhan megabita selesai diproses dalam waktu wajar, jumlah koneksi Zeek konsisten dengan "
            "percakapan TCP pada tshark, dan jalur tanpa key log selesai tanpa galat.",
            styles["Body"],
        )
    )

    # 5.4 Detect & Ground Truth Evaluation
    story.append(Paragraph("5.4 Modul 4: Detect dan Evaluasi Ground Truth", styles["H2"]))
    story.append(
        Paragraph(
            f"<b>Penanggung jawab:</b> Oscaryavat Viryavan ({code('5027241053')}) &nbsp;|&nbsp; "
            f"<b>Ruang lingkup:</b> {code('src/nfp/detect/')}, {code('configs/detectors.yaml')}, {code('tests/eval/')}",
            styles["SubLabel"],
        )
    )
    story.append(
        Paragraph(
            f"Modul 4 membaca {code('zeek/*.log')}, metadata {code('http_objects/')}, {code('hosts.json')}, dan "
            f"{code('packets.sqlite')} menggunakan Python untuk menjalankan empat detektor berbasis aturan dengan parameter "
            f"ambang dan allowlist pada berkas konfigurasi eksternal ({code('configs/detectors.yaml')}). Setiap alert yang "
            f"dihasilkan ditulis ke {code('alerts.json')} berisi pengenal alert, kategori, tingkat keparahan, skor, kandidat "
            f"teknik MITRE ATT&amp;CK, host sumber dan tujuan, waktu awal dan akhir UTC, daftar alasan terukur, "
            f"{code('zeek_uid')}, serta daftar {code('frame.number')} hasil kueri cepat ke indeks SQLite.",
            styles["Body"],
        )
    )
    story.append(
        Paragraph(
            "Selain implementasi empat detektor pada Tabel 3, domain Modul 4 mencakup pembangunan generator rekaman PCAP "
            "sintetis untuk skenario C2 beacon periodik dan DNS tunneling serta harness evaluasi otomatis pada "
            f"{code('tests/eval/')} yang membandingkan keluaran pipeline terhadap {code('answer_key.yaml')} dari koleksi "
            "latihan Malware-Traffic-Analysis. Kriteria selesai: seluruh ambang dapat disesuaikan tanpa menyunting kode "
            "sumber, temuan cocok dengan kunci jawaban latihan, dan false positive yang tersisa terdokumentasi beserta alasannya.",
            styles["Body"],
        )
    )
    story.append(
        Paragraph("Tabel 3. Rancangan Detektor Modul 4 dan Ambang Awal Konfigurasi", styles["TableCaption"])
    )
    t3_headers = ["Detektor", "Logika Analisis Deterministik", "Ambang Awal (Tunable)", "Sumber Artefak"]
    t3_rows = [
        [
            "Beacon C2",
            "Mengelompokkan koneksi per pasangan (src_ip, dst_ip, dst_port), menghitung interval antarkoneksi, mengukur "
            "keteraturan dengan koefisien variasi (CV), serta menambah skor apabila ukuran payload relatif seragam.",
            "Minimal 8 koneksi pada pasangan tujuan yang sama; koefisien variasi interval &lt;&nbsp;0,20.",
            "conn.log, packets.sqlite",
        ],
        [
            "DNS Tunneling",
            "Mengevaluasi panjang rata-rata nama kueri, entropi Shannon pada label subdomain, jumlah subdomain unik per "
            "domain induk (eTLD+1), serta proporsi kueri bertipe TXT atau NULL.",
            "Panjang rata-rata &gt;&nbsp;40 karakter; entropi &gt;&nbsp;3,5 bit/karakter; &gt;&nbsp;100 subdomain unik per domain induk.",
            "dns.log, packets.sqlite",
        ],
        [
            "Kebocoran / Eksfiltrasi Data",
            "Membandingkan rasio volume byte keluar terhadap byte masuk ke tujuan eksternal, memeriksa ukuran unggahan "
            "HTTP POST, serta menandai tujuan eksternal berfrekuensi rendah atau non-allowlist.",
            "Rasio keluar/masuk &gt;&nbsp;10 dan total volume keluar &gt;&nbsp;1 MB pada satu jendela sesi.",
            "conn.log, http.log, packets.sqlite",
        ],
        [
            "Unduhan Berkas Eksekusi &amp; Anomali TLS",
            "Mendeteksi jenis MIME atau ekstensi berkas eksekusi (PE/DLL/script/arsip berisiko) pada unduhan HTTP, "
            "mencatat SHA-256 objek, serta menandai sertifikat TLS self-signed atau tidak cocok dengan SNI.",
            "Setiap unduhan biner eksekusi dan anomali sertifikat dicatat minimal tingkat keparahan menengah.",
            "files.log, http.log, ssl.log, http_objects/",
        ],
    ]
    story.append(
        make_table(
            t3_headers,
            t3_rows,
            [78, 176, 134, CONTENT_W - 388],
            styles,
            mono_cols=(3,),
            bold_cols=(0,),
        )
    )

    # 5.5 Report & CLI Orchestrator
    story.append(Paragraph("5.5 Modul 5: Report dan Orkestrator CLI", styles["H2"]))
    story.append(
        Paragraph(
            f"<b>Penanggung jawab:</b> Nisrina Atiqah Dwiputri Ridzki ({code('5027231075')}) &nbsp;|&nbsp; "
            f"<b>Ruang lingkup:</b> {code('src/nfp/report/')}, {code('src/nfp/cli.py')}",
            styles["SubLabel"],
        )
    )
    story.append(
        Paragraph(
            f"Modul 5 menyatukan {code('alerts.json')}, {code('hosts.json')}, {code('manifest.json')}, "
            f"{code('custody.jsonl')}, status verifikasi integritas dari Modul 2, serta {code('agent_findings.json')} "
            "(apabila Lapisan 5b aktif) menjadi dua keluaran utama memakai Jinja2 dan ReportLab, sekaligus mengelola "
            f"orkestrator antarmuka baris perintah ({code('src/nfp/cli.py')}) untuk menjalankan {code('nfp run')} dan "
            f"{code('nfp verify')}:",
            styles["Body"],
        )
    )
    story.append(
        bullet(
            f"<b>Dasbor Luring Mandiri ({code('timeline.html')}):</b> Satu berkas HTML tanpa ketergantungan server maupun "
            "CDN internet (seluruh gaya CSS dan pustaka grafik disematkan). Dasbor memuat linimasa kronologis UTC dari "
            "kejadian kunci (kueri DNS awal ke domain mencurigakan, unduhan payload, koneksi beacon pertama, hingga unggahan "
            "besar), filter interaktif berdasarkan jenis alert dan host, profil host korban, serta tombol salin filter "
            f"Wireshark ({code('frame.number in {12, 48, 105}')}). Keterangan WIB (UTC+7) hanya ditampilkan sebagai label "
            "sekunder agar tidak memicu salah tafsir zona waktu.",
            styles,
        )
    )
    story.append(
        bullet(
            f"<b>Laporan Forensik Otomatis ({code('report.pdf')}):</b> Memuat ringkasan eksekutif, identitas berkas bukti, "
            "profil host terdampak, linimasa serangan UTC, tabel temuan deterministik lengkap dengan bukti paket dan uid Zeek, "
            "bagian terpisah untuk sintesis kill-chain terverifikasi dari Lapisan 5b (bila aktif), lencana status verifikasi "
            "hash (LULUS/GAGAL), serta lampiran entri rantai penguasaan bukti.",
            styles,
        )
    )
    story.append(
        Paragraph(
            f"Kriteria selesai: satu perintah membangkitkan {code('timeline.html')} dan {code('report.pdf')} dari "
            f"{code('alerts.json')} dalam waktu kurang dari satu menit, seluruh temuan tertaut bukti, dan tata letak "
            "terbaca jelas saat ditampilkan pada proyektor ruang kelas.",
            styles["Body"],
        )
    )

    # 5.6 Layer 5b: Evidence-Grounded Forensic Triage Agent & Deterministic Citation Verifier
    story.append(
        Paragraph(
            "5.6 Lapisan 5b: Evidence-Grounded Forensic Triage Agent dan Deterministic Citation Verifier",
            styles["H2"],
        )
    )
    story.append(
        Paragraph(
            f"<b>Penanggung jawab:</b> Arya Bisma Putra Refman ({code('5027241036')}) &nbsp;|&nbsp; "
            f"<b>Ruang lingkup:</b> {code('src/nfp/agent/')} (termasuk subperintah {code('nfp ask')})",
            styles["SubLabel"],
        )
    )
    story.append(
        Paragraph(
            "Pada rekaman lalu lintas serangan yang padat, analis masih perlu menghubungkan puluhan baris alert, log DNS, "
            "objek HTTP, dan profil host menjadi alur serangan yang utuh. Lapisan 5b dirancang secara terdedikasi untuk "
            "mempercepat tahap triase tersebut melalui <b>Forensic Triage Agent</b> berbasis loop ReAct tool-calling yang "
            "bekerja ketat dalam batas sandbox read-only (maksimum 8 iterasi pemanggilan tool per sesi). Agen tidak pernah "
            "membaca berkas bukti mentah secara langsung dan tidak diizinkan mengubah berkas apa pun pada direktori kasus. "
            "Seluruh interaksi agen hanya boleh melalui lima tool deterministik pada Tabel 4.",
            styles["Body"],
        )
    )
    story.append(
        Paragraph("Tabel 4. Daftar Tool Read-Only pada Lapisan 5b Forensic Triage Agent", styles["TableCaption"])
    )
    t4_headers = ["Nama Tool", "Parameter Utama", "Sumber Data", "Fungsi dan Batasan Read-Only"]
    t4_rows = [
        [
            "query_alerts",
            "category, min_score, host, limit",
            "alerts.json",
            "Mengambil ringkasan dan detail alert deterministik terurut waktu UTC; dibatasi paginasi agar konteks ringkas.",
        ],
        [
            "get_host_profile",
            "ip_or_hostname",
            "hosts.json",
            "Mengembalikan profil IP, MAC, nama host, dan User-Agent host tertentu tanpa akses ke jaringan luar.",
        ],
        [
            "query_zeek",
            "log_type, filter_expr, limit",
            "zeek/*.log",
            "Menyaring entri conn, dns, http, ssl, atau files berdasarkan uid, IP, domain, atau rentang waktu UTC.",
        ],
        [
            "lookup_packets",
            "zeek_uid atau ip+port+window",
            "packets.sqlite",
            "Memetakan koneksi atau alert ke daftar frame.number persis dan menghasilkan filter Wireshark siap salin.",
        ],
        [
            "get_http_object_meta",
            "sha256 atau filename",
            "http_objects/",
            "Membaca metadata MIME, ukuran, URI asal, dan SHA-256 objek terekspor tanpa mengeksekusi atau membuka isi biner.",
        ],
    ]
    story.append(
        make_table(
            t4_headers,
            t4_rows,
            [114, 92, 74, CONTENT_W - 280],
            styles,
            mono_cols=(0, 2),
            bold_cols=(),
        )
    )
    story.append(Spacer(1, 4))

    story.append(
        Paragraph(
            "<b>Deterministic Citation Verifier:</b> Setiap keluaran terstruktur agen (baik narasi kill-chain berpeta "
            f"MITRE ATT&amp;CK pada {code('agent_findings.json')} maupun jawaban interaktif pada subperintah "
            f"{code('nfp ask')}) wajib melewati komponen verifikasi deterministik. Verifikator mengekstrak seluruh rujukan "
            f"bukti yang dikutip agen, yaitu {code('zeek_uid')}, {code('frame.number')}, alamat IP, nama domain, dan "
            "nilai SHA-256, lalu mencocokkannya secara eksak terhadap "
            f"{code('zeek/*.log')}, {code('packets.sqlite')}, {code('hosts.json')}, dan {code('alerts.json')}. "
            "Apabila terdapat klaim yang sitasinya tidak ditemukan atau tidak konsisten dengan catatan paket, klaim tersebut "
            "otomatis ditolak atau diberi tanda eksplisit <b>TIDAK TERVERIFIKASI</b> dan dicegah tampil sebagai temuan "
            "terkonfirmasi pada laporan.",
            styles["Body"],
        )
    )
    story.append(
        Paragraph(
            "<b>Auditabilitas, Privasi Bukti, dan Ketahanan Luring:</b> Setiap panggilan tool, argumen, serta ringkasan "
            f"hasilnya direkam ke dalam {code('agent_trace.jsonl')} dan di-hash oleh Modul 2 ke dalam "
            f"{code('custody.jsonl')} sehingga proses penalaran agen dapat diaudit sepenuhnya. Pengoperasian agen diatur "
            f"melalui flag {code('--ai-mode local|api|off')}. Mode {code('local')} menjadi pilihan utama dengan memanfaatkan "
            f"server Ollama lokal pada mesin analis (misalnya {code('qwen2.5:7b')} atau {code('llama3.1:8b')}) sehingga "
            "metadata bukti jaringan tidak pernah keluar dari perangkat. Mode "
            f"{code('api')} bersifat opsional khusus sampel publik non-sensitif dengan penyamaran payload mentah. Apabila "
            "layanan model lokal tidak aktif atau mengalami timeout, sistem melakukan fallback otomatis ke "
            f"{code('--ai-mode off')} dengan catatan status yang jelas sehingga Modul 1 sampai 5 tetap selesai 100% secara luring.",
            styles["Body"],
        )
    )

    # 5.7 Optional Post-Stabilization Enhancements
    story.append(Paragraph("5.7 Pengembangan Opsional Pascastabilisasi", styles["H2"]))
    story.append(
        Paragraph(
            "Setelah seluruh modul inti dan Lapisan 5b lulus pengujian integrasi end-to-end pada Hari 8, tim dapat "
            "menambahkan fitur pelengkap berupa perluasan pemetaan teknik MITRE ATT&amp;CK (seperti T1071.004 untuk "
            "DNS tunneling, T1041 untuk eksfiltrasi kanal C2, dan T1105 untuk ingress tool transfer), ekspor daftar "
            "Indikator Kompromi (IoC) dalam format CSV siap pakai, serta detektor pemindaian port horizontal dan vertikal. "
            "Pengembangan opsional ini diterapkan pada cabang terpisah agar stabilitas jalur inti tidak pernah terganggu.",
            styles["Body"],
        )
    )

    # =========================================================================
    # BAB 6: PEMBAGIAN PERAN TIM DAN MEKANISME TELAAH SILANG
    # =========================================================================
    story.append(SectionHeading("6. Pembagian Peran Tim dan Mekanisme Telaah Silang", styles["H1"]))
    story.append(
        Paragraph(
            "Kelompok 3 membagi keseluruhan lima modul inti, harness evaluasi, orkestrator CLI, dan Lapisan 5b ke dalam "
            "empat domain rekayasa yang saling ortogonal dengan bobot implementasi dan pengujian yang seimbang (~25% per "
            "anggota). Pemisahan ini memastikan tidak ada satu anggota pun yang merangkap beban ganda antara pelaporan "
            "(Modul 5) dan rekayasa agen triase (Lapisan 5b), sehingga kualitas setiap komponen terjaga. Untuk menjamin "
            "sedikitnya dua anggota memahami setiap bagian sistem, diterapkan skema telaah silang (peer review) melingkar "
            "melalui pull request pada repositori GitHub privat [1]. Tabel 5 memuat alokasi awal peran tiap anggota Kelompok 3.",
            styles["Body"],
        )
    )
    story.append(
        Paragraph("Tabel 5. Alokasi Awal Peran Modul dan Telaah Silang Kelompok 3", styles["TableCaption"])
    )
    t5_headers = ["No.", "Nama Anggota", "NRP", "Kepemilikan Domain Modul (~25% Beban)", "Peran Telaah Silang"]
    t5_rows = [
        [
            "1",
            "Mochammad Atha Tajuddin",
            "5027241093",
            "Modul 1 (Collect) &amp; Modul 3 (Extract): src/nfp/collect/, src/nfp/extract/, Dockerfile (manifest, Zeek JSON, tshark TLS, hosts.json, packets.sqlite)",
            "Menelaah Modul 4 (Detect &amp; Evaluasi Ground Truth)",
        ],
        [
            "2",
            "Oscaryavat Viryavan",
            "5027241053",
            "Modul 4 (Detect) &amp; Evaluasi Ground Truth: src/nfp/detect/, configs/detectors.yaml, tests/eval/ (4 detektor, PCAP sintetis, harness answer_key.yaml)",
            "Menelaah Lapisan 5b (Forensic Triage Agent)",
        ],
        [
            "3",
            "Nisrina Atiqah Dwiputri Ridzki",
            "5027231075",
            "Modul 2 (Protect), Modul 5 (Report) &amp; CLI: src/nfp/protect/, src/nfp/report/, src/nfp/cli.py (SHA-256, custody.jsonl, nfp verify, timeline.html, report.pdf)",
            "Menelaah Modul 1 &amp; 3 (Collect &amp; Extract)",
        ],
        [
            "4",
            "Arya Bisma Putra Refman",
            "5027241036",
            "Lapisan 5b (Evidence-Grounded Forensic Triage Agent &amp; Citation Verifier): src/nfp/agent/ (5 tool read-only, ReAct loop, agent_trace, verifier, nfp ask)",
            "Menelaah Modul 2 &amp; 5 (Protect &amp; Report)",
        ],
    ]
    story.append(
        make_table(
            t5_headers,
            t5_rows,
            [32, 118, 66, 174, CONTENT_W - 390],
            styles,
            center_cols=(0, 2),
            mono_cols=(2,),
            bold_cols=(1,),
        )
    )
    story.append(Spacer(1, 5))
    story.append(
        make_callout(
            "Catatan Penyesuaian Alokasi Peran",
            [
                "Pembagian tugas pada Tabel 5 merupakan alokasi awal yang disepakati Kelompok 3 pada tahap perencanaan. "
                "Apabila diperlukan penyeimbangan beban teknis selama persiapan lingkungan atau penyusunan skema data, "
                "alokasi tersebut tetap dapat disesuaikan melalui kesepakatan tim sebelum tahap pembekuan implementasi "
                "(implementation freeze) dan akan dicatat secara transparan pada dokumentasi repositori.",
            ],
            styles,
            bg=SOFT_ROW,
            accent=NAVY,
            border_col=BORDER,
        )
    )

    # =========================================================================
    # BAB 7: DATA LATIHAN, KEAMANAN PENGUJIAN, DAN MATRIKS VALIDASI
    # =========================================================================
    story.append(SectionHeading("7. Data Latihan, Keamanan Pengujian, dan Matriks Validasi", styles["H1"]))
    story.append(
        Paragraph(
            "Rekaman lalu lintas untuk pengembangan dan kalibrasi diambil dari koleksi publik Malware-Traffic-Analysis.net "
            "yang menyediakan berkas pcap beserta kunci jawaban resmi dalam bentuk uraian teks atau PDF [6][7][9]. "
            "Mengikuti saran pengelola koleksi agar memulai dari latihan terbaru karena lebih mencerminkan pola ancaman "
            "terkini [6], tim memilih minimal lima latihan dengan skenario beragam serta menyertakan rekaman berukuran "
            "mendekati 20 MB untuk menguji kinerja [9]. Jawaban resmi dari tiap latihan disalin ke dalam berkas terstruktur "
            f"{code('answer_key.yaml')} (misalnya IP korban, MAC, nama host, domain penyebar malware, dan SHA-256 payload [7]) "
            "agar evaluasi kecocokan temuan berjalan otomatis. Sebagian rekaman disisihkan sebagai data uji asing (holdout) "
            "yang tidak digunakan saat penyetelan ambang.",
            styles["Body"],
        )
    )
    story.append(
        Paragraph(
            "Karena koleksi latihan publik belum tentu memuat skenario C2 beacon berkala dan DNS tunneling secara eksplisit, "
            "tim juga membangun rekaman sintetis terkendali di lingkungan lab terisolasi berupa skrip permintaan HTTP periodik "
            "dan kueri DNS berentropi tinggi. Untuk validasi dekripsi TLS, tim memanfaatkan sampel resmi Wireshark baik yang "
            "menyimpan key log tertanam (DSB dalam pcapng) maupun yang memakai berkas pre-master secret terpisah [3].",
            styles["Body"],
        )
    )
    story.append(
        make_callout(
            "Protokol Keamanan Penanganan Artefak Berpotensi Malware",
            [
                "Arsip latihan dari Malware-Traffic-Analysis.net didistribusikan dalam berkas ZIP berpassword [10] dan "
                "objek HTTP yang diekspor darinya dapat memuat malware aktif sungguhan. Seluruh proses ekstraksi dan "
                "pengujian wajib dijalankan di dalam mesin virtual atau kontainer terisolasi tanpa akses jaringan keluar; "
                f"seluruh objek terekspor diberi ekstensi netral ({code('.bin.quarantine')}) tanpa izin eksekusi, dan "
                "tidak ada berkas hasil ekspor yang pernah dijalankan.",
            ],
            styles,
        )
    )
    story.append(Spacer(1, 4))

    story.append(
        Paragraph("Tabel 6. Matriks Pengujian dan Kriteria Validasi Sistem (10 Kasus Uji)", styles["TableCaption"])
    )
    t6_headers = ["Kode", "Kategori Uji", "Tujuan Validasi", "Kriteria Lulus Terukur"]
    t6_rows = [
        [
            "U-01",
            "Integritas Bukti",
            "Memastikan berkas bukti asli tidak berubah sepanjang eksekusi.",
            "Nilai SHA-256 bukti sebelum dan sesudah pipeline identik pada seluruh rekaman uji.",
        ],
        [
            "U-02",
            "Deteksi Sabotase",
            "Menguji ketelitian deteksi manipulasi bukti dan rantai log.",
            f"Pengubahan 1 byte pcap atau 1 entri {code('custody.jsonl')} memicu status {code('GAGAL')} dan menunjuk titik kerusakan.",
        ],
        [
            "U-03",
            "Dekripsi TLS (Key Log)",
            "Memvalidasi dekripsi HTTPS dengan key log eksternal dan DSB tertanam.",
            "Objek HTTP hasil dekripsi berhasil diekspor, di-hash, dan muncul akurat pada linimasa UTC.",
        ],
        [
            "U-04",
            "Jalur Tanpa Key Log",
            "Memastikan ketahanan sistem bila bukti tidak disertai TLS key log.",
            f"Pipeline selesai tanpa galat, mengekstrak metadata {code('ssl.log')} (SNI/sertifikat), dan menandai sesi tak terdekripsi.",
        ],
        [
            "U-05",
            "Kompatibilitas Format",
            f"Menguji deteksi otomatis format {code('.pcap')} dan {code('.pcapng')}.",
            "Kedua format terbaca otomatis tanpa parameter tambahan; berkas korup ditolak dengan pesan jelas.",
        ],
        [
            "U-06",
            "Akurasi Answer Key",
            "Mengukur ketepatan deteksi dan profil host terhadap kunci jawaban.",
            f"Minimal 90% indikator inti pada {code('answer_key.yaml')} terdeteksi benar; false positive terdokumentasi.",
        ],
        [
            "U-07",
            "Rekaman Asing (Holdout)",
            "Mensimulasikan kondisi demonstrasi pada bukti yang belum pernah dilihat.",
            "Rekaman holdout dijalankan anggota non-penulis modul lewat satu perintah dan selesai tanpa intervensi.",
        ],
        [
            "U-08",
            "Kinerja Pemrosesan",
            "Memastikan durasi eksekusi layak untuk sesi demonstrasi langsung.",
            "Rekaman berukuran sekitar 20 MB selesai diproses end-to-end dalam waktu kurang dari 5 menit di laptop.",
        ],
        [
            "U-09",
            "Citation Verifier (5b)",
            "Memvalidasi pencegahan halusinasi sitasi pada Forensic Triage Agent.",
            f"Klaim uji dengan {code('zeek_uid')}, {code('frame.number')}, atau SHA-256 palsu otomatis ditolak dan tidak masuk temuan terverifikasi.",
        ],
        [
            "U-10",
            "Kemandirian Luring &amp; Fallback AI",
            "Menguji operasi tanpa internet dan kegagalan endpoint LLM lokal.",
            f"Tanpa internet dan saat Ollama mati, pipeline otomatis fallback ke {code('--ai-mode off')} dan Modul 1-5 selesai 100%.",
        ],
    ]
    story.append(
        make_table(
            t6_headers,
            t6_rows,
            [34, 96, 138, CONTENT_W - 268],
            styles,
            center_cols=(0,),
            mono_cols=(0,),
            bold_cols=(1,),
        )
    )

    # =========================================================================
    # BAB 8: LINGKUNGAN PENGEMBANGAN DAN STRATEGI INFRASTRUKTUR
    # =========================================================================
    story.append(SectionHeading("8. Lingkungan Pengembangan dan Strategi Infrastruktur", styles["H1"]))
    story.append(
        Paragraph(
            "Seluruh kode sumber, konfigurasi detektor, skema JSON, skrip pengujian, dan dokumentasi disimpan pada "
            "repositori GitHub privat dengan pola cabang per domain modul (seperti "
            f"{code('feat/m1-m3-collect-extract')}, {code('feat/m4-detect-eval')}, {code('feat/m2-m5-protect-report')}, dan "
            f"{code('feat/l5b-triage-agent')}). Penggabungan ke cabang utama dilakukan melalui pull request setelah "
            "melewati pemeriksaan anggota penelaah sesuai Tabel 5. Setiap anggota melakukan commit bertahap atas "
            "domainnya masing-masing sehingga riwayat Git mencerminkan kontribusi rekayasa secara jelas [1]. Repositori "
            "menyediakan README panduan eksekusi, berkas fixture untuk setiap kontrak antarmuka, dan catatan teknis "
            "satu halaman bagi setiap domain modul.",
            styles["Body"],
        )
    )
    story.append(
        Paragraph(
            "Dari sisi infrastruktur komputasi, fasilitas Azure for Students menyediakan kredit 100 dolar AS selama "
            "12 bulan, namun kelas mesin virtual gratis yang termasuk kuota bebas biaya (B1s, B2pts v2, dan B2ats v2) "
            "hanya dilengkapi RAM sebesar 1 GiB [1]. Kapasitas tersebut terlalu sempit untuk ekstraksi Zeek atas rekaman "
            "berukuran puluhan megabita sekaligus tidak memadai untuk menjalankan model Ollama lokal. Oleh karena itu, "
            "pengembangan utama, pengujian integrasi, dan demonstrasi dijalankan secara lokal pada laptop anggota "
            "menggunakan image Docker dengan versi Zeek, tshark, capinfos, dan Python 3.11+ yang dibekukan (serta WSL2 "
            "bagi anggota berplatform Windows). Mesin virtual Azure digunakan terbatas sebagai lingkungan uji cadangan "
            "berskala ringan dan selalu dimatikan lewat portal Azure (Stop/Deallocate) agar kuota kredit tidak terus "
            "terpotong ketika VM dihentikan dari dalam sistem operasi Ubuntu [1].",
            styles["Body"],
        )
    )
    story.append(
        Paragraph(
            "Struktur direktori repositori dibakukan sejak Hari 1 agar batas kepemilikan modul dan pengujian otomatis "
            "mudah ditelusuri oleh setiap anggota maupun penguji:",
            styles["Body"],
        )
    )
    story.append(
        make_code_block(
            [
                "network-forensics-fp-kelompok3-fordig/",
                "  src/nfp/",
                "    cli.py                 # Orkestrator CLI: nfp run, verify, ask (Nisrina)",
                "    collect/               # Modul 1: magic, capinfos, salinan kerja, manifest.json (Atha)",
                "    protect/               # Modul 2: SHA-256, chained custody.jsonl, verify (Nisrina)",
                "    extract/               # Modul 3: Zeek JSON, tshark TLS, hosts.json, sqlite (Atha)",
                "    detect/                # Modul 4: 4 detektor aturan -> alerts.json (Oscaryavat)",
                "    report/                # Modul 5: timeline.html luring & report.pdf (Nisrina)",
                "    agent/                 # Lapisan 5b: 5 tool read-only, ReAct, Verifier (Arya)",
                "  configs/                 # detectors.yaml, allowlist.yaml",
                "  schemas/                 # Skema JSON kontrak antarmodul & fixture uji",
                "  tests/",
                "    unit/                  # Uji unit tiap modul",
                "    eval/                  # Generator PCAP sintetis & evaluasi answer_key.yaml (Oscaryavat)",
                "  scripts/",
                "    build_proposal_pdf.py  # Skrip pembangkit PDF rencana proyek akhir",
                "  docs/                    # Ringkasan teknis satu halaman per domain modul",
                "  Dockerfile               # Lingkungan seragam: Python 3.11+, Zeek, tshark, capinfos (Atha)",
            ],
            styles,
        )
    )
    story.append(Spacer(1, 4))

    # =========================================================================
    # BAB 9: JADWAL PELAKSANAAN SEPULUH HARI
    # =========================================================================
    story.append(SectionHeading("9. Jadwal Pelaksanaan Sepuluh Hari", styles["H1"]))
    story.append(
        Paragraph(
            "Pelaksanaan proyek disusun mengikuti linimasa sepuluh hari kerja yang selaras dengan tahapan mata kuliah, "
            "yaitu penentuan ruang lingkup dan data latihan pada Hari 1-2, pembangunan modul paralel pada Hari 3-7, "
            "pemeriksaan kemajuan (Checkpoint Week 15), integrasi serta validasi menyeluruh pada Hari 8-10, hingga "
            "demonstrasi akhir pada Week 16 [1]. Tabel 7 memetakan aktivitas dan keluaran terukur pada setiap tahap.",
            styles["Body"],
        )
    )
    story.append(Paragraph("Tabel 7. Jadwal Pelaksanaan Proyek Sepuluh Hari", styles["TableCaption"]))
    t7_headers = ["Waktu", "Aktivitas Utama", "Keluaran Terukur"]
    t7_rows = [
        [
            "Hari 1",
            "Finalisasi rancangan arsitektur, konfirmasi alokasi modul, inisialisasi repositori privat, serta pengunduhan "
            "minimal lima rekaman latihan publik dan penyusunan answer_key.yaml.",
            "Repositori aktif, struktur folder, daftar rekaman latihan dan kunci jawaban.",
        ],
        [
            "Hari 2",
            "Pembangunan image Docker (Zeek, tshark, capinfos, Python), pembekuan skema JSON/SQLite seluruh antarmuka "
            "(Tabel 2), dan pembuatan berkas fixture contoh antarmodul.",
            "Image Docker seragam, dokumen kontrak data, dan fixture uji.",
        ],
        [
            "Hari 3-4",
            "Implementasi versi minimum (MVP) secara paralel pada 4 domain cabang (Collect &amp; Extract, Detect &amp; "
            "generator PCAP sintetis, Protect &amp; Report/CLI, serta 5 tool read-only &amp; skema Citation Verifier Lapisan 5b).",
            "MVP tiap domain berjalan pada satu rekaman latihan; spesifikasi tool 5b.",
        ],
        [
            "Hari 5-6",
            "Penyelesaian fitur lengkap (dekripsi TLS key log, 4 detektor &amp; harness tests/eval, dasbor HTML luring &amp; "
            "PDF, loop agen 5b + Citation Verifier + nfp ask), uji rekaman kedua-ketiga, dan catatan 1 halaman per domain.",
            "Seluruh modul inti, evaluasi ground truth, Lapisan 5b, dan catatan teknis lengkap.",
        ],
        [
            "Hari 7",
            "Pembekuan fitur modul (feature freeze), telaah silang pull request antaranggota, dan persiapan bukti "
            "eksekusi mandiri menjelang Checkpoint Week 15.",
            "Seluruh modul lulus uji unit dan siap diperiksa pada checkpoint.",
        ],
        [
            "Checkpoint Week 15",
            "Verifikasi bahwa setiap modul berjalan stabil pada data latihan beserta bukti log dan keluaran antarmuka [1].",
            "Bukti eksekusi tervalidasi untuk seluruh modul inti.",
        ],
        [
            "Hari 8",
            "Integrasi end-to-end menjadi satu perintah CLI (run, verify, ask), penyelarasan antarmuka antarmodul, dan "
            "pengujian alur fallback otomatis --ai-mode off.",
            "Pipeline terintegrasi penuh dari bukti mentah sampai laporan.",
        ],
        [
            "Hari 9",
            "Eksekusi matriks uji lengkap (U-01 sampai U-10: sabotase, tanpa key log, holdout, Citation Verifier, luring), "
            "penyetelan ambang detektor, dan penyusunan draf laporan akhir proyek.",
            "Laporan hasil uji 10 kasus validasi dan draf laporan akhir.",
        ],
        [
            "Hari 10",
            "Pembekuan kode rilis (tag v1.0), uji buta rekaman asing, gladi bersih demonstrasi berbatas waktu, latihan "
            "tanya jawab per modul, dan penyiapan cadangan luring pada flash disk.",
            "Rilis final v1.0, laporan final, dan paket cadangan demo.",
        ],
        [
            "Week 16",
            "Demonstrasi langsung pada berkas bukti publik baru yang disediakan saat evaluasi beserta penjelasan "
            "arsitektur dan kode oleh tiap anggota Kelompok 3 [1].",
            "Demonstrasi end-to-end dan penyerahan seluruh artefak proyek.",
        ],
    ]
    story.append(
        make_table(
            t7_headers,
            t7_rows,
            [64, 272, CONTENT_W - 336],
            styles,
            bold_cols=(0,),
        )
    )

    # =========================================================================
    # BAB 10: SKENARIO DEMONSTRASI DAN KESIAPAN DOKUMENTASI TEKNIS
    # =========================================================================
    story.append(SectionHeading("10. Skenario Demonstrasi dan Kesiapan Dokumentasi Teknis", styles["H1"]))
    story.append(
        Paragraph(
            "Demonstrasi Week 16 disusun sebagai prosedur baku yang diulang saat gladi bersih agar alur pemeriksaan "
            "berjalan ringkas, terukur, dan bebas kendala teknis. Sebelum sesi berlangsung, tim menyiapkan image Docker "
            "yang sudah terpasang penuh, hasil uji pada rekaman latihan sebagai acuan pembanding, jalur cadangan berbasis "
            "tshark apabila Zeek menemui anomali paket pada rekaman tak terduga, opsi fallback "
            f"{code('--ai-mode off')} apabila inferensi lokal tidak diperlukan, serta salinan repositori pada flash disk. "
            "Seluruh waktu pada dasbor berlabel UTC secara eksplisit, sedangkan konversi WIB (UTC+7) hanya disajikan "
            "sebagai keterangan tambahan. Tabel 8 merinci urutan langkah demonstrasi beserta aspek teknis yang divalidasi.",
            styles["Body"],
        )
    )
    story.append(Paragraph("Tabel 8. Skenario Demonstrasi Week 16", styles["TableCaption"]))
    t8_headers = ["Langkah", "Tindakan Operasional", "Aspek yang Divalidasi"]
    t8_rows = [
        [
            "1",
            "Menerima berkas rekaman baru (dan key log bila disediakan), lalu menyalinnya ke folder bukti read-only "
            "tanpa membukanya dengan aplikasi pihak ketiga.",
            "Kepatuhan akuisisi bukti awal dan pencegahan kontaminasi berkas.",
        ],
        [
            "2",
            f"Menjalankan satu perintah {code('python -m nfp run')} pada bukti baru dan menampilkan hash SHA-256 awal "
            f"yang tercatat pada {code('custody.jsonl')}.",
            "Otomasi pipeline pada bukti asing dan pencatatan rantai penguasaan bukti.",
        ],
        [
            "3",
            f"Membuka dasbor luring {code('timeline.html')}, memaparkan linimasa UTC, profil host terdampak "
            f"({code('hosts.json')}), serta ringkasan alert deterministik.",
            "Akurasi rekonstruksi sesi, keterbacaan linimasa UTC, dan kejelasan pelaporan.",
        ],
        [
            "4",
            f"Menyalin filter Wireshark ({code('frame.number in {...}')}) dari satu temuan alert untuk membuktikan "
            "kecocokan langsung hingga isi paket pada Wireshark.",
            "Keterlacakan penuh dari alert hingga nomor paket dan bukti primer.",
        ],
        [
            "5",
            "Menunjukkan narasi kill-chain terverifikasi dari Lapisan 5b (bila aktif), menjalankan satu kueri interaktif "
            f"{code('nfp ask')}, dan menampilkan bukti verifikasi sitasi serta {code('agent_trace.jsonl')}.",
            "Keterverifikasian keluaran agen, pencegahan halusinasi sitasi, dan auditabilitas.",
        ],
        [
            "6",
            f"Menjalankan subperintah {code('python -m nfp verify')} untuk menampilkan status {code('LULUS')} bahwa hash "
            "SHA-256 bukti akhir identik dan rantai custody tidak berubah.",
            "Integritas bukti akhir dan validitas kriptografis rantai log.",
        ],
        [
            "7",
            "Membandingkan temuan sistem (host korban, domain, payload, teknik serangan) terhadap kunci jawaban resmi "
            "apabila tersedia.",
            "Keselarasan temuan otomatis terhadap ground truth investigasi.",
        ],
        [
            "8",
            "Setiap anggota Kelompok 3 memaparkan rancangan, kode sumber, serta keputusan teknis pada modul yang "
            "menjadi tanggung jawabnya dan menjawab pertanyaan penguji.",
            "Penguasaan kode per individu, kesesuaian riwayat Git, dan koordinasi tim.",
        ],
    ]
    story.append(
        make_table(
            t8_headers,
            t8_rows,
            [52, 258, CONTENT_W - 310],
            styles,
            center_cols=(0,),
            bold_cols=(0,),
        )
    )

    story.append(Paragraph("10.1 Kesiapan Dokumentasi dan Penguasaan Modul Individu", styles["H2"]))
    story.append(
        Paragraph(
            "Setiap anggota menyusun ringkasan teknis satu halaman bagi modulnya yang menjelaskan alur data, alasan "
            "pemilihan perangkat dan parameter, skenario batas (edge cases), serta batasan yang diketahui. Seluruh kode "
            "yang ditulis maupun yang dibantu alat bantu pemrograman wajib dipahami sepenuhnya oleh pemilik modul. Tabel 9 "
            "memuat daftar topik pendalaman teknis yang digunakan dalam latihan tanya jawab internal sebelum demonstrasi.",
            styles["Body"],
        )
    )
    story.append(Paragraph("Tabel 9. Daftar Topik Pendalaman Teknis per Modul", styles["TableCaption"]))
    t9_headers = ["Modul / Lapisan", "Topik Pendalaman Teknis Utama"]
    t9_rows = [
        [
            "Modul 1: Collect",
            "Perbedaan struktur pcap dan pcapng; alasan pembukaan read-only dan pemrosesan pada salinan kerja; "
            "mekanisme Decryption Secrets Block (DSB) tertanam dalam pcapng.",
        ],
        [
            "Modul 2: Protect",
            "Prinsip rantai hash (prev_hash) pada custody.jsonl; dampak perubahan satu byte bukti saat verifikasi; "
            "alasan pemilihan SHA-256 dibandingkan MD5/SHA-1 untuk integritas bukti.",
        ],
        [
            "Modul 3: Extract",
            "Struktur conn.log dan relasi zeek_uid terhadap frame.number di packets.sqlite; alasan TLS key log dapat "
            "mendekripsi sesi Diffie-Hellman; perilaku jalur cadangan tanpa key log.",
        ],
        [
            "Modul 4: Detect &amp; Evaluasi Ground Truth",
            "Interpretasi koefisien variasi pada deteksi beacon C2; cara entropi Shannon dan kardinalitas subdomain "
            "membedakan DNS tunnel dari trafik normal; skenario PCAP sintetis dan metrik evaluasi answer_key.yaml.",
        ],
        [
            "Modul 5: Report &amp; Orkestrator CLI",
            "Mekanisme penautan alert ke filter frame.number Wireshark; kewajiban standar waktu UTC pada linimasa "
            "forensik; penyajian bukti integritas hash pada dasbor luring, PDF, serta alur orkestrasi nfp run.",
        ],
        [
            "Lapisan 5b: Agent &amp; Citation Verifier",
            "Pembatasan 5 tool read-only dan batas 8 iterasi; cara Deterministic Citation Verifier menolak sitasi palsu; "
            "alasan prioritas Ollama lokal untuk privasi bukti, alur nfp ask, dan fallback --ai-mode off.",
        ],
    ]
    story.append(
        make_table(
            t9_headers,
            t9_rows,
            [116, CONTENT_W - 116],
            styles,
            bold_cols=(0,),
        )
    )

    # =========================================================================
    # BAB 11: MANAJEMEN RISIKO DAN MITIGASI
    # =========================================================================
    story.append(SectionHeading("11. Manajemen Risiko dan Mitigasi", styles["H1"]))
    story.append(
        Paragraph(
            "Risiko teknis, operasional, dan risiko khusus terkait penggunaan agen AI pada konteks forensik diidentifikasi "
            "sejak tahap perencanaan agar tindakan pencegahannya tertanam langsung ke dalam arsitektur. Tabel 10 merangkum "
            "dua belas risiko utama beserta dampak dan strategi mitigasinya.",
            styles["Body"],
        )
    )
    story.append(
        Paragraph("Tabel 10. Identifikasi Risiko Teknis, Operasional, dan Agen AI beserta Mitigasinya", styles["TableCaption"])
    )
    t10_headers = ["Risiko", "Dampak Potensial", "Strategi Mitigasi"]
    t10_rows = [
        [
            "Rekaman demo berukuran besar (&gt;20 MB)",
            "Durasi eksekusi melampaui waktu sesi demonstrasi.",
            "Indeks paket dibangun sekali ke SQLite, pembacaan log secara streaming, uji kinerja pada sampel ~20 MB, dan indikator progres CLI.",
        ],
        [
            "TLS key log tidak tersedia atau tidak cocok",
            "Konten sesi HTTPS tidak dapat didekripsi.",
            "Jalur cadangan otomatis memakai metadata ssl.log (SNI, cipher, sertifikat) dan menandai sesi tak terdekripsi secara jelas.",
        ],
        [
            "False positive pada detektor aturan",
            "Laporan dipenuhi alert tidak relevan dan menurunkan presisi.",
            "Allowlist domain infrastruktur sah, pembobotan skor berlapis, serta pencantuman alasan deteksi agar mudah diaudit.",
        ],
        [
            "Overfitting ambang pada rekaman latihan",
            "Detektor gagal menangkap ancaman pada rekaman asing.",
            "Penyisihan sebagian rekaman publik sebagai set holdout yang tidak dipakai saat tuning ambang konfigurasi.",
        ],
        [
            "Kegagalan atau beda versi Zeek antar mesin",
            "Tahap Extract berhenti atau format log JSON berubah.",
            "Pembekuan versi Zeek dan tshark dalam satu image Docker tim serta jalur cadangan ekstraksi berbasis tshark.",
        ],
        [
            "Ketidakcocokan skema JSON antarmodul",
            "Tahap integrasi Hari 8 tertunda akibat perbedaan struktur data.",
            "Pembekuan kontrak data (Tabel 2) pada Hari 2 disertai skema validasi otomatis dan berkas fixture uji.",
        ],
        [
            "Perubahan tidak sengaja pada berkas bukti asli",
            "Keabsahan forensik bukti gugur saat verifikasi.",
            "Pembukaan bukti dalam mode hanya baca, pemrosesan wajib pada salinan kerja, serta verifikasi SHA-256 pra/pasca-analisis.",
        ],
        [
            "Paparan atau eksekusi berkas malware terekspor",
            "Perangkat analis berisiko terinfeksi saat pengujian.",
            "Eksekusi di VM/kontainer terisolasi, penamaan ekstensi netral .bin.quarantine tanpa izin eksekusi, dan larangan menjalankan objek.",
        ],
        [
            "Halusinasi atau kesalahan sitasi pada Lapisan 5b",
            "Narasi kill-chain memuat klaim yang tidak didukung bukti paket.",
            "Deterministic Citation Verifier memvalidasi setiap uid, frame.number, IP, domain, dan SHA-256; klaim tak cocok ditolak/ditandai dan dipisahkan dari temuan deterministik.",
        ],
        [
            "Latensi LLM tinggi atau tidak ada internet saat demo",
            "Eksekusi pipeline terhambat atau gagal sebelum laporan terbit.",
            "Batas maksimum 8 iterasi, timeout ketat per panggilan, prioritas Ollama lokal, serta fallback otomatis ke --ai-mode off agar inti selesai 100% luring.",
        ],
        [
            "Kebocoran privasi bukti ke layanan AI eksternal",
            "Data jaringan sensitif terkirim keluar lingkungan investigasi.",
            "Mode bawaan --ai-mode local menjalankan inferensi penuh di mesin lokal; mode api hanya opt-in untuk sampel publik dengan redaksi payload mentah.",
        ],
        [
            "Kendala ketersediaan anggota selama pengerjaan",
            "Penyelesaian salah satu modul mengalami keterlambatan.",
            "Mekanisme telaah silang melingkar (Tabel 5), catatan teknis satu halaman per modul, dan commit rutin pada cabang Git privat.",
        ],
    ]
    story.append(
        make_table(
            t10_headers,
            t10_rows,
            [118, 114, CONTENT_W - 232],
            styles,
            bold_cols=(0,),
        )
    )

    # =========================================================================
    # BAB 12: PENUTUP
    # =========================================================================
    story.append(SectionHeading("12. Penutup", styles["H1"]))
    story.append(
        Paragraph(
            "Rencana proyek akhir ini merumuskan pembangunan Network Forensics Pipeline yang memadukan keandalan alur "
            "forensik deterministik berstandar RFC 3227 dengan percepatan triase berbantuan agen berbasis bukti yang "
            "terverifikasi secara kriptografis dan deterministik. Pemisahan tegas antara Lapisan Inti Deterministik "
            "(Modul 1 sampai 5) dan Lapisan 5b (Forensic Triage Agent beserta Deterministic Citation Verifier) menjamin "
            "sistem tetap berjalan mandiri secara luring, menjaga keutuhan berkas bukti asli, serta menghasilkan temuan "
            "yang dapat ditelusuri sampai ke nomor paket dan pengenal koneksi Zeek.",
            styles["Body"],
        )
    )
    story.append(
        Paragraph(
            "Dengan kontrak data yang dibekukan sejak Hari 2, pembagian tanggung jawab yang jelas pada empat anggota "
            "Kelompok 3, matriks sepuluh kasus uji termasuk validasi sitasi dan skenario luring, serta jadwal kerja "
            "sepuluh hari menuju Checkpoint Week 15 dan demonstrasi Week 16, dokumen ini menjadi acuan operasional tim "
            "selama fase implementasi hingga pelaporan akhir.",
            styles["Body"],
        )
    )

    # =========================================================================
    # DAFTAR ACUAN
    # =========================================================================
    story.append(SectionHeading("Daftar Acuan", styles["H1"]))
    refs = [
        "[1] Ciptaningtyas, H. T. dan Arrizki, D. J. (2026). <i>Final Project Preparation, Digital Forensics (ET234712), Week 15</i>. Materi kuliah, Institut Teknologi Sepuluh Nopember.",
        "[2] The Zeek Project. <i>Log Files</i>. Zeek Documentation. https://docs.zeek.org/en/lts/script-reference/log-files.html (diakses 7 Desember 2026).",
        "[3] Wireshark Wiki. <i>Transport Layer Security (TLS)</i>. https://wiki.wireshark.org/TLS (diakses 7 Desember 2026).",
        "[4] Ask Wireshark. <i>Penggunaan tshark dengan key log file melalui opsi tls.keylog_file</i>. https://ask.wireshark.org/answers/10655/revisions (diakses 7 Desember 2026).",
        "[5] Ask Wireshark. <i>tshark and SSL/TLS Traffic</i>. https://ask.wireshark.org/question/32270/tshark-and-ssltls-traffic (diakses 7 Desember 2026).",
        "[6] Malware-Traffic-Analysis.net. <i>Traffic Analysis Exercises</i>. https://www.malware-traffic-analysis.net/training-exercises.html (diakses 7 Desember 2026).",
        "[7] Malware-Traffic-Analysis.net. <i>2014-11-08 Traffic Analysis Exercise, Questions Involving Exploit Kit (EK) Activity</i>. https://www.malware-traffic-analysis.net/2014/11/08/index2.html (diakses 7 Desember 2026).",
        "[8] Brezinski, D. dan Killalea, T. (2002). <i>RFC 3227, Guidelines for Evidence Collection and Archiving (BCP 55)</i>. https://datatracker.ietf.org/doc/html/rfc3227.",
        "[9] Malware-Traffic-Analysis.net. <i>2019-02-23 Traffic Analysis Exercise, Answers</i>. https://malware-traffic-analysis.net/2019/02/23/page2.html (diakses 7 Desember 2026).",
        "[10] Malware-Traffic-Analysis.net. <i>2015-03-31 Traffic Analysis Exercise, Answers</i>. https://malware-traffic-analysis.net/2015/03/31/page2.html (diakses 7 Desember 2026).",
    ]
    for ref in refs:
        story.append(Paragraph(ref, styles["RefItem"]))

    return story


def main() -> None:
    register_fonts()
    styles = build_styles()
    doc = ProposalDocTemplate(
        str(OUTPUT_PDF),
        title="Rencana Proyek Akhir: Network Forensics Pipeline | Kelompok 3",
        author="Kelompok 3 | Digital Forensics (ET234712), FTEIC ITS",
        subject="Proyek 5: Network Forensics Pipeline dengan Evidence-Grounded Forensic Triage Agent",
    )
    story = build_story(styles)
    doc.multiBuild(story)
    print(f"PDF berhasil dibuat: {OUTPUT_PDF} ({OUTPUT_PDF.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
