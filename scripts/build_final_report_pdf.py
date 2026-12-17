"""Bangkitkan Laporan Akhir Proyek Kelompok 3 (format akademik klasik ITS).

Menghasilkan:
  docs/Laporan Akhir Proyek Network Forensics Pipeline Kelompok 3.pdf

Tata letak mengikuti standar laporan akhir akademik ITS (Letter, margin
2,54 cm / 2,8 cm kiri, Times New Roman 12 pt spasi 1,5, rata kiri-kanan
dengan lekukan awal paragraf 1,25 cm, Courier New 10 pt untuk kode/berkas,
tanpa header berjalan, nomor halaman di tengah bawah: romawi untuk bagian
awal dan arab mulai BAB I, daftar isi 2-pass dengan titik pemimpin, serta
tabel grid penuh dengan tajuk abu-abu #D9D9D9).

Seluruh angka pengujian dibaca dari data nyata hasil eksekusi pipeline dan
benchmark 12 berkas PCAP publik.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from reportlab import rl_config
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT, TA_RIGHT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.pdfmetrics import registerFontFamily
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import (
    Flowable,
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
OUT_PDF = REPO_ROOT / "docs" / "Laporan Akhir Proyek Network Forensics Pipeline Kelompok 3.pdf"
EMBLEM_ITS = REPO_ROOT / "docs" / "assets" / "lambang-its.png"
SHOTS_DIR = REPO_ROOT / "docs" / "screenshots"

DEFAULT_BENCHMARK_JSON = REPO_ROOT / "docs" / "benchmarks" / "benchmark_12pcap.json"

BLACK = colors.HexColor("#000000")
HEADER_GRAY = colors.HexColor("#D9D9D9")
WHITE = colors.HexColor("#FFFFFF")

PAGE_W, PAGE_H = letter  # 612 x 792 pt
MARGIN_TOP = 2.54 * cm
MARGIN_BOTTOM = 2.54 * cm
MARGIN_LEFT = 2.80 * cm
MARGIN_RIGHT = 2.54 * cm
CONTENT_W = PAGE_W - MARGIN_LEFT - MARGIN_RIGHT  # ~460.63 pt (~16.25 cm)


# ---------------------------------------------------------------------------
# Registrasi Font Times New Roman & Courier New (fallback aman lintas OS)
# ---------------------------------------------------------------------------
def _register_fonts() -> tuple[str, str, str, str, str, str]:
    win_fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    t_reg = win_fonts / "times.ttf"
    t_bld = win_fonts / "timesbd.ttf"
    t_ita = win_fonts / "timesi.ttf"
    t_bi = win_fonts / "timesbi.ttf"
    c_reg = win_fonts / "cour.ttf"
    c_bld = win_fonts / "courbd.ttf"

    if t_reg.is_file() and t_bld.is_file() and t_ita.is_file() and t_bi.is_file():
        pdfmetrics.registerFont(TTFont("TimesNewRoman", str(t_reg)))
        pdfmetrics.registerFont(TTFont("TimesNewRoman-Bold", str(t_bld)))
        pdfmetrics.registerFont(TTFont("TimesNewRoman-Italic", str(t_ita)))
        pdfmetrics.registerFont(TTFont("TimesNewRoman-BoldItalic", str(t_bi)))
        registerFontFamily(
            "TimesNewRoman",
            normal="TimesNewRoman",
            bold="TimesNewRoman-Bold",
            italic="TimesNewRoman-Italic",
            boldItalic="TimesNewRoman-BoldItalic",
        )
        f_reg, f_bld, f_ita, f_bi = (
            "TimesNewRoman",
            "TimesNewRoman-Bold",
            "TimesNewRoman-Italic",
            "TimesNewRoman-BoldItalic",
        )
    else:
        f_reg, f_bld, f_ita, f_bi = (
            "Times-Roman",
            "Times-Bold",
            "Times-Italic",
            "Times-BoldItalic",
        )

    if c_reg.is_file() and c_bld.is_file():
        pdfmetrics.registerFont(TTFont("CourierNew", str(c_reg)))
        pdfmetrics.registerFont(TTFont("CourierNew-Bold", str(c_bld)))
        registerFontFamily(
            "CourierNew",
            normal="CourierNew",
            bold="CourierNew-Bold",
            italic="CourierNew",
            boldItalic="CourierNew-Bold",
        )
        m_reg, m_bld = "CourierNew", "CourierNew-Bold"
    else:
        m_reg, m_bld = "Courier", "Courier-Bold"

    rl_config.canvas_basefontname = f_reg
    return f_reg, f_bld, f_ita, f_bi, m_reg, m_bld


F_REG, F_BLD, F_ITA, F_BI, M_REG, M_BLD = _register_fonts()


def code(text: str) -> str:
    return f'<font name="{M_REG}" size="10">{text}</font>'


def code_sm(text: str, size: float = 8.5) -> str:
    return f'<font name="{M_REG}" size="{size}">{text}</font>'


def _to_roman(n: int) -> str:
    vals = [(10, "x"), (9, "ix"), (5, "v"), (4, "iv"), (1, "i")]
    out = []
    rem = n
    for v, sym in vals:
        while rem >= v:
            out.append(sym)
            rem -= v
    return "".join(out)


# ---------------------------------------------------------------------------
# Gaya Paragraf Klasik ITS
# ---------------------------------------------------------------------------
S_COVER_TOP = ParagraphStyle(
    "CoverTop",
    fontName=F_BLD,
    fontSize=14,
    leading=21,
    alignment=TA_CENTER,
    textColor=BLACK,
)
S_COVER_TITLE = ParagraphStyle(
    "CoverTitle",
    fontName=F_BLD,
    fontSize=14,
    leading=21,
    alignment=TA_CENTER,
    textColor=BLACK,
)
S_COVER_LABEL = ParagraphStyle(
    "CoverLabel",
    fontName=F_REG,
    fontSize=12,
    leading=18,
    alignment=TA_CENTER,
    textColor=BLACK,
)
S_COVER_GROUP = ParagraphStyle(
    "CoverGroup",
    fontName=F_BLD,
    fontSize=12,
    leading=18,
    alignment=TA_CENTER,
    textColor=BLACK,
)
S_COVER_NAME = ParagraphStyle(
    "CoverName",
    fontName=F_REG,
    fontSize=12,
    leading=18,
    alignment=TA_LEFT,
    textColor=BLACK,
)
S_COVER_NRP = ParagraphStyle(
    "CoverNrp",
    fontName=F_REG,
    fontSize=12,
    leading=18,
    alignment=TA_RIGHT,
    textColor=BLACK,
)
S_COVER_INST = ParagraphStyle(
    "CoverInst",
    fontName=F_BLD,
    fontSize=12,
    leading=18,
    alignment=TA_CENTER,
    textColor=BLACK,
)

S_CHAPTER = ParagraphStyle(
    "ChapterTitle",
    fontName=F_BLD,
    fontSize=14,
    leading=21,
    alignment=TA_CENTER,
    textColor=BLACK,
    spaceBefore=0,
    spaceAfter=14,
    keepWithNext=True,
)
S_H2 = ParagraphStyle(
    "Heading2",
    fontName=F_BLD,
    fontSize=12,
    leading=18,
    alignment=TA_LEFT,
    textColor=BLACK,
    spaceBefore=12,
    spaceAfter=4,
    keepWithNext=True,
)
S_H3 = ParagraphStyle(
    "Heading3",
    fontName=F_BLD,
    fontSize=12,
    leading=18,
    alignment=TA_LEFT,
    textColor=BLACK,
    spaceBefore=10,
    spaceAfter=3,
    keepWithNext=True,
)
S_BODY = ParagraphStyle(
    "Body",
    fontName=F_REG,
    fontSize=12,
    leading=18,
    alignment=TA_JUSTIFY,
    firstLineIndent=1.25 * cm,
    textColor=BLACK,
    spaceBefore=0,
    spaceAfter=6,
)
S_KEYWORDS = ParagraphStyle(
    "Keywords",
    fontName=F_REG,
    fontSize=12,
    leading=18,
    alignment=TA_LEFT,
    firstLineIndent=0,
    textColor=BLACK,
    spaceBefore=6,
    spaceAfter=6,
)
S_LIST = ParagraphStyle(
    "ListItem",
    fontName=F_REG,
    fontSize=12,
    leading=18,
    alignment=TA_JUSTIFY,
    leftIndent=1.80 * cm,
    firstLineIndent=-0.55 * cm,
    textColor=BLACK,
    spaceBefore=0,
    spaceAfter=4,
)
S_CMD = ParagraphStyle(
    "CommandLine",
    fontName=M_REG,
    fontSize=9.5,
    leading=14,
    alignment=TA_CENTER,
    textColor=BLACK,
    spaceBefore=6,
    spaceAfter=8,
)
S_TBL_CAP = ParagraphStyle(
    "TableCaption",
    fontName=F_REG,
    fontSize=11,
    leading=15,
    alignment=TA_CENTER,
    textColor=BLACK,
    spaceBefore=8,
    spaceAfter=4,
    keepWithNext=True,
)
S_TBL_NOTE = ParagraphStyle(
    "TableNote",
    fontName=F_REG,
    fontSize=9.5,
    leading=13,
    alignment=TA_LEFT,
    textColor=BLACK,
    spaceBefore=3,
    spaceAfter=8,
)
S_FIG_CAP = ParagraphStyle(
    "FigCaption",
    fontName=F_REG,
    fontSize=11,
    leading=15,
    alignment=TA_CENTER,
    textColor=BLACK,
    spaceBefore=4,
    spaceAfter=10,
)
S_BIB = ParagraphStyle(
    "Bibliography",
    fontName=F_REG,
    fontSize=12,
    leading=18,
    alignment=TA_LEFT,
    leftIndent=1.25 * cm,
    firstLineIndent=-1.25 * cm,
    textColor=BLACK,
    spaceBefore=0,
    spaceAfter=6,
)

# Gaya sel tabel
S_TH = ParagraphStyle(
    "TH",
    fontName=F_BLD,
    fontSize=10,
    leading=13,
    alignment=TA_CENTER,
    textColor=BLACK,
)
S_TH_SM = ParagraphStyle(
    "THSm",
    fontName=F_BLD,
    fontSize=8.5,
    leading=11,
    alignment=TA_CENTER,
    textColor=BLACK,
)
S_TD = ParagraphStyle(
    "TD",
    fontName=F_REG,
    fontSize=10,
    leading=13.5,
    alignment=TA_LEFT,
    textColor=BLACK,
)
S_TD_C = ParagraphStyle(
    "TDC",
    fontName=F_REG,
    fontSize=10,
    leading=13.5,
    alignment=TA_CENTER,
    textColor=BLACK,
)
S_TD_B = ParagraphStyle(
    "TDB",
    fontName=F_BLD,
    fontSize=10,
    leading=13.5,
    alignment=TA_LEFT,
    textColor=BLACK,
)
S_TD_BC = ParagraphStyle(
    "TDBC",
    fontName=F_BLD,
    fontSize=10,
    leading=13.5,
    alignment=TA_CENTER,
    textColor=BLACK,
)
S_TD_SM = ParagraphStyle(
    "TDSm",
    fontName=F_REG,
    fontSize=8.5,
    leading=11.5,
    alignment=TA_LEFT,
    textColor=BLACK,
)
S_TD_SMC = ParagraphStyle(
    "TDSmC",
    fontName=F_REG,
    fontSize=8.5,
    leading=11.5,
    alignment=TA_CENTER,
    textColor=BLACK,
)
S_TD_SMB = ParagraphStyle(
    "TDSmB",
    fontName=F_BLD,
    fontSize=8.5,
    leading=11.5,
    alignment=TA_CENTER,
    textColor=BLACK,
)
S_KV_LABEL = ParagraphStyle(
    "KVLabel",
    fontName=F_BLD,
    fontSize=10,
    leading=13.5,
    alignment=TA_CENTER,
    textColor=BLACK,
)
S_KV_VAL = ParagraphStyle(
    "KVVal",
    fontName=F_REG,
    fontSize=10,
    leading=13.5,
    alignment=TA_LEFT,
    textColor=BLACK,
)
S_KV_VAL_C = ParagraphStyle(
    "KVValC",
    fontName=F_REG,
    fontSize=10,
    leading=13.5,
    alignment=TA_CENTER,
    textColor=BLACK,
)


# ---------------------------------------------------------------------------
# Flowable Penanda Halaman (2-Pass TOC) & Baris Titik Pemimpin
# ---------------------------------------------------------------------------
class _TocEntry:
    def __init__(self, key: str, label: str, level: int) -> None:
        self.key = key
        self.label = label
        self.level = level


class _TocMarker(Flowable):
    """Flowable tak terlihat yang mencatat nomor halaman absolut saat render."""

    def __init__(self, key: str, recorder: dict[str, int]) -> None:
        super().__init__()
        self.key = key
        self.recorder = recorder
        self.width = 0
        self.height = 0

    def draw(self) -> None:
        self.recorder[self.key] = self.canv.getPageNumber()


class _TocLeaderRow(Flowable):
    """Satu baris Daftar Isi dengan titik pemimpin sejajar dan nomor rata kanan."""

    def __init__(
        self,
        label: str,
        page_str: str,
        level: int,
        width: float = CONTENT_W,
    ) -> None:
        super().__init__()
        self.label = label
        self.page_str = page_str
        self.level = level
        self.width = width
        self.height = 20 if level == 0 else 18

    def draw(self) -> None:
        c = self.canv
        c.saveState()
        font_name = F_BLD if self.level == 0 else F_REG
        font_size = 11.5 if self.level == 0 else 11.5
        indent = 0.0 if self.level == 0 else 0.70 * cm
        y = 4.5

        c.setFillColor(BLACK)
        c.setFont(font_name, font_size)
        c.drawString(indent, y, self.label)

        c.setFont(F_REG, font_size)
        page_w = pdfmetrics.stringWidth(self.page_str, F_REG, font_size)
        c.drawRightString(self.width, y, self.page_str)

        label_w = pdfmetrics.stringWidth(self.label, font_name, font_size)
        start_x = indent + label_w + 3.0
        end_x = self.width - page_w - 6.0

        step = 3.8
        # Sejajarkan titik ke kisi global agar rapi vertikal antarbaris
        first_dot = (int(start_x / step) + 1) * step
        x = first_dot
        while x <= end_x:
            c.drawString(x, y, ".")
            x += step
        c.restoreState()


# ---------------------------------------------------------------------------
# Canvas Sederhana Tanpa Header Berjalan (Hanya Nomor Halaman di Bawah Tengah)
# ---------------------------------------------------------------------------
def _make_canvas_factory(body_start_abs_page: int):
    class ClassicAcademicCanvas(rl_canvas.Canvas):
        def showPage(self) -> None:
            abs_page = self.getPageNumber()
            if abs_page > 1:
                self.saveState()
                self.setFont(F_REG, 11)
                self.setFillColor(BLACK)
                if abs_page < body_start_abs_page:
                    # Halaman bagian awal (Abstrak, Daftar Isi) pakai angka romawi kecil
                    label = _to_roman(abs_page - 1)
                else:
                    # Halaman isi mulai BAB I bernomor arab 1, 2, 3, ...
                    label = str(abs_page - body_start_abs_page + 1)
                self.drawCentredString(PAGE_W / 2.0, 1.35 * cm, label)
                self.restoreState()
            super().showPage()

    return ClassicAcademicCanvas


# ---------------------------------------------------------------------------
# Helper Pembangun Tabel & Gambar Klasik
# ---------------------------------------------------------------------------
def _classic_table(
    headers: list[str],
    rows: list[list[Any]],
    col_widths: list[float],
    *,
    aligns: list[str] | None = None,
    compact: bool = False,
    bold_rows: set[int] | None = None,
) -> Table:
    bold_rows = bold_rows or set()
    th_style = S_TH_SM if compact else S_TH
    hdr_cells = [Paragraph(h, th_style) for h in headers]
    data: list[list[Any]] = [hdr_cells]

    for r_idx, row in enumerate(rows):
        is_bold = r_idx in bold_rows
        row_cells = []
        for c_idx, val in enumerate(row):
            if isinstance(val, Paragraph):
                row_cells.append(val)
                continue
            al = aligns[c_idx] if aligns and c_idx < len(aligns) else "L"
            if compact:
                st = S_TD_SMB if is_bold else (S_TD_SMC if al == "C" else S_TD_SM)
            else:
                if is_bold:
                    st = S_TD_BC if al == "C" else S_TD_B
                else:
                    st = S_TD_C if al == "C" else S_TD
            row_cells.append(Paragraph(str(val), st))
        data.append(row_cells)

    pad_x = 3.5 if compact else 5.5
    pad_y = 3.5 if compact else 4.5
    tbl = Table(data, colWidths=col_widths, repeatRows=1, hAlign="CENTER")
    tbl.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, BLACK),
                ("BACKGROUND", (0, 0), (-1, 0), HEADER_GRAY),
                ("BACKGROUND", (0, 1), (-1, -1), WHITE),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), pad_x),
                ("RIGHTPADDING", (0, 0), (-1, -1), pad_x),
                ("TOPPADDING", (0, 0), (-1, -1), pad_y),
                ("BOTTOMPADDING", (0, 0), (-1, -1), pad_y),
            ]
        )
    )
    return tbl


def _kv_evidence_table(rows: list[tuple[str, str, bool]], width: float = 15.6 * cm) -> Table:
    """Tabel bukti key-value gaya Kelompok 1 (kolom kiri abu-abu bold, kanan putih)."""
    w_left = 4.1 * cm
    w_right = width - w_left
    data = []
    for k, v, centered in rows:
        data.append(
            [
                Paragraph(k, S_KV_LABEL),
                Paragraph(v, S_KV_VAL_C if centered else S_KV_VAL),
            ]
        )
    tbl = Table(data, colWidths=[w_left, w_right], hAlign="CENTER")
    tbl.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, BLACK),
                ("BACKGROUND", (0, 0), (0, -1), HEADER_GRAY),
                ("BACKGROUND", (1, 0), (1, -1), WHITE),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return tbl


def _scaled_image(path: Path, max_w: float, max_h: float) -> Image:
    img = Image(str(path))
    iw, ih = float(img.imageWidth), float(img.imageHeight)
    scale = min(max_w / iw, max_h / ih)
    img.drawWidth = iw * scale
    img.drawHeight = ih * scale
    img.hAlign = "CENTER"
    return img


def _framed_figure(path: Path, max_w: float, max_h: float, caption: str) -> KeepTogether:
    img = _scaled_image(path, max_w, max_h)
    frame = Table([[img]], colWidths=[img.drawWidth + 2], hAlign="CENTER")
    frame.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.5, BLACK),
                ("LEFTPADDING", (0, 0), (-1, -1), 1),
                ("RIGHTPADDING", (0, 0), (-1, -1), 1),
                ("TOPPADDING", (0, 0), (-1, -1), 1),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
            ]
        )
    )
    return KeepTogether([Spacer(1, 4), frame, Paragraph(caption, S_FIG_CAP)])


def _side_by_side_figures(
    left_path: Path, right_path: Path, caption: str, max_h: float = 8.4 * cm
) -> KeepTogether:
    col_w = (CONTENT_W - 0.5 * cm) / 2.0
    im_l = _scaled_image(left_path, col_w - 4, max_h)
    im_r = _scaled_image(right_path, col_w - 4, max_h)
    f_l = Table([[im_l]], colWidths=[im_l.drawWidth + 2], hAlign="CENTER")
    f_l.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.5, BLACK),
                ("LEFTPADDING", (0, 0), (-1, -1), 1),
                ("RIGHTPADDING", (0, 0), (-1, -1), 1),
                ("TOPPADDING", (0, 0), (-1, -1), 1),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
            ]
        )
    )
    f_r = Table([[im_r]], colWidths=[im_r.drawWidth + 2], hAlign="CENTER")
    f_r.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (-1, -1), 0.5, BLACK),
                ("LEFTPADDING", (0, 0), (-1, -1), 1),
                ("RIGHTPADDING", (0, 0), (-1, -1), 1),
                ("TOPPADDING", (0, 0), (-1, -1), 1),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
            ]
        )
    )
    pair = Table([[f_l, f_r]], colWidths=[col_w, col_w], hAlign="CENTER")
    pair.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("LEFTPADDING", (0, 0), (-1, -1), 2),
                ("RIGHTPADDING", (0, 0), (-1, -1), 2),
            ]
        )
    )
    return KeepTogether([Spacer(1, 4), pair, Paragraph(caption, S_FIG_CAP)])


def _fmt_int(n: int) -> str:
    return f"{n:,}".replace(",", ".")


def _fmt_size(n: int) -> str:
    if n >= 1024 * 1024:
        return f"{n / (1024 * 1024):.2f} MB".replace(".", ",")
    return f"{n / 1024:.1f} KB".replace(".", ",")


def _fmt_sec(s: float) -> str:
    return f"{s:.2f} s".replace(".", ",")


def _split_sha(h: str) -> str:
    return f"{code_sm(h[:32], 9)}<br/>{code_sm(h[32:], 9)}"


# ---------------------------------------------------------------------------
# Pembangun Cerita (Story) Lengkap - 2-Pass untuk Daftar Isi Akurat
# ---------------------------------------------------------------------------
def _build_story(
    bench_data: dict[str, Any],
    toc_pages: dict[str, int],
    body_start_abs_page: int,
    recorder: dict[str, int],
) -> list[Any]:
    story: list[Any] = []
    benchmarks: list[dict[str, Any]] = bench_data["benchmarks"]
    by_id = {b["case_id"]: b for b in benchmarks}
    tamper = bench_data["tamper_sabotage_test"]

    toc_entries: list[_TocEntry] = [
        _TocEntry("bab1", "BAB I PENDAHULUAN", 0),
        _TocEntry("s1_1", "1.1 Latar Belakang", 1),
        _TocEntry("s1_2", "1.2 Rumusan Masalah", 1),
        _TocEntry("s1_3", "1.3 Tujuan", 1),
        _TocEntry("s1_4", "1.4 Batasan Masalah", 1),
        _TocEntry("bab2", "BAB II DASAR TEORI", 0),
        _TocEntry("s2_1", "2.1 Chain of Custody, SHA-256, dan RFC 3161", 1),
        _TocEntry("s2_2", "2.2 Rekonstruksi Sesi dengan Zeek, tshark, dan Dekripsi TLS", 1),
        _TocEntry("s2_3", "2.3 Deteksi Anomali Jaringan Deterministik dan MITRE ATT&CK", 1),
        _TocEntry("s2_4", "2.4 Karantina Artefak Berbahaya dan Verifikasi Sitasi Lapisan 5b", 1),
        _TocEntry("s2_5", "2.5 Arsitektur Cloud Azure Scale-to-Zero", 1),
        _TocEntry("bab3", "BAB III METODOLOGI DAN PERANCANGAN SISTEM", 0),
        _TocEntry("s3_1", "3.1 Arsitektur Sistem", 1),
        _TocEntry("s3_2", "3.2 Modul Sistem dan Pembagian Tugas", 1),
        _TocEntry("s3_3", "3.3 Dataset", 1),
        _TocEntry("s3_4", "3.4 Skenario Pengujian", 1),
        _TocEntry("s3_5", "3.5 Model Biaya", 1),
        _TocEntry("bab4", "BAB IV HASIL DAN PEMBAHASAN", 0),
        _TocEntry("s4_1", "4.1 Ringkasan Hasil Pengujian", 1),
        _TocEntry("s4_2", "4.2 Akurasi Deteksi dan Eliminasi Alarm Palsu", 1),
        _TocEntry("s4_3", "4.3 Contoh Bukti Paket, Karantina Malware, dan Verifikasi Chain of Custody", 1),
        _TocEntry("s4_4", "4.4 Audit Lapisan 5b, Web Studio, dan Terminal Live Azure", 1),
        _TocEntry("s4_5", "4.5 Analisis Kinerja, Pengujian Otomatis, dan Biaya Azure", 1),
        _TocEntry("bab5", "BAB V PENUTUP", 0),
        _TocEntry("s5_1", "5.1 Kesimpulan", 1),
        _TocEntry("s5_2", "5.2 Keterbatasan dan Saran", 1),
        _TocEntry("dp", "DAFTAR PUSTAKA", 0),
    ]

    def mark(key: str) -> None:
        story.append(_TocMarker(key, recorder))

    def chapter(key: str, num_line: str, title_line: str) -> None:
        story.append(PageBreak())
        mark(key)
        story.append(Paragraph(f"{num_line}<br/>{title_line}", S_CHAPTER))

    def h2(key: str, text: str) -> None:
        mark(key)
        story.append(Paragraph(text, S_H2))

    def h3(text: str) -> None:
        story.append(Paragraph(text, S_H3))

    def p(text: str) -> None:
        story.append(Paragraph(text, S_BODY))

    def li(num: int, text: str) -> None:
        story.append(Paragraph(f"{num}.&nbsp;&nbsp;{text}", S_LIST))

    # =======================================================================
    # HALAMAN SAMPUL (Klona persis kel1_p01.png)
    # =======================================================================
    story.append(Spacer(1, 0.25 * cm))
    story.append(
        Paragraph(
            "LAPORAN AKHIR PROYEK<br/>MATA KULIAH FORENSIK DIGITAL (ET234712)",
            S_COVER_TOP,
        )
    )
    story.append(Spacer(1, 0.70 * cm))
    story.append(
        Paragraph(
            "NETWORK FORENSICS PIPELINE:<br/>"
            "REKONSTRUKSI LALU LINTAS JARINGAN, DETEKSI ANCAMAN,<br/>"
            "DAN VERIFIKASI RANTAI BUKTI BERBASIS CLOUD AZURE",
            S_COVER_TITLE,
        )
    )
    story.append(Spacer(1, 0.90 * cm))

    if EMBLEM_ITS.is_file():
        emblem = _scaled_image(EMBLEM_ITS, 6.5 * cm, 6.5 * cm)
        story.append(emblem)
    story.append(Spacer(1, 0.85 * cm))

    story.append(Paragraph("Disusun oleh:", S_COVER_LABEL))
    story.append(Paragraph("Kelompok 3", S_COVER_GROUP))
    story.append(Spacer(1, 0.20 * cm))

    members = [
        ("Mochammad Atha Tajuddin", "5027241093"),
        ("Nisrina Atiqah Dwiputri Ridzki", "5027231075"),
        ("Oscaryavat Viryavan", "5027241053"),
        ("Arya Bisma Putra Refman", "5027241036"),
    ]
    mem_tbl = Table(
        [[Paragraph(n, S_COVER_NAME), Paragraph(nrp, S_COVER_NRP)] for n, nrp in members],
        colWidths=[7.0 * cm, 3.0 * cm],
        hAlign="CENTER",
    )
    mem_tbl.setStyle(
        TableStyle(
            [
                ("LEFTPADDING", (0, 0), (-1, -1), 2),
                ("RIGHTPADDING", (0, 0), (-1, -1), 2),
                ("TOPPADDING", (0, 0), (-1, -1), 1.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(mem_tbl)
    story.append(Spacer(1, 1.05 * cm))
    story.append(
        Paragraph(
            "DEPARTEMEN TEKNOLOGI INFORMASI<br/>"
            "FAKULTAS TEKNOLOGI ELEKTRO DAN INFORMATIKA CERDAS<br/>"
            "INSTITUT TEKNOLOGI SEPULUH NOPEMBER<br/>"
            "SURABAYA<br/>"
            "2026",
            S_COVER_INST,
        )
    )

    # =======================================================================
    # ABSTRAK (Halaman i)
    # =======================================================================
    story.append(PageBreak())
    story.append(Paragraph("ABSTRAK", S_CHAPTER))
    p(
        "Rekaman lalu lintas jaringan berformat "
        + code(".pcap")
        + " dan "
        + code(".pcapng")
        + " menyimpan jejak serangan yang penting, namun pemeriksaan paket secara manual "
        "memakan waktu dan rentan kesalahan, terlebih ketika muatan terenkripsi TLS atau "
        "disamarkan sebagai berkas media biasa. Proyek ini membangun "
        "<i>Network Forensics Pipeline</i> (NFP), sebuah sistem analisis forensik jaringan "
        "hibrida yang berjalan luring di perangkat penyidik sekaligus terintegrasi dengan "
        "layanan <i>cloud</i> Microsoft Azure (Blob Storage WORM 20 hari, Event Grid, "
        "Container Apps Job "
        + code("job-nfp")
        + ", dan <i>workbench</i> ACI "
        + code("wb-*")
        + "). Sistem dibagi menjadi lima modul deterministik (Collect, Protect, Extract, "
        "Detect, Report) dan satu lapisan triase AI opsional (Lapisan 5b) yang menjaga "
        "keutuhan barang bukti melalui rantai hash SHA-256 ("
        + "<i>chain of custody</i>) dan pembuktian hingga nomor paket."
    )
    p(
        "Pengujian menyeluruh pada 12 berkas PCAP publik (termasuk Palo Alto Unit 42, "
        "Elastic "
        + "<i>iodine DNS tunneling</i>, Emotet, penyamaran biner PE sebagai gambar "
        + code(".png")
        + ", TrickBot, CTU-13, Heartbleed, TLS 1.3 dengan "
        + code("SSLKEYLOGFILE")
        + ", PCAPNG DSB, serta lalu lintas normal M57-Patents) menghasilkan status "
        "verifikasi "
        + "<i>chain of custody</i> LULUS 12 dari 12 kasus, 0 alarm palsu pada M57-Patents "
        "dan kueri SRV Active Directory, serta mendeteksi sabotase 1-byte dengan status "
        "GAGAL. Evaluasi "
        + "<i>ground truth</i> sintetis mencapai <i>precision</i> 100%, <i>recall</i> "
        "100%, dan F1-score 1,00. Seluruh 154 pengujian otomatis (144 unit, 2 evaluasi, "
        "8 integrasi) lulus tanpa kesalahan, dan eksekusi <i>cloud</i> "
        + code("job-nfp-dcq2v")
        + " menghasilkan bundel STIX 2.1 serta stempel waktu RFC 3161 dengan biaya "
        "<i>compute</i> nol saat sistem berhenti."
    )
    story.append(
        Paragraph(
            "<b>Kata kunci:</b> <i>forensik jaringan, chain of custody, Zeek, tshark, "
            "deteksi deterministik, karantina malware, STIX 2.1, Azure Container Apps</i>",
            S_KEYWORDS,
        )
    )

    # =======================================================================
    # DAFTAR ISI (Halaman ii)
    # =======================================================================
    story.append(PageBreak())
    story.append(Paragraph("DAFTAR ISI", S_CHAPTER))
    for entry in toc_entries:
        abs_p = toc_pages.get(entry.key)
        if abs_p is not None and body_start_abs_page > 0:
            arabic_p = abs_p - body_start_abs_page + 1
            page_str = str(max(1, arabic_p))
        else:
            page_str = "1"
        story.append(_TocLeaderRow(entry.label, page_str, entry.level))

    # =======================================================================
    # BAB I PENDAHULUAN (Halaman 1)
    # =======================================================================
    chapter("bab1", "BAB I", "PENDAHULUAN")

    h2("s1_1", "1.1 Latar Belakang")
    p(
        "Dalam penanganan insiden keamanan siber, rekaman lalu lintas paket jaringan "
        "("
        + code(".pcap")
        + " dan "
        + code(".pcapng")
        + ") merupakan sumber bukti yang lengkap karena merekam komunikasi pada tingkat "
        "<i>frame</i> tanpa bergantung pada log sistem operasi yang dapat dimanipulasi "
        "penyerang. Namun, volume paket yang besar serta penggunaan enkripsi TLS, "
        "penyamaran ekstensi berkas berbahaya, dan teknik terowongan DNS menyulitkan "
        "penyidik untuk merekonstruksi kronologi kejadian secara manual. Pemeriksaan "
        "satu per satu di Wireshark tidak efisien apabila tidak disertai indeks sesi, "
        "profil <i>host</i>, serta daftar peringatan yang terstruktur."
    )
    p(
        "Di samping kebutuhan kecepatan analisis, prosedur forensik digital menuntut "
        "dua syarat utama: barang bukti asli tidak boleh berubah selama pemrosesan, dan "
        "setiap kesimpulan laporan harus dapat diverifikasi ulang hingga ke nomor paket "
        "dan berkas artefak asalnya. Pemanfaatan model bahasa lokal (LLM) untuk membantu "
        "merangkum rantai serangan juga membawa risiko halusinasi apabila keluaran model "
        "diterima tanpa validasi silang. Oleh karena itu, proyek ini membangun "
        "<i>Network Forensics Pipeline</i> (NFP) yang memisahkan pemrosesan deterministik "
        "dari lapisan triase AI terverifikasi, sekaligus mendukung eksekusi luring dan "
        "pemrosesan otomatis berbasis <i>cloud</i> Azure."
    )

    h2("s1_2", "1.2 Rumusan Masalah")
    li(
        1,
        "Bagaimana merancang "
        "<i>pipeline</i> forensik jaringan dari berkas "
        + code(".pcap")
        + "/"
        + code(".pcapng")
        + " beserta TLS "
        "<i>key log</i> opsional yang menjaga integritas barang bukti melalui "
        "<i>chain of custody</i> SHA-256 secara konsisten di perangkat lokal maupun "
        "<i>cloud</i> Azure?",
    )
    li(
        2,
        "Bagaimana mengekstrak sesi protokol, profil "
        "<i>host</i>, indeks paket, serta mengkarantina artefak unduhan berbahaya "
        "(termasuk biner PE yang disamarkan sebagai berkas gambar) tanpa memicu eksekusi "
        "atau pemblokiran antivirus lokal?",
    )
    li(
        3,
        "Seberapa akurat aturan deteksi deterministik dalam mengenali "
        "<i>beaconing</i> C2, <i>DNS tunneling</i>, eksfiltrasi data, unduhan "
        "eksekusi, anomali TLS, dan C2 HTTP sambil menekan alarm palsu "
        "(<i>false positive</i>)?",
    )
    li(
        4,
        "Bagaimana mengintegrasikan bantuan triase AI lokal (Lapisan 5b), antarmuka "
        "Web Studio dengan terminal langsung "
        "<i>workbench</i> Azure, serta model biaya <i>scale-to-zero</i> agar tetap "
        "transparan dan hemat kredit?",
    )

    h2("s1_3", "1.3 Tujuan")
    li(
        1,
        "Membangun lima modul inti deterministik (Collect, Protect, Extract, Detect, "
        "dan Report) yang terhubung melalui kontrak berkas terstruktur dan diverifikasi "
        "rantai hash SHA-256 serta arsitektur Azure WORM 20 hari.",
    )
    li(
        2,
        "Mengukur akurasi deteksi ("
        "<i>precision</i>, <i>recall</i>, F1-score) pada dataset sintetis berlabel "
        "serta memvalidasi kinerja "
        "<i>pipeline</i> pada 12 berkas PCAP publik nyata.",
    )
    li(
        3,
        "Menerapkan verifikasi sitasi deterministik (Lapisan 5b) yang menolak klaim "
        "tidak konsisten secara otomatis serta menyajikan laporan PDF dan linimasa HTML "
        "yang tertaut langsung ke "
        + code("zeek_uid")
        + " dan "
        + code("frame.number")
        + ".",
    )
    li(
        4,
        "Menyediakan Web Studio dengan kontrol terminal interaktif langsung ke "
        "kontainer Azure "
        + code("wb-arya")
        + " serta menguji efisiensi biaya <i>scale-to-zero</i> pada langganan "
        "Azure for Students.",
    )

    h2("s1_4", "1.4 Batasan Masalah")
    li(
        1,
        "Sistem memproses rekaman lalu lintas pasif ("
        "<i>offline capture</i>) berformat "
        + code(".pcap")
        + " dan "
        + code(".pcapng")
        + ", bukan penyadapan paket langsung dari antarmuka jaringan secara "
        "<i>real-time</i>.",
    )
    li(
        2,
        "Dekripsi isi muatan HTTPS (TLS 1.2 ECDHE dan TLS 1.3) memerlukan berkas "
        + code("SSLKEYLOGFILE")
        + " eksternal atau blok rahasia tertanam (PCAPNG DSB). Tanpa kunci sesi, "
        "analisis tetap berjalan pada metadata TLS (SNI, versi, sidik jari JA4), DNS, "
        "HTTP, dan profil koneksi.",
    )
    li(
        3,
        "Pada host Windows lokal tanpa biner native Zeek dan "
        + code("tshark")
        + ", ekstraksi berjalan menggunakan mesin "
        + code("python-fallback")
        + " deterministik; ekstraksi penuh dengan "
        + code("zeek 9.0.2")
        + " (JA4) dan "
        + code("TShark 4.4.19")
        + " dijalankan pada "
        "<i>worker</i> "
        + code("job-nfp")
        + " dan <i>workbench</i> ACI Azure.",
    )
    li(
        4,
        "Lapisan 5b hanya menghubungi layanan Ollama pada alamat "
        "<i>loopback</i> "
        + code("127.0.0.1:11434")
        + " dan secara otomatis beralih ke mode aturan luring ("
        + code("--ai-mode off")
        + ") apabila layanan tidak tersedia; seluruh API LLM eksternal dinonaktifkan "
        "demi kerahasiaan barang bukti.",
    )

    # =======================================================================
    # BAB II DASAR TEORI
    # =======================================================================
    chapter("bab2", "BAB II", "DASAR TEORI")

    h2("s2_1", "2.1 Chain of Custody, SHA-256, dan RFC 3161")
    p(
        "<i>Chain of custody</i> adalah catatan kronologis yang membuktikan bahwa "
        "barang bukti digital tidak mengalami perubahan sejak tahap akuisisi hingga "
        "penyajian laporan. Pedoman NIST SP 800-86 (Kent dkk., 2006) dan RFC 3227 "
        "(Brezinski dan Killalea, 2002) mewajibkan penyidik bekerja pada salinan kerja "
        "dan membiarkan berkas bukti asli dalam status baca saja ("
        "<i>read-only</i>). Fungsi hash kriptografis SHA-256 menghasilkan sidik jari "
        "256-bit yang berubah total bila satu bit masukan diubah. Dengan mengaitkan "
        "setiap entri log pada hash entri sebelumnya ("
        + code("prev_hash")
        + " dan "
        + code("entry_hash")
        + "), setiap penghapusan atau penyisipan baris pada "
        + code("custody.jsonl")
        + " langsung terdeteksi saat verifikasi."
    )
    p(
        "Pada lapisan penyimpanan "
        "<i>cloud</i>, integritas diperkuat dengan kebijakan penyimpanan "
        "<i>Write-Once-Read-Many</i> (WORM) selama 20 hari pada kontainer Azure Blob "
        + code("evidence")
        + " sehingga bukti tidak dapat diubah atau dihapus oleh siapa pun selama masa "
        "retensi. Selain itu, worker cloud menandatangani ringkasan bukti ke "
        "<i>Time-Stamping Authority</i> (TSA) sesuai standar RFC 3161 (Adams dkk., "
        "2001) guna menghasilkan token "
        + code(".tsr")
        + " sebagai bukti kriptografis waktu pemrosesan."
    )

    h2("s2_2", "2.2 Rekonstruksi Sesi dengan Zeek, tshark, dan Dekripsi TLS")
    p(
        "Zeek (Paxson, 1999) adalah kerangka kerja pemantauan jaringan yang mengubah "
        "aliran paket mentah menjadi log transaksi terstruktur seperti "
        + code("conn.log")
        + ", "
        + code("dns.log")
        + ", "
        + code("http.log")
        + ", "
        + code("ssl.log")
        + ", dan "
        + code("files.log")
        + ". Setiap sesi koneksi memperoleh pengenal unik "
        + code("uid")
        + " yang memudahkan korelasi lintas protokol. Sementara itu, "
        + code("tshark")
        + " dari perangkat Wireshark menyediakan akses hingga tingkat paket "
        "("
        + code("frame.number")
        + "), ekstraksi objek HTTP, serta pemetaan nama <i>host</i> dari DHCP, "
        "NetBIOS, dan Kerberos."
    )
    p(
        "Pada komunikasi HTTPS modern yang menggunakan pertukaran kunci "
        "<i>ephemeral</i> (ECDHE pada TLS 1.2 dan seluruh sesi TLS 1.3 sesuai RFC "
        "8446), kunci privat server tidak lagi cukup untuk mendekripsi rekaman paket. "
        "Dekripsi forensik dilakukan memanfaatkan kunci simetris per sesi dari "
        + code("SSLKEYLOGFILE")
        + " atau "
        "<i>Decryption Secrets Block</i> (DSB, tipe blok "
        + code("0x0000000A")
        + ") yang tertanam di dalam berkas "
        + code(".pcapng")
        + ". Jika kunci tidak tersedia, identifikasi klien TLS tetap dapat dilakukan "
        "melalui sidik jari JA4 (FoxIO, 2023) yang merangkum versi protokol, daftar "
        "<i>cipher suite</i>, dan ekstensi pada pesan <i>ClientHello</i>."
    )

    h2("s2_3", "2.3 Deteksi Anomali Jaringan Deterministik dan MITRE ATT&CK")
    p(
        "Deteksi deterministik berbasis aturan digunakan sebagai lapisan primer "
        "karena sifatnya yang transparan, dapat direproduksi, dan mudah diaudit di "
        "persidangan. Pola komunikasi periodik "
        "<i>Command and Control</i> (C2) diukur menggunakan koefisien variasi (CV) "
        "interval antarkoneksi: nilai CV mendekati nol menandakan "
        "<i>beaconing</i> teratur. Terowongan DNS ("
        "<i>DNS tunneling</i>) dikenali dari tingginya jumlah subdomain unik di bawah "
        "satu domain induk, panjang rata-rata kueri, dan proporsi tipe rekaman TXT "
        "atau NULL. Eksfiltrasi data dideteksi melalui rasio unggahan dibandingkan "
        "unduhan ke tujuan eksternal, sedangkan komunikasi C2 HTTP dikenali dari "
        "koneksi langsung ke alamat IP eksternal, "
        "<i>User-Agent</i> skrip sistem (seperti PowerShell), parameter pengintaian "
        "antivirus, serta ketidakcocokan ekstensi berkas dengan tipe MIME."
    )
    p(
        "Setiap peringatan yang dihasilkan dipetakan ke kerangka kerja MITRE ATT&CK "
        "(Strom dkk., 2018), seperti "
        + code("T1071.001")
        + " (Protokol Web), "
        + code("T1071.004")
        + " (DNS), "
        + code("T1059.001")
        + " (PowerShell), "
        + code("T1105")
        + " (Transfer Alat Masuk), "
        + code("T1036")
        + " (Penyamaran), dan "
        + code("T1041")
        + " (Eksfiltrasi melalui Kanal C2). Untuk pertukaran intelijen ancaman yang "
        "terverifikasi, hasil deteksi juga dikemas dalam format OASIS STIX 2.1 "
        "(Jordan dkk., 2021) yang menyertakan ekstensi pembuktian digest paket."
    )

    h2("s2_4", "2.4 Karantina Artefak Berbahaya dan Verifikasi Sitasi Lapisan 5b")
    p(
        "Objek berkas yang diekspor dari lalu lintas HTTP dapat berupa "
        "<i>malware</i> aktif (seperti biner PE Windows berawal "
        + code("MZ")
        + " atau ELF Linux berawal "
        + code("\\x7fELF")
        + "). Penyerang kerap menyamarkan biner tersebut dengan ekstensi gambar "
        "("
        + code(".png")
        + " atau "
        + code(".jpg")
        + ") dan header "
        + code("Content-Type")
        + " palsu. Inspeksi "
        "<i>magic bytes</i> pada isi muatan mengungkap jenis berkas sebenarnya. "
        "Selain itu, penyimpanan mentah biner berbahaya di Windows sering langsung "
        "diblokir oleh Windows Defender dengan galat "
        + code("OSError Errno 22")
        + ", yang merusak pencatatan hash forensik. Untuk mencegah eksekusi maupun "
        "gangguan antivirus, biner eksekusi disimpan dalam wadah karantina netral "
        + code(".bin.quarantine")
        + " dengan penyandian "
        "<i>defang</i> "
        + code("NFPQ")
        + " XOR "
        + code("0x5A")
        + " setelah hash SHA-256 mentah aslinya dicatat terlebih dahulu."
    )
    p(
        "Pada tahap triase, model bahasa lokal dapat membantu merangkum keterkaitan "
        "antarperingatan. Namun, untuk menjamin prinsip tanpa halusinasi, sistem "
        "menerapkan "
        "<i>Deterministic Citation Verifier</i>: setiap klaim yang menyebutkan "
        + code("alert_id")
        + ", "
        + code("zeek_uid")
        + ", dan "
        + code("frame_number")
        + " dicocokkan ulang secara langsung terhadap "
        + code("alerts.json")
        + ", "
        + code("zeek/conn.log")
        + ", dan "
        + code("packets.sqlite")
        + ". Klaim yang tidak konsisten ditolak dan dikarantina beserta rincian "
        "ketidaksesuaian bukti tanpa pernah ditampilkan sebagai fakta terverifikasi."
    )

    h2("s2_5", "2.5 Arsitektur Cloud Azure Scale-to-Zero")
    p(
        "Beban kerja forensik jaringan bersifat tidak teratur: kapasitas komputasi "
        "hanya diperlukan saat ada berkas bukti yang diunggah atau sedang diperiksa. "
        "Azure Container Apps Jobs dengan pemicu "
        "<i>event-driven</i> (Event Grid dan Storage Queue) menjalankan kontainer "
        "<i>worker</i> secara otomatis saat berkas masuk ke kontainer "
        + code("evidence")
        + " dan kembali ke nol replika setelah selesai ("
        "<i>scale-to-zero</i>). Untuk investigasi interaktif berbasis terminal, Azure "
        "Container Instances (ACI) menyediakan kontainer "
        "<i>workbench</i> yang hanya aktif saat dibutuhkan dan berhenti otomatis "
        "setelah tidak ada aktivitas, sehingga biaya komputasi saat menganggur adalah "
        "nol."
    )

    # =======================================================================
    # BAB III METODOLOGI DAN PERANCANGAN SISTEM
    # =======================================================================
    chapter("bab3", "BAB III", "METODOLOGI DAN PERANCANGAN SISTEM")

    h2("s3_1", "3.1 Arsitektur Sistem")
    p(
        "Alur data sistem dibagi menjadi dua zona utama. Zona A adalah lapisan inti "
        "deterministik yang mencakup Modul 1 (Collect), Modul 2 (Protect), Modul 3 "
        "(Extract), Modul 4 (Detect), dan Modul 5 (Report). Berkas "
        + code(".pcap")
        + "/"
        + code(".pcapng")
        + " dibaca dalam mode baca saja, dicatat hash SHA-256 awalnya pada "
        + code("custody.jsonl")
        + ", lalu disalin ke "
        + code("working/evidence.<ext>")
        + ". Modul Extract mengubah paket menjadi log Zeek JSON, "
        + code("hosts.json")
        + ", direktori "
        + code("http_objects/")
        + ", dan basis data "
        + code("packets.sqlite")
        + ". Modul Detect menerapkan aturan dari "
        + code("rules/detectors.json")
        + " dan "
        + code("rules/ja4_watchlist.json")
        + " untuk menghasilkan "
        + code("alerts.json")
        + ". Zona B (Lapisan 5b) membaca artefak tersebut melalui lima perkakas baca "
        "saja, menyusun korelasi rantai serangan, lalu memverifikasi seluruh sitasi "
        "sebelum diteruskan ke Modul Report untuk membangkitkan "
        + code("timeline.html")
        + " dan "
        + code("report.pdf")
        + "."
    )
    p(
        "Pada lingkungan "
        "<i>cloud</i> Microsoft Azure (langganan Azure for Students "
        + code("efcd4c84-c375-46a9-8f97-83aaa0376f84")
        + "), pengunggahan PCAP ke akun penyimpanan "
        + code("stnfpkel3ev1212")
        + " (kontainer "
        + code("evidence")
        + " di Indonesia Central dengan kunci WORM 20 hari) memicu Event Grid dan "
        "antrean "
        + code("nfp-jobs")
        + " untuk menjalankan Container Apps Job "
        + code("job-nfp")
        + " di East Asia (2 vCPU, 4 GiB RAM, "
        + code("zeek 9.0.2")
        + " dengan JA4 dan "
        + code("TShark 4.4.19")
        + "). Hasil berupa "
        + code("run.log")
        + ", bundel STIX 2.1, dan stempel waktu RFC 3161 ("
        + code(".tsr")
        + ") disimpan di kontainer "
        + code("cases")
        + ". Seluruh alur lokal maupun "
        "<i>cloud</i> dapat dipantau melalui antarmuka Web Studio ("
        + code("python -m nfp web")
        + ") yang terhubung ke Azure menggunakan kredensial Entra ID tersimpan dan "
        "menyediakan akses terminal langsung WebSocket PTY ke kontainer ACI "
        + code("wb-arya")
        + "."
    )

    h2("s3_2", "3.2 Modul Sistem dan Pembagian Tugas")
    p(
        "Sistem dirancang secara modular berbasis kontrak berkas JSON, SQLite, dan "
        "JSONL agar keempat anggota kelompok dapat mengembangkan, menguji, dan "
        "menelaah silang setiap bagian secara paralel. Tabel 3.1 merangkum fungsi "
        "utama, kepemilikan modul, serta rekapitulasi kontribusi histori Git "
        "("
        + code("git shortlog -sn HEAD")
        + ") pada repositori proyek."
    )

    story.append(Paragraph("Tabel 3.1 Modul sistem, fungsi utama, dan penanggung jawab", S_TBL_CAP))
    story.append(
        _classic_table(
            ["Modul / Komponen", "Fungsi utama", "Penanggung jawab"],
            [
                [
                    "Collect & Extract (Cloud Worker)",
                    "Spesifikasi intake, <i>worker</i> "
                    + code("job-nfp")
                    + " (Zeek 9.0.2 + JA4, TShark 4.4.19, STIX 2.1, RFC 3161), "
                    "<i>workbench</i> ACI "
                    + code("wb-*")
                    + ", Terraform Azure ("
                    + code("infra/")
                    + "), dan CI/CD GitHub Actions (23 commit)",
                    "Mochammad Atha Tajuddin",
                ],
                [
                    "Protect & Report (Fondasi)",
                    "Rantai hash SHA-256 pada "
                    + code("custody.jsonl")
                    + ", verifikasi integritas ("
                    + code("src/nfp/protect/")
                    + "), fondasi laporan HTML/PDF ("
                    + code("src/nfp/report/")
                    + "), serta kerangka awal CLI (2 commit)",
                    "Nisrina Atiqah Dwiputri Ridzki",
                ],
                [
                    "Detect & Evaluasi Ground Truth",
                    "Detektor aturan deterministik ("
                    + code("src/nfp/detect/")
                    + "), konfigurasi "
                    + code("rules/detectors.json")
                    + " & "
                    + code("ja4_watchlist.json")
                    + ", serta skrip evaluasi "
                    + code("tests/eval/")
                    + " (1 commit)",
                    "Oscaryavat Viryavan",
                ],
                [
                    "Lapisan 5b, Integrasi Pipeline, Azure Client, Web Studio & PDF",
                    "Forensic Triage Agent & Citation Verifier ("
                    + code("src/nfp/agent/")
                    + "), orkestrator "
                    + code("pipeline.py")
                    + ", ekstraktor lokal "
                    + code("collect/")
                    + " & "
                    + code("extract/")
                    + " + karantina XOR, konektor Azure ARM/PTY & STIX ("
                    + code("azure_client.py")
                    + "), Web Studio, desain PDF DFIR, serta QA 12 PCAP (53 commit)",
                    "Arya Bisma Putra Refman",
                ],
            ],
            col_widths=[3.6 * cm, 8.95 * cm, 3.7 * cm],
            aligns=["L", "L", "L"],
        )
    )
    story.append(Spacer(1, 4))

    h3("3.2.1 Collect")
    p(
        "Modul Collect ("
        + code("src/nfp/collect/collector.py")
        + ") memvalidasi angka "
        "<i>magic</i> berkas "
        + code(".pcap")
        + " (mikrodetik dan nanodetik, "
        "<i>little-endian</i> maupun <i>big-endian</i>) serta "
        + code(".pcapng")
        + ", mendeteksi keberadaan blok rahasia DSB ("
        + code("0x0000000A")
        + "), dan memvalidasi berkas "
        + code("--keylog")
        + " eksternal bila diberikan. Pembacaan dilakukan secara "
        "<i>streaming</i> tanpa memuat seluruh rekaman ke memori utama untuk menghitung "
        "jumlah paket, stempel waktu UTC mikrodetik awal/akhir, dan hash SHA-256. "
        "Salinan kerja ke "
        + code("working/evidence.<ext>")
        + " baru dibuat sesudah bukti asli dicatat pada Modul Protect, kemudian "
        "metadata ditulis ke "
        + code("manifest.json")
        + "."
    )

    h3("3.2.2 Protect")
    p(
        "Modul Protect ("
        + code("src/nfp/protect/custody.py")
        + " dan "
        + code("verify.py")
        + ") memelihara berkas "
        + code("custody.jsonl")
        + " yang bersifat tambah-saja ("
        "<i>append-only</i>). Setiap catatan memuat nomor urut, stempel waktu UTC, "
        "tindakan, hash SHA-256 berkas terkait, "
        + code("prev_hash")
        + ", dan "
        + code("entry_hash")
        + ". Sebelum kasus ditutup ("
        + code("case_closed")
        + "), setiap berkas bukti asli wajib diverifikasi ulang melalui entri "
        + code("evidence_rechecked")
        + ". Pegangan berkas log dikunci setelah penutupan sehingga penulisan tambahan "
        "ditolak dengan galat "
        + code("CustodyError")
        + "."
    )

    h3("3.2.3 Extract dan Karantina Malware")
    p(
        "Modul Extract ("
        + code("src/nfp/extract/extractor.py")
        + " dan "
        + code("py_pcap.py")
        + ") mendeteksi mesin pemrosesan secara otomatis ("
        + code("native")
        + ", "
        + code("docker")
        + ", "
        + code("wsl")
        + ", atau "
        + code("python")
        + "). Pada lingkungan Linux atau kontainer Azure, ekstraksi menjalankan "
        "Zeek JSON dan "
        + code("tshark")
        + ". Pada Windows lokal tanpa kedua biner tersebut, mesin "
        + code("python-fallback")
        + " membedah Ethernet/Linux-SLL/Raw-IP, IPv4/IPv6, TCP/UDP, DNS, HTTP, dan "
        "TLS "
        "<i>ClientHello</i> SNI secara langsung menghasilkan "
        + code("zeek/*.log")
        + ", "
        + code("hosts.json")
        + ", "
        + code("http_objects/index.json")
        + ", serta basis data "
        + code("packets.sqlite")
        + " berkolom 12 (termasuk "
        + code("zeek_uid")
        + ", "
        + code("tcp_stream")
        + ", dan "
        + code("src_mac")
        + ")."
    )
    p(
        "Saat mengekspor muatan HTTP, ekstraktor memeriksa "
        "<i>magic bytes</i> biner ("
        + code("MZ")
        + " minimal 64 byte ditandai "
        + code("application/x-dosexec")
        + "; "
        + code("\\x7fELF")
        + " ditandai "
        + code("application/x-executable")
        + ") dan menyimpan header MIME awal pada "
        + code("http_mime_type")
        + ". Hash SHA-256 mentah dihitung lebih dahulu, lalu biner eksekusi (atau "
        "objek apa pun yang diblokir sistem operasi) ditulis menggunakan format "
        "karantina "
        + code("NFPQ")
        + " XOR "
        + code("0x5A")
        + " dengan penanda "
        + code('quarantine_encoding: "xor-0x5a"')
        + " sehingga aman dari eksekusi tidak sengaja maupun karantina paksa "
        "Windows Defender."
    )

    h3("3.2.4 Detect")
    p(
        "Modul Detect ("
        + code("src/nfp/detect/detectors.py")
        + ") menjalankan enam fungsi deteksi deterministik terhadap log Zeek dan "
        "objek HTTP terkarantina, lalu menautkan setiap peringatan ke nomor paket "
        "pada "
        + code("packets.sqlite")
        + " yang dibuka dengan mode baca saja ("
        + code("mode=ro&immutable=1")
        + "). Ringkasan parameter dan pengecualian alarm palsu tiap detektor "
        "ditunjukkan pada Tabel 3.2."
    )

    story.append(Paragraph("Tabel 3.2 Enam detektor deterministik dan mekanisme pengendalian alarm palsu", S_TBL_CAP))
    story.append(
        _classic_table(
            ["Detektor", "Indikator utama", "ATT&CK", "Pencegahan alarm palsu"],
            [
                [
                    code_sm("c2_beacon"),
                    "Koneksi periodik eksternal (CV <= 0,25, min 10 koneksi, interval >= 1 s)",
                    "T1071",
                    "Kecualikan IP privat/multicast, port DNS/NTP/mDNS, dan "
                    "<i>allowlist</i> domain",
                ],
                [
                    code_sm("dns_tunneling"),
                    "Subdomain unik >= 100, rata-rata panjang kueri >= 40, rasio TXT/NULL",
                    "T1071.004",
                    "Abaikan kueri SRV Active Directory ("
                    + code_sm("_msdcs")
                    + "), "
                    + code_sm("in-addr.arpa")
                    + ", dan "
                    + code_sm(".local"),
                ],
                [
                    code_sm("data_exfiltration"),
                    "Rasio unggah/unduh >= 5x ke tujuan eksternal atau HTTP POST besar",
                    "T1041",
                    "Filter tujuan eksternal saja ("
                    + code_sm("only_external")
                    + ") dan "
                    "<i>allowlist</i>",
                ],
                [
                    code_sm("executable_download"),
                    "Unduhan PE/ELF/skrip dari "
                    + code_sm("files.log")
                    + " & "
                    + code_sm("http_objects")
                    + " (termasuk "
                    "<i>magic sniff</i>)",
                    "T1105",
                    "Deduplikasi per ("
                    + code_sm("uid")
                    + ", "
                    + code_sm("sha256")
                    + ") dan hormati "
                    "<i>allowlist</i>",
                ],
                [
                    code_sm("tls_anomaly"),
                    "SNI kosong, sertifikat "
                    "<i>self-signed</i>/kedaluwarsa, atau cocok "
                    + code_sm("ja4_watchlist.json"),
                    "T1573",
                    "Hapus JA4 Chrome dari watchlist; kelompokkan per (src, dst, port)",
                ],
                [
                    code_sm("http_c2"),
                    "HTTP ke IP mentah eksternal, UA LOLBin/PowerShell, recon AV, atau "
                    "kamuflase ekstensi media",
                    "T1071.001,<br/>T1059.001,<br/>T1036",
                    "Fokus tujuan eksternal; lalu lintas Windows Update normal tidak terpicu",
                ],
            ],
            col_widths=[3.15 * cm, 5.45 * cm, 2.25 * cm, 5.40 * cm],
            aligns=["L", "L", "C", "L"],
            compact=True,
        )
    )
    story.append(Spacer(1, 4))

    h3("3.2.5 Report dan Web Studio")
    p(
        "Modul Report ("
        + code("src/nfp/report/data.py")
        + ", "
        + code("html.py")
        + ", dan "
        + code("pdf.py")
        + ") memverifikasi ulang rantai "
        + code("custody.jsonl")
        + " dan hasil Lapisan 5b sebelum menyusun linimasa HTML luring (berkebijakan "
        + code("Content-Security-Policy: default-src 'none'")
        + ") serta laporan DFIR "
        + code("report.pdf")
        + " 11 bagian lengkap dengan filter Wireshark, perintah "
        + code("tshark")
        + ", IOC ter-<i>defang</i>, dan tabel audit klaim dikarantina. Antarmuka "
        "Web Studio ("
        + code("src/nfp/web/")
        + ") menyajikan kanvas node interaktif, pop-up tanya jawab AI yang dapat "
        "digeser, serta panel "
        "<i>Bottom Live Terminal</i> tiga tab bergaya VS Code sebagaimana tampak pada "
        "Gambar 3.1."
    )
    if (SHOTS_DIR / "web-studio-canvas.png").is_file():
        story.append(
            _framed_figure(
                SHOTS_DIR / "web-studio-canvas.png",
                14.4 * cm,
                8.8 * cm,
                "Gambar 3.1 Antarmuka kanvas alur kerja dan inspektor artefak Web Studio",
            )
        )

    h3("3.2.6 Lapisan 5b (Forensic Triage Agent dan Citation Verifier)")
    p(
        "Lapisan 5b ("
        + code("src/nfp/agent/")
        + ") dibatasi pada lima fungsi baca saja ("
        + code("query_alerts")
        + ", "
        + code("get_host_profile")
        + ", "
        + code("query_zeek")
        + ", "
        + code("lookup_packets")
        + ", dan "
        + code("get_http_object_meta")
        + ") dengan batas maksimum 8 panggilan per sesi. Setiap temuan harus lolos "
        "verifikasi deterministik terhadap bukti primer dan skema "
        + code("schemas/agent_findings.schema.json")
        + ". Bila ada klaim yang salah mengutip nomor paket, "
        + code("zeek_uid")
        + ", atau jendela waktu, "
        "<i>verifier</i> menolaknya dengan diagnostik terstruktur ("
        + code("mismatch")
        + ") tanpa menyalin teks bebas model ke laporan."
    )

    h3("3.2.7 Infrastruktur Cloud Azure dan Workbench")
    p(
        "Infrastruktur Azure didefinisikan secara deklaratif pada "
        + code("infra/")
        + " menggunakan Terraform dan terbagi dalam dua grup sumber daya: "
        + code("rg-nfp-evidence")
        + " (Storage Account "
        + code("stnfpkel3ev1212")
        + ", Event Grid "
        + code("egt-nfp")
        + ", dan antrean "
        + code("nfp-jobs")
        + ") serta "
        + code("rg-nfp-app")
        + " (Container Apps Job "
        + code("job-nfp")
        + ", Log Analytics "
        + code("log-nfp")
        + ", dan empat "
        "<i>workbench</i> ACI "
        + code("wb-atha")
        + ", "
        + code("wb-nisrina")
        + ", "
        + code("wb-oscar")
        + ", dan "
        + code("wb-arya")
        + "). Konektor "
        + code("src/nfp/azure_client.py")
        + " mendukung autentikasi Entra ID satu kali via DPAPI Windows, pengunggahan "
        "berkonfirmasi eksplisit ke WORM 20 hari, impor dan verifikasi STIX 2.1, "
        "serta kontrol REST ARM "
        + code("start")
        + ", "
        + code("stop")
        + ", dan "
        + code("exec")
        + " (WebSocket PTY "
        + code("/bin/bash")
        + ") dengan daftar izin ketat."
    )

    h2("s3_3", "3.3 Dataset")
    p(
        "Pengujian dilakukan terhadap tiga kelompok data: (1) dua belas berkas PCAP "
        "dan PCAPNG publik dari repositori keamanan bereputasi (Palo Alto Unit 42, "
        "Elastic Security, ntop nDPI, Stratosphere Lab CTU-13, Wireshark "
        "SampleCaptures, CVE-2014-0160, dan Digital Corpora M57-Patents), (2) dataset "
        "sintetis berlabel "
        + code("tests/eval/answer_key.yaml")
        + " untuk pengukuran kuantitatif "
        "<i>precision</i>, <i>recall</i>, dan F1-score, serta (3) kasus nyata hasil "
        "eksekusi "
        "<i>cloud</i> Azure "
        + code("arya-5b-quickstart")
        + ". Rincian ringkas dataset publik disajikan pada Tabel 3.3."
    )

    story.append(Paragraph("Tabel 3.3 Dataset PCAP publik dan sumber rujukan pengujian", S_TBL_CAP))
    story.append(
        _classic_table(
            ["Kelompok Kasus", "Sumber", "Jumlah Berkas", "Cakupan Skenario"],
            [
                [
                    "HTTP C2 & Masquerade",
                    "Palo Alto Unit 42 / MTA, ntop nDPI, Stratosphere CTU-13",
                    "5 berkas",
                    "PowerShell AV recon, kamuflase "
                    + code_sm(".jpg")
                    + "/"
                    + code_sm(".png")
                    + ", PE langsung, TrickBot, dan botnet POST IP mentah",
                ],
                [
                    "DNS Tunneling & Malware",
                    "Elastic Security ("
                    "<i>iodine</i>), ntop nDPI (Emotet)",
                    "2 berkas",
                    "222 subdomain unik TXT/NULL ("
                    + code_sm("pirate.sea")
                    + ") dan unduhan 2 DLL Emotet + sesi TLS",
                ],
                [
                    "TLS, Heartbleed & Key Log",
                    "Wireshark SampleCaptures, CVE-2014-0160, RFC 8446",
                    "4 berkas",
                    "Multi-aliran "
                    + code_sm(".pcapng")
                    + ", OpenSSL Heartbleed, TLS 1.3 "
                    + code_sm("SSLKEYLOGFILE")
                    + ", dan PCAPNG DSB",
                ],
                [
                    "Lalu Lintas Normal & Cloud",
                    "Digital Corpora M57-Patents, Azure "
                    + code_sm("stnfpkel3ev1212"),
                    "1 PCAP + 1 kasus",
                    "Pembaruan Windows Update normal (baseline 0 alarm) dan artefak "
                    "STIX 2.1 + RFC 3161 "
                    + code_sm("job-nfp-dcq2v"),
                ],
            ],
            col_widths=[3.45 * cm, 4.35 * cm, 2.35 * cm, 6.10 * cm],
            aligns=["L", "L", "C", "L"],
            compact=True,
        )
    )
    story.append(Spacer(1, 4))

    h2("s3_4", "3.4 Skenario Pengujian")
    p(
        "Seluruh aspek fungsionalitas, integritas bukti, akurasi deteksi, dan "
        "integrasi "
        "<i>cloud</i> diuji melalui enam skenario terukur pada Tabel 3.4."
    )

    story.append(Paragraph("Tabel 3.4 Skenario pengujian sistem", S_TBL_CAP))
    story.append(
        _classic_table(
            ["Kode", "Skenario pengujian", "Perintah / Sumber", "Kriteria keberhasilan"],
            [
                [
                    "U-1",
                    "Benchmark 12 berkas PCAP publik "
                    "<i>end-to-end</i>",
                    code_sm("run_pipeline()"),
                    "12/12 "
                    + code_sm("verify_case=LULUS")
                    + ", "
                    + code_sm("verify_handoff=True")
                    + ", dan PDF terbangun",
                ],
                [
                    "U-2",
                    "Evaluasi akurasi "
                    "<i>ground truth</i> sintetis",
                    code_sm("evaluate.py --synthetic"),
                    "TP=2, FP=0, FN=0, F1-score = 1,00; 0 FP pada M57-Patents & AD SRV",
                ],
                [
                    "U-3",
                    "Uji sabotase integritas 1-byte",
                    "Flip 1 bit pada salinan "
                    + code_sm("working/evidence.pcap"),
                    code_sm("verify_case()")
                    + " menolak dengan status GAGAL dan menampilkan selisih hash",
                ],
                [
                    "U-4",
                    "Audit penolakan klaim Lapisan 5b",
                    code_sm("cases/preview-5b"),
                    "3 klaim lulus dan 1 klaim tidak cocok ("
                    + code_sm("A-04")
                    + ") dikarantina tanpa bocor",
                ],
                [
                    "U-5",
                    "Eksekusi cloud "
                    + code_sm("job-nfp")
                    + " & terminal live "
                    + code_sm("wb-arya"),
                    "Azure Blob + Web Studio PTY",
                    "Bundel STIX 2.1 valid, "
                    + code_sm("zeek 9.0.2")
                    + " & "
                    + code_sm("TShark 4.4.19")
                    + " terverifikasi, stop $0",
                ],
                [
                    "U-6",
                    "Rangkaian uji otomatis & keamanan",
                    code_sm("unittest")
                    + ", "
                    + code_sm("validate_rules.py")
                    + ", "
                    + code_sm("gitleaks"),
                    "154/154 lulus, 0 peringatan skema aturan, 0 rahasia bocor",
                ],
            ],
            col_widths=[1.35 * cm, 4.45 * cm, 4.35 * cm, 6.10 * cm],
            aligns=["C", "L", "L", "L"],
            compact=True,
        )
    )
    story.append(Spacer(1, 4))

    h2("s3_5", "3.5 Model Biaya")
    p(
        "Perhitungan biaya "
        "<i>cloud</i> mengacu pada tarif publik Microsoft Azure wilayah Indonesia "
        "Central dan East Asia untuk langganan Azure for Students (kredit USD 100). "
        "Komponen "
        "<i>compute</i> dirancang "
        "<i>scale-to-zero</i> agar tidak membebani kredit saat tidak digunakan. "
        "Rincian satuan acuan tarif ditunjukkan pada Tabel 3.5."
    )

    story.append(Paragraph("Tabel 3.5 Tarif acuan komponen cloud Azure", S_TBL_CAP))
    story.append(
        _classic_table(
            ["Komponen Azure", "Spesifikasi", "Model tagihan & batas gratis"],
            [
                [
                    "Container Apps Job ("
                    + code_sm("job-nfp")
                    + ")",
                    "East Asia, 2 vCPU / 4 GiB, scale-to-zero",
                    "Gratis 180.000 vCPU-dtk & 360.000 GiB-dtk per bulan; USD 0 saat idle",
                ],
                [
                    "Container Instances ("
                    + code_sm("wb-*")
                    + ")",
                    "Indonesia Central, 1 vCPU / 4 GiB, on-demand",
                    "Sekitar USD 0,06 per jam saat Running; USD 0 saat Stopped (auto-stop 20 mnt)",
                ],
                [
                    "Blob Storage ("
                    + code_sm("stnfpkel3ev1212")
                    + ")",
                    "Standard LRS, WORM 20 hari ("
                    + code_sm("evidence")
                    + ")",
                    "USD 0,018-0,020 per GiB/bulan; transaksi Event Grid/Queue fraksi sen",
                ],
                [
                    "Log Analytics ("
                    + code_sm("log-nfp")
                    + ")",
                    "Retensi 30 hari, log job & audit workbench",
                    "Termasuk jatah 5 GiB pertama per bulan; penggunaan proyek < 0,1 GiB",
                ],
            ],
            col_widths=[4.45 * cm, 4.90 * cm, 6.90 * cm],
            aligns=["L", "L", "L"],
            compact=True,
        )
    )

    # =======================================================================
    # BAB IV HASIL DAN PEMBAHASAN
    # =======================================================================
    chapter("bab4", "BAB IV", "HASIL DAN PEMBAHASAN")

    h2("s4_1", "4.1 Ringkasan Hasil Pengujian")
    p(
        "Seluruh dua belas berkas PCAP publik berhasil diproses secara utuh dari "
        "tahap Collect hingga Report dengan status "
        + code("verify_case")
        + " LULUS (12 dari 12) dan "
        + code("verify_handoff")
        + " valid (12 dari 12). Total paket yang diproses mencapai 4.773 paket dengan "
        "waktu pemrosesan berkisar antara 0,36 hingga 0,54 detik per berkas pada "
        "lingkungan lokal. Tabel 4.1 merangkum hasil operasional untuk setiap berkas "
        "PCAP publik yang diuji."
    )

    story.append(Paragraph("Tabel 4.1 Hasil pengujian operasional 12 berkas PCAP publik", S_TBL_CAP))
    t41_rows: list[list[Any]] = []
    short_alerts = {
        "bench-unit42-quiz": "2 (http_c2)",
        "bench-elastic-dns-tunnel": "1 (dns_tunneling)",
        "bench-emotet-malware": "3 (exec_dl, tls)",
        "bench-exe-as-png": "2 (exec_dl, http_c2)",
        "bench-exe-download": "2 (exec_dl, http_c2)",
        "bench-trickbot-c2": "1 (http_c2)",
        "bench-ctu13-malware": "1 (http_c2)",
        "bench-wireshark-tls": "4 (tls_anomaly)",
        "bench-heartbleed-cve2014": "1 (tls_anomaly)",
        "bench-tls13-keylog": "1 (tls_anomaly)",
        "bench-wireshark-tls12-dsb": "0 (DSB valid)",
        "bench-m57-patents": "0 (Bersih TN)",
    }
    for idx, b in enumerate(benchmarks, start=1):
        cid = b["case_id"]
        kl = b["keylog_source"]
        kl_txt = "-" if kl == "none" else kl
        q_list = b.get("quarantine_encodings") or []
        q_txt = ", ".join(q_list) if q_list else "-"
        t41_rows.append(
            [
                str(idx),
                code_sm(b["file"], 7.8),
                _fmt_int(b["packets"]),
                kl_txt,
                short_alerts.get(cid, str(b["alerts_count"])),
                q_txt,
                _fmt_sec(b["duration_sec"]),
                f"{b['pdf_pages']} hlm",
                b["verify_case"]["status"],
            ]
        )
    story.append(
        _classic_table(
            [
                "No",
                "Berkas PCAP",
                "Paket",
                "Keylog",
                "Alert Modul 4",
                "Karantina",
                "Durasi",
                "PDF",
                "Verify",
            ],
            t41_rows,
            col_widths=[
                0.75 * cm,
                4.35 * cm,
                1.25 * cm,
                1.65 * cm,
                2.80 * cm,
                1.65 * cm,
                1.25 * cm,
                1.20 * cm,
                1.35 * cm,
            ],
            aligns=["C", "L", "C", "C", "L", "C", "C", "C", "C"],
            compact=True,
        )
    )
    story.append(
        Paragraph(
            "Catatan: Seluruh 12 kasus juga lulus "
            + code_sm("verify_handoff()", 8.5)
            + " dan menghasilkan "
            + code_sm("timeline.html", 8.5)
            + " serta "
            + code_sm("report.pdf", 8.5)
            + ". Kasus ke-13 ("
            + code_sm("azure-arya-5b-quickstart", 8.5)
            + ") diimpor dari kontainer Blob "
            + code_sm("cases/", 8.5)
            + " dan lulus verifikasi STIX 2.1 ("
            + code_sm("valid=True", 8.5)
            + ").",
            S_TBL_NOTE,
        )
    )

    h2("s4_2", "4.2 Akurasi Deteksi dan Eliminasi Alarm Palsu")
    p(
        "Evaluasi kuantitatif terhadap skenario sintetis berlabel dijalankan melalui "
        + code("python tests/eval/evaluate.py --synthetic")
        + " yang mencocokkan peringatan secara satu-ke-satu terhadap kunci jawaban "
        + code("tests/eval/answer_key.yaml")
        + ". Hasil per kategori dan matriks konfusi ditunjukkan pada Tabel 4.2 dan "
        "Tabel 4.3."
    )

    story.append(Paragraph("Tabel 4.2 Hasil evaluasi deteksi pada dataset sintetis", S_TBL_CAP))
    story.append(
        _classic_table(
            ["Kelas Deteksi", "TP", "FP", "FN", "Precision", "Recall", "F1-score"],
            [
                [code_sm("c2_beacon", 9.5), "1", "0", "0", "1,00", "1,00", "1,00"],
                [code_sm("dns_tunneling", 9.5), "1", "0", "0", "1,00", "1,00", "1,00"],
                ["Total", "2", "0", "0", "1,00", "1,00", "1,00"],
            ],
            col_widths=[4.4 * cm, 1.5 * cm, 1.5 * cm, 1.5 * cm, 2.4 * cm, 2.4 * cm, 2.55 * cm],
            aligns=["L", "C", "C", "C", "C", "C", "C"],
            bold_rows={2},
        )
    )
    story.append(Spacer(1, 6))

    story.append(Paragraph("Tabel 4.3 Matriks konfusi dan validasi alarm palsu empiris", S_TBL_CAP))
    story.append(
        _classic_table(
            ["", "Berlabel serangan (Sintetis)", "Lalu lintas normal (Empiris)"],
            [
                [
                    Paragraph("<b>Ditandai alert</b>", S_TD_BC),
                    "TP = 2 (beacon & DNS tunnel)",
                    "FP = 0 (M57-Patents & AD SRV)",
                ],
                [
                    Paragraph("<b>Tidak ditandai</b>", S_TD_BC),
                    "FN = 0",
                    "TN = 227 paket Windows Update + 34 kueri DNS AD",
                ],
            ],
            col_widths=[3.65 * cm, 5.80 * cm, 6.80 * cm],
            aligns=["C", "C", "C"],
        )
    )
    story.append(Spacer(1, 4))

    p(
        "Dua perbaikan kunci terbukti menurunkan alarm palsu pada data nyata. "
        "Pertama, pada "
        + code("2023-07-Unit42-Wireshark-quiz.pcap")
        + ", versi awal detektor sempat menandai kueri penemuan layanan Active "
        "Directory ("
        + code("SRV")
        + " dan "
        + code("_msdcs")
        + ") sebagai terowongan DNS. Setelah pengecualian kueri SRV diterapkan, "
        "alarm palsu turun menjadi nol dan detektor "
        + code("http_c2")
        + " menangkap dua aktivitas serangan sebenarnya: komunikasi "
        + code("WindowsPowerShell/5.1")
        + " ke "
        + code("623start.site/?status=start&av=Windows%20Defender")
        + " serta unduhan berkamuflase "
        + code("guiatelefonos.com/data/czx.jpg")
        + " (MIME respons "
        + code("text/html")
        + "). Kedua, pada "
        + code("m57-patents-http.pcap")
        + " (227 paket unduhan pembaruan "
        + code("download.windowsupdate.com")
        + "), sistem menghasilkan 0 peringatan (<i>true negative</i>), sementara pada "
        + code("elastic-dns-tunnel-iodine.pcap")
        + " seluruh 222 subdomain unik "
        + code("pirate.sea")
        + " (100% TXT/NULL, rata-rata 47 karakter) tertangkap dengan skor 90."
    )
    p(
        "Selain itu, sidik jari JA4 milik peramban Google Chrome ("
        + code("t13d1516h2_8daaf6152771_02713d6af862")
        + ") yang sebelumnya berada pada "
        + code("rules/ja4_watchlist.json")
        + " telah dihapus dan diganti dengan contoh JA4 klien C2 non-peramban yang "
        "terdokumentasi agar sesi HTTPS pengguna normal tidak memicu alarm palsu. "
        "Pada pengujian berkas kunci sesi TLS, "
        + code("wireshark-tls13-rfc8446.pcap")
        + " dengan "
        + code("--keylog")
        + " tercatat memiliki "
        + code('keylog_source: "external"')
        + ", sedangkan "
        + code("wireshark-http-tls-keylog.pcapng")
        + " mendeteksi blok DSB tertanam ("
        + code('keylog_source: "pcapng_dsb"')
        + ") secara otomatis."
    )

    h2("s4_3", "4.3 Contoh Bukti Paket, Karantina Malware, dan Verifikasi Chain of Custody")
    p(
        "Setiap peringatan pada "
        + code("alerts.json")
        + " dapat ditelusuri kembali ke koneksi Zeek, nomor paket di "
        + code("packets.sqlite")
        + ", objek HTTP terkarantina, dan entri hash pada "
        + code("custody.jsonl")
        + ". Tabel 4.4, Tabel 4.5, dan Tabel 4.6 menampilkan tiga contoh bukti nyata "
        "dari hasil pengujian."
    )

    u42 = by_id["bench-unit42-quiz"]
    iod = by_id["bench-elastic-dns-tunnel"]
    exe_png = by_id["bench-exe-as-png"]
    exe_obj = exe_png["http_objects"][0]

    story.append(
        Paragraph(
            "Tabel 4.4 Contoh bukti deteksi HTTP C2 (Unit 42) dan DNS tunneling (Elastic iodine)",
            S_TBL_CAP,
        )
    )
    story.append(
        _kv_evidence_table(
            [
                ("Alert ID (Unit 42)", "A-0001 (http_c2, skor 85, severity high)", True),
                ("Waktu & Aliran", f"{u42['first_utc']} | 10.7.10.47 -> 195.161.114.3:80 (10 frame)", False),
                ("Indikator", "User-Agent WindowsPowerShell/5.1 ke 623start.site/?status=start&av=Windows%20Defender", False),
                ("Teknik ATT&CK", "T1071.001, T1059.001", True),
                ("Alert ID (iodine)", "A-0001 (dns_tunneling, skor 90, severity high)", True),
                ("Waktu & Aliran", f"{iod['first_utc']} | 10.0.2.30 -> 10.0.2.20:53 (434 frame)", False),
                ("Indikator", "222 subdomain unik di bawah pirate.sea, panjang rata-rata 47 karakter, 100% TXT/NULL", False),
                ("SHA-256 Bukti (Unit 42)", _split_sha(u42["evidence_sha256"]), False),
            ]
        )
    )
    story.append(Spacer(1, 6))

    story.append(
        Paragraph(
            "Tabel 4.5 Contoh bukti penyamaran biner PE-as-PNG dan karantina XOR (ndpi-exe_download_as_png.pcap)",
            S_TBL_CAP,
        )
    )
    story.append(
        _kv_evidence_table(
            [
                ("Alert ID", "A-0001 (http_c2, skor 82) dan A-0002 (executable_download, skor 80)", True),
                ("Waktu & Aliran", f"{exe_png['first_utc']} | 10.9.25.101 -> 185.98.87.185:80 (100 frame)", False),
                ("Berkas & Header HTTP", f"{code_sm(exe_obj['filename'], 9.5)} (URI {code_sm(exe_obj['uri'], 9.5)}, header {code_sm(exe_obj['http_mime_type'], 9.5)})", False),
                ("Hasil Magic Sniff", f"Header biner MZ terdeteksi -> MIME diubah ke {code_sm(exe_obj['mime_type'], 9.5)} ({_fmt_int(exe_obj['size_bytes'])} byte)", False),
                ("Wadah Karantina", f"{code_sm(exe_obj['quarantine_file'], 9.5)} (penyandian {code_sm(exe_obj['quarantine_encoding'], 9.5)}, prefix NFPQ)", False),
                ("SHA-256 Objek Mentah", _split_sha(exe_obj["sha256"]), False),
                ("Custody Head", _split_sha(exe_png["custody_head"]), False),
            ]
        )
    )
    story.append(Spacer(1, 6))

    story.append(
        Paragraph(
            "Tabel 4.6 Hasil uji sabotase 1-byte dan verifikasi bukti cloud Azure",
            S_TBL_CAP,
        )
    )
    story.append(
        _kv_evidence_table(
            [
                ("Target Uji Sabotase", "Salinan working/evidence.pcap dari kasus bench-unit42-quiz (1 bit dibalik)", False),
                ("Hash Tercatat", _split_sha("7349b0cab7fbc605f31dd7db95748a23b16b3fc2f5d370a7afb3e99cd9f17c8e"), False),
                ("Hash Aktual", _split_sha("5fe06793e6f5825f701abb10e2be54d9b1a00ff79497cb65cf66401ace8be0e6"), False),
                ("Status Verifikasi", "GAGAL (ketidaksesuaian hash langsung terdeteksi oleh verify_case)", True),
                ("Eksekusi Cloud Nyata", "job-nfp-dcq2v (Succeeded) pada stnfpkel3ev1212, kasus arya-5b-quickstart", False),
                ("Artefak Cloud", "case-arya-5b-quickstart.stix.json (valid=True), .tsr RFC 3161, run.log, PCAP bukti", False),
            ]
        )
    )
    story.append(Spacer(1, 4))

    p(
        "Rantai "
        + code("custody.jsonl")
        + " pada kasus "
        + code("bench-unit42-quiz")
        + " terdiri atas 22 catatan dengan 19 berkas terverifikasi utuh. Verifikasi "
        "mandiri dijalankan dengan perintah berikut dan menghasilkan status LULUS "
        "(0 masalah, 0 peringatan)."
    )
    story.append(
        Paragraph(
            f"python -m nfp verify --case cases/bench-unit42-quiz --head {u42['custody_head'][:16]}...",
            S_CMD,
        )
    )

    h2("s4_4", "4.4 Audit Lapisan 5b, Web Studio, dan Terminal Live Azure")
    p(
        "Ketahanan "
        "<i>Deterministic Citation Verifier</i> diuji pada kasus "
        + code("cases/preview-5b")
        + " yang memuat empat peringatan sintetis. Tiga klaim ("
        + code("A-01")
        + ", "
        + code("A-02")
        + ", "
        + code("A-03")
        + ") lulus verifikasi lengkap dengan korelasi selisih waktu dan filter "
        "Wireshark. Klaim keempat ("
        + code("A-04")
        + ", mengutip "
        + code("CdemoHttp")
        + " pada "
        + code("frame 7")
        + ") ditolak dan dikarantina karena "
        + code("packets.sqlite")
        + " membuktikan bahwa paket nomor 7 adalah aliran UDP "
        + code("10.0.0.9:5353 -> 192.0.2.53:53")
        + " di luar koneksi dan jendela waktu "
        + code("A-04")
        + ". Alasan ketidaksesuaian tersebut ditampilkan secara transparan pada "
        "Web Studio maupun tabel karantina "
        + code("report.pdf")
        + " tanpa mencetak teks klaim palsu."
    )
    p(
        "Pada Web Studio, pengujian langsung memverifikasi tiga tab "
        "<i>Bottom Live Terminal</i>: streaming proses lokal "
        + code("nfp")
        + " (Gambar 4.1), sesi interaktif WebSocket PTY "
        + code("/bin/bash")
        + " langsung ke kontainer Azure "
        + code("wb-arya")
        + " (Gambar 4.2), dan pembacaan log "
        + code("job-nfp")
        + ". Pada sesi nyata tersebut, kontainer "
        + code("wb-arya")
        + " menyala otomatis lewat ARM dalam 42 detik, mengeksekusi "
        + code("wb status")
        + " ("
        + code("job-nfp-dcq2v Succeeded")
        + "), "
        + code("wb cases")
        + " ("
        + code("arya-5b-quickstart")
        + "), "
        + code("zeek --version")
        + " ("
        + code("9.0.2")
        + "), "
        + code("tshark --version")
        + " ("
        + code("4.4.19")
        + "), dan "
        + code("uname -a")
        + ", lalu dihentikan melalui tombol satu klik "
        + code("Stop wb-arya ($0)")
        + " hingga berstatus "
        + code("WB BERHENTI ($0)")
        + ". Contoh keluaran laporan DFIR otomatis "
        + code("report.pdf")
        + " ditampilkan pada Gambar 4.3."
    )

    if (SHOTS_DIR / "web-studio-terminal-live.png").is_file():
        story.append(
            _framed_figure(
                SHOTS_DIR / "web-studio-terminal-live.png",
                14.2 * cm,
                8.4 * cm,
                "Gambar 4.1 Tab Pipeline Live (nfp) pada Bottom Live Terminal Web Studio",
            )
        )
    if (SHOTS_DIR / "web-studio-terminal-azure.png").is_file():
        story.append(
            _framed_figure(
                SHOTS_DIR / "web-studio-terminal-azure.png",
                14.2 * cm,
                8.4 * cm,
                "Gambar 4.2 Sesi interaktif WebSocket PTY Azure Workbench wb-arya (zeek 9.0.2 dan TShark 4.4.19)",
            )
        )
    if (SHOTS_DIR / "report-pdf-cover.png").is_file() and (SHOTS_DIR / "report-pdf-findings.png").is_file():
        story.append(
            _side_by_side_figures(
                SHOTS_DIR / "report-pdf-cover.png",
                SHOTS_DIR / "report-pdf-findings.png",
                "Gambar 4.3 Contoh keluaran laporan DFIR otomatis report.pdf (sampul dan rincian temuan)",
                max_h=8.0 * cm,
            )
        )

    h2("s4_5", "4.5 Analisis Kinerja, Pengujian Otomatis, dan Biaya Azure")
    p(
        "Kualitas rekayasa perangkat lunak diverifikasi secara menyeluruh melalui "
        "pengujian otomatis lintas modul, validasi skema aturan, pemeriksaan sintaks "
        "antarmuka web, serta pemindaian rahasia kode sumber. Seluruh 154 pengujian "
        "otomatis lulus 100% sebagaimana dirangkum pada Tabel 4.7."
    )

    story.append(Paragraph("Tabel 4.7 Rekapitulasi pengujian otomatis dan pemeriksaan keamanan", S_TBL_CAP))
    story.append(
        _classic_table(
            ["Rangkaian Pengujian", "Perintah Verifikasi", "Jumlah", "Hasil"],
            [
                [
                    "Uji unit lintas modul",
                    code_sm("python -m unittest discover -s tests/unit", 8.5),
                    "144",
                    "LULUS (100%)",
                ],
                [
                    "Uji evaluasi ground truth",
                    code_sm("python -m unittest discover -s tests/eval", 8.5),
                    "2",
                    "LULUS (F1=1,00)",
                ],
                [
                    "Uji integrasi & E2E PCAP",
                    code_sm("python -m unittest discover -s tests/integration", 8.5),
                    "8",
                    "LULUS (100%)",
                ],
                [
                    "Validasi skema rules/",
                    code_sm("python .github/scripts/validate_rules.py rules", 8.5),
                    "2 berkas",
                    "OK (0 peringatan)",
                ],
                [
                    "Sintaks JS & scan rahasia",
                    code_sm("node --check app.js") + " & " + code_sm("gitleaks"),
                    "Penuh",
                    "OK (0 rahasia)",
                ],
                [
                    "Total pengujian otomatis",
                    "Seluruh suite unittest (unit + eval + integration)",
                    "154",
                    "154/154 LULUS",
                ],
            ],
            col_widths=[4.05 * cm, 6.95 * cm, 1.90 * cm, 3.35 * cm],
            aligns=["L", "L", "C", "C"],
            compact=True,
            bold_rows={5},
        )
    )
    story.append(Spacer(1, 6))

    p(
        "Dari sisi biaya operasional Azure, model "
        "<i>scale-to-zero</i> menjaga pemakaian kredit tetap sangat rendah. Eksekusi "
        + code("job-nfp")
        + " sepenuhnya berada di dalam jatah gratis bulanan Container Apps (180.000 "
        "vCPU-detik), sedangkan kontainer ACI "
        + code("wb-arya")
        + " hanya menghasilkan tagihan sekitar USD 0,06 per jam ketika benar-benar "
        "dinyalakan (sekitar USD 0,009 untuk sesi uji 9 menit) dan langsung kembali "
        "ke USD 0 begitu dihentikan lewat tombol "
        + code("Stop wb-arya ($0)")
        + " atau "
        "<i>watchdog</i> idle 20 menit. Ringkasan biaya operasional ditunjukkan pada "
        "Tabel 4.8."
    )

    story.append(Paragraph("Tabel 4.8 Rincian biaya operasional komponen Azure pada proyek", S_TBL_CAP))
    story.append(
        _classic_table(
            ["Komponen", "Status saat idle", "Estimasi biaya per sesi uji", "Pengendalian biaya"],
            [
                ["Container Apps Job (job-nfp)", "0 replika (USD 0)", "USD 0 (dalam free grant)", "Pemicu antrean KEDA, timeout 30 mnt"],
                ["ACI Workbench (wb-arya)", "Stopped (USD 0)", "~USD 0,01 per sesi 10 mnt", "Tombol Stop ($0) & auto-stop 20 mnt"],
                ["Blob Storage WORM & Queue", "Aktif (< 100 MB)", "< USD 0,02 per bulan", "Standard LRS, retensi bukti 20 hari"],
                ["Log Analytics (log-nfp)", "Aktif (< 0,1 GiB)", "USD 0 (dalam free grant 5 GiB)", "Retensi 30 hari"],
            ],
            col_widths=[4.45 * cm, 3.15 * cm, 3.85 * cm, 4.80 * cm],
            aligns=["L", "C", "C", "L"],
            compact=True,
        )
    )

    # =======================================================================
    # BAB V PENUTUP
    # =======================================================================
    chapter("bab5", "BAB V", "PENUTUP")

    h2("s5_1", "5.1 Kesimpulan")
    li(
        1,
        "<i>Network Forensics Pipeline</i> (NFP) berhasil dibangun secara terpadu "
        "mencakup lima modul deterministik (Collect, Protect, Extract, Detect, Report) "
        "dan Lapisan 5b, baik pada eksekusi luring lokal maupun arsitektur "
        "<i>cloud</i> Azure ("
        + code("stnfpkel3ev1212")
        + " WORM 20 hari, "
        + code("job-nfp")
        + ", dan <i>workbench</i> "
        + code("wb-*")
        + "). Integritas barang bukti terbukti kuat: 12 dari 12 berkas PCAP publik "
        "berstatus LULUS, sedangkan perubahan 1-byte langsung ditolak dengan status "
        "GAGAL.",
    )
    li(
        2,
        "Mekanisme "
        "<i>magic-byte sniffing</i> biner dan karantina "
        + code("NFPQ")
        + " XOR "
        + code("0x5A")
        + " berhasil mengekstrak dan mendeteksi biner PE Windows yang disamarkan "
        "sebagai berkas "
        + code(".png")
        + " ("
        + code("tablone.png")
        + ") serta dua DLL Emotet tanpa memicu pemblokiran antivirus lokal, sambil "
        "mempertahankan hash SHA-256 mentah asli.",
    )
    li(
        3,
        "Enam detektor deterministik mencapai "
        "<i>precision</i> 100%, <i>recall</i> 100%, dan F1-score 1,00 pada evaluasi "
        "sintetis, menangkap seluruh pola serangan utama pada 12 berkas PCAP publik "
        "(termasuk 222 subdomain "
        "<i>iodine DNS tunneling</i>, PowerShell/AV recon Unit 42, TrickBot, CTU-13, "
        "Emotet, dan anomali TLS), serta menjaga 0 alarm palsu pada M57-Patents dan "
        "kueri SRV Active Directory.",
    )
    li(
        4,
        "Lapisan 5b dengan "
        "<i>Deterministic Citation Verifier</i> berhasil menyaring klaim tidak "
        "konsisten secara transparan, Web Studio berhasil menjalankan sesi "
        "interaktif WebSocket PTY ke "
        + code("wb-arya")
        + " ("
        + code("zeek 9.0.2")
        + ", "
        + code("TShark 4.4.19")
        + ") hingga berhenti dengan biaya USD 0, dan seluruh 154 pengujian otomatis "
        "lulus 100%.",
    )

    h2("s5_2", "5.2 Keterbatasan dan Saran")
    li(
        1,
        "Pada host Windows lokal tanpa biner native, ekstraksi memakai "
        + code("python-fallback")
        + " yang belum menghitung sidik jari JA4 lengkap maupun mendekripsi muatan "
        "TLS secara langsung di mesin Python. Saran: jalankan analisis mendalam "
        "berkas TLS terenkripsi melalui "
        "<i>worker</i> "
        + code("job-nfp")
        + ", kontainer Docker, atau WSL dengan Zeek 9.0.2 dan TShark 4.4.19.",
    )
    li(
        2,
        "Kumpulan "
        "<i>ground truth</i> otomatis pada "
        + code("tests/eval/answer_key.yaml")
        + " saat ini baru memvalidasi dua skenario sintetis (C2 beacon dan DNS "
        "tunneling). Saran: perluas kunci jawaban otomatis hingga mencakup berkas "
        "berlabel untuk "
        + code("http_c2")
        + ", "
        + code("executable_download")
        + ", dan "
        + code("data_exfiltration")
        + ".",
    )
    li(
        3,
        "Kualitas narasi Lapisan 5b dalam mode "
        + code("local")
        + " sangat bergantung pada ukuran model Ollama lokal (model kecil "
        + code("qwen2.5:1.5b")
        + " lebih sering salah mengutip nomor paket sehingga dikarantina oleh "
        "<i>verifier</i>). Saran: gunakan "
        + code("qwen2.5:7b")
        + " pada perangkat dengan RAM memadai atau tetap gunakan mode "
        + code("off")
        + " untuk triase deterministik cepat.",
    )
    li(
        4,
        "Pipeline saat ini memproses berkas PCAP secara "
        "<i>batch</i> per kasus. Saran: tambahkan dukungan penggabungan banyak "
        "rekaman PCAP dalam satu investigasi lintas segmen jaringan serta ekspor "
        "langsung ke format MISP atau TheHive.",
    )
    li(
        5,
        "Sesi terminal "
        "<i>workbench</i> ACI membutuhkan sekitar 40 detik untuk inisialisasi awal "
        "dari kondisi berhenti. Saran: gunakan tombol "
        + code("Stop wb-arya ($0)")
        + " segera setelah sesi selesai agar saldo langganan Azure for Students "
        "tetap optimal sepanjang semester.",
    )

    # =======================================================================
    # DAFTAR PUSTAKA (Klona persis kel1_p16.png, hanging indent 1.25cm)
    # =======================================================================
    story.append(PageBreak())
    mark("dp")
    story.append(Paragraph("DAFTAR PUSTAKA", S_CHAPTER))

    refs = [
        "Adams, C., Cain, P., Pinkas, D., dan Zuccherato, R. (2001). <i>Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)</i> (RFC 3161). Internet Engineering Task Force (IETF).",
        "Brezinski, D., dan Killalea, T. (2002). <i>Guidelines for Evidence Collection and Archiving</i> (RFC 3227). Internet Engineering Task Force (IETF).",
        "Digital Corpora. (2009). <i>M57-Patents Scenario Network Packet Captures</i>. https://digitalcorpora.org/corpora/scenarios/m57-patents-scenario/",
        "Elastic Security Labs. (2023). <i>DNS Tunneling (iodine) Sample PCAP Dataset</i>. Elastic Detection Rules Repository.",
        "FoxIO. (2023). <i>JA4+ Network Fingerprinting Specification</i>. https://github.com/FoxIO-LLC/ja4",
        "Garcia, S., Grill, M., Stiborek, J., dan Zunino, A. (2014). An Empirical Comparison of Botnet Detection Methods. <i>Computers &amp; Security</i>, 45, 100-123.",
        "Jordan, B., Piazza, R., dan Darley, T. (2021). <i>STIX Version 2.1</i>. OASIS Open Standard.",
        "Kent, K., Chevalier, S., Grance, T., dan Dang, H. (2006). <i>Guide to Integrating Forensic Techniques into Incident Response</i> (NIST Special Publication 800-86). National Institute of Standards and Technology.",
        "Microsoft Azure. (2026). <i>Azure Container Apps and Azure Container Instances Pricing</i>. https://azure.microsoft.com/en-us/pricing/",
        "Palo Alto Networks Unit 42. (2023). <i>Wireshark Quiz: Malware Traffic Analysis (July 2023)</i>. https://unit42.paloaltonetworks.com/",
        "Paxson, V. (1999). Bro: A System for Detecting Network Intruders in Real-Time. <i>Computer Networks</i>, 31(23-24), 2435-2463.",
        "Rescorla, E. (2018). <i>The Transport Layer Security (TLS) Protocol Version 1.3</i> (RFC 8446). Internet Engineering Task Force (IETF).",
        "Strom, B. E., Applebaum, A., Miller, D. P., Nickels, K. C., Pennington, A. G., dan Thomas, C. B. (2018). <i>MITRE ATT&amp;CK: Design and Philosophy</i>. The MITRE Corporation.",
        "Wireshark Foundation. (2026). <i>Wireshark SampleCaptures and tshark User's Guide</i>. https://wiki.wireshark.org/SampleCaptures",
    ]
    for r in refs:
        story.append(Paragraph(r, S_BIB))

    return story


def build_pdf(
    bench_path: Path = DEFAULT_BENCHMARK_JSON,
    out_path: Path = OUT_PDF,
) -> Path:
    if not bench_path.is_file():
        raise FileNotFoundError(f"Benchmark JSON tidak ditemukan: {bench_path}")
    bench_data = json.loads(bench_path.read_text(encoding="utf-8"))
    out_path.parent.mkdir(parents=True, exist_ok=True)

    # Pass 1: rekam nomor halaman absolut setiap bab dan subbab
    recorder_p1: dict[str, int] = {}
    doc1 = SimpleDocTemplate(
        str(out_path),
        pagesize=letter,
        topMargin=MARGIN_TOP,
        bottomMargin=MARGIN_BOTTOM,
        leftMargin=MARGIN_LEFT,
        rightMargin=MARGIN_RIGHT,
        title="Laporan Akhir Proyek Network Forensics Pipeline Kelompok 3",
        author="Kelompok 3 Forensik Digital ITS",
        subject="ET234712 Forensik Digital - Network Forensics Pipeline",
    )
    story1 = _build_story(bench_data, {}, 4, recorder_p1)
    doc1.build(story1, canvasmaker=_make_canvas_factory(4))

    body_start = recorder_p1.get("bab1", 4)

    # Pass 2: bangun PDF final dengan nomor halaman Daftar Isi 100% akurat
    recorder_p2: dict[str, int] = {}
    doc2 = SimpleDocTemplate(
        str(out_path),
        pagesize=letter,
        topMargin=MARGIN_TOP,
        bottomMargin=MARGIN_BOTTOM,
        leftMargin=MARGIN_LEFT,
        rightMargin=MARGIN_RIGHT,
        title="Laporan Akhir Proyek Network Forensics Pipeline Kelompok 3",
        author="Kelompok 3 Forensik Digital ITS",
        subject="ET234712 Forensik Digital - Network Forensics Pipeline",
    )
    story2 = _build_story(bench_data, recorder_p1, body_start, recorder_p2)
    doc2.build(story2, canvasmaker=_make_canvas_factory(body_start))

    # Verifikasi stabilitas nomor halaman antara Pass 1 dan Pass 2
    if recorder_p2 != recorder_p1:
        body_start_3 = recorder_p2.get("bab1", body_start)
        recorder_p3: dict[str, int] = {}
        doc3 = SimpleDocTemplate(
            str(out_path),
            pagesize=letter,
            topMargin=MARGIN_TOP,
            bottomMargin=MARGIN_BOTTOM,
            leftMargin=MARGIN_LEFT,
            rightMargin=MARGIN_RIGHT,
            title="Laporan Akhir Proyek Network Forensics Pipeline Kelompok 3",
            author="Kelompok 3 Forensik Digital ITS",
            subject="ET234712 Forensik Digital - Network Forensics Pipeline",
        )
        story3 = _build_story(bench_data, recorder_p2, body_start_3, recorder_p3)
        doc3.build(story3, canvasmaker=_make_canvas_factory(body_start_3))

    return out_path


if __name__ == "__main__":
    result = build_pdf()
    print(f"OK: {result} ({result.stat().st_size:,} bytes)")
