"""Bangun report.pdf: laporan DFIR korporat 11 bagian (NIST SP 800-86, SANS FOR572, RFC 3227)."""
from __future__ import annotations

import datetime as dt
import platform
import sqlite3
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape

import reportlab
from reportlab.graphics.shapes import Circle, Drawing, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas as pdfcanvas
from reportlab.platypus import (
    Image,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
)

from nfp.report.data import SEVERITIES, defang_ip, fmt_utc, fmt_wib, host_ip

# Grid editorial A4 (210 x 297 mm) dengan 35-45% active whitespace
MARGIN_X = 18 * mm
MARGIN_TOP = 22 * mm
MARGIN_BOTTOM = 20 * mm
WIDTH = A4[0] - 2 * MARGIN_X

# Palet editorial korporat: 1 aksen tunggal + tinta netral + semantik severity terbatas
ACCENT = colors.HexColor("#0B3A66")
INK = colors.HexColor("#1E293B")
INK_STRONG = colors.HexColor("#0F172A")
MUTED_INK = colors.HexColor("#475569")
SUBTLE_INK = colors.HexColor("#64748B")
SURFACE = colors.HexColor("#F8FAFC")
HEADER_BG = colors.HexColor("#F1F5F9")
RULE = colors.HexColor("#CBD5E1")
RULE_LIGHT = colors.HexColor("#E2E8F0")
RULE_MED = colors.HexColor("#94A3B8")
RULE_DARK = colors.HexColor("#1E293B")
WHITE = colors.white

PASS_FG = colors.HexColor("#166534")
PASS_ACCENT = colors.HexColor("#15803D")
PASS_BG = colors.HexColor("#F0FDF4")

CRIT_FG = colors.HexColor("#991B1B")
CRIT_ACCENT = colors.HexColor("#B91C1C")
CRIT_BG = colors.HexColor("#FEF2F2")

HIGH_FG = colors.HexColor("#9A3412")
HIGH_ACCENT = colors.HexColor("#C2410C")
HIGH_BG = colors.HexColor("#FFF7ED")

MED_FG = colors.HexColor("#92400E")
MED_ACCENT = colors.HexColor("#B45309")
MED_BG = colors.HexColor("#FFFBEB")

LOW_FG = colors.HexColor("#1E40AF")
LOW_ACCENT = colors.HexColor("#1D4ED8")
LOW_BG = colors.HexColor("#EFF6FF")

SEVERITY_COLORS = {
    "critical": (CRIT_FG, CRIT_ACCENT, CRIT_BG),
    "high": (HIGH_FG, HIGH_ACCENT, HIGH_BG),
    "medium": (MED_FG, MED_ACCENT, MED_BG),
    "low": (LOW_FG, LOW_ACCENT, LOW_BG),
}

ATTACK_CATALOG = {
    "T1071": ("Command and Control", "Application Layer Protocol"),
    "T1071.001": ("Command and Control", "Application Layer Protocol: Web Protocols"),
    "T1071.004": ("Command and Control", "Application Layer Protocol: DNS"),
    "T1059": ("Execution", "Command and Scripting Interpreter"),
    "T1059.001": ("Execution", "Command and Scripting Interpreter: PowerShell"),
    "T1105": ("Command and Control", "Ingress Tool Transfer"),
    "T1036": ("Defense Evasion", "Masquerading"),
    "T1041": ("Exfiltration", "Exfiltration Over C2 Channel"),
    "T1048": ("Exfiltration", "Exfiltration Over Alternative Protocol"),
    "T1573": ("Command and Control", "Encrypted Channel"),
}

RISK_MATRIX_DEFS = (
    (
        "CRITICAL",
        "Kompromi aktif berkecepatan tinggi, eksfiltrasi data masif (>10 MB), atau C2 beacon persisten dengan pola seragam yang menuntut isolasi segera (<1 jam).",
    ),
    (
        "HIGH",
        "Indikasi kuat aktivitas berbahaya terkonfirmasi pada paket (HTTP C2/LOLBin, DNS tunneling, unduhan eksekusi berbahaya, atau JA4 watchlist) yang memerlukan kontainmen <24 jam.",
    ),
    (
        "MEDIUM",
        "Anomali protokol atau kriptografi (sertifikat self-signed, kedaluwarsa, ketidakcocokan SNI, atau SNI kosong) yang memerlukan investigasi lanjutan dan validasi konteks host.",
    ),
    (
        "LOW",
        "Deviasi konfigurasi ringan atau telemetri informasional tanpa bukti kompromi langsung; dicatat sebagai baseline pemantauan berkelanjutan.",
    ),
)

# Batas isi agar berkas PDF tetap ringan dan tahan input hostile
MAX_CELL = 240
MAX_TEXT = 1500
MAX_ITEMS = 20
MAX_CUSTODY = 300
MAX_OBJECTS = 40
MAX_IOCS = 60


def _register_google_sans() -> tuple[str, str, str, str, str, str, str]:
    """Muat Google Sans + Google Sans Code static TTF dari src/nfp/report/fonts/ (fallback Helvetica/Courier)."""
    fonts_dir = Path(__file__).resolve().parent / "fonts"
    registered = set(pdfmetrics.getRegisteredFontNames())

    reg, med, semi, bold, ital = "Helvetica", "Helvetica", "Helvetica-Bold", "Helvetica-Bold", "Helvetica-Oblique"
    mono, mono_med = "Courier", "Courier-Bold"

    gs_files = {
        "GoogleSans-Regular": fonts_dir / "GoogleSans-Regular.ttf",
        "GoogleSans-Medium": fonts_dir / "GoogleSans-Medium.ttf",
        "GoogleSans-SemiBold": fonts_dir / "GoogleSans-SemiBold.ttf",
        "GoogleSans-Bold": fonts_dir / "GoogleSans-Bold.ttf",
        "GoogleSans-Italic": fonts_dir / "GoogleSans-Italic.ttf",
        "GoogleSans-BoldItalic": fonts_dir / "GoogleSans-BoldItalic.ttf",
    }
    if gs_files["GoogleSans-Regular"].is_file() and gs_files["GoogleSans-Bold"].is_file():
        try:
            for name, path in gs_files.items():
                if path.is_file() and name not in registered:
                    pdfmetrics.registerFont(TTFont(name, str(path)))
                    registered.add(name)
            has_ital = "GoogleSans-Italic" in registered
            has_bi = "GoogleSans-BoldItalic" in registered
            pdfmetrics.registerFontFamily(
                "GoogleSans-Regular",
                normal="GoogleSans-Regular",
                bold="GoogleSans-Bold",
                italic="GoogleSans-Italic" if has_ital else "GoogleSans-Regular",
                boldItalic="GoogleSans-BoldItalic" if has_bi else "GoogleSans-Bold",
            )
            reg = "GoogleSans-Regular"
            med = "GoogleSans-Medium" if "GoogleSans-Medium" in registered else reg
            semi = "GoogleSans-SemiBold" if "GoogleSans-SemiBold" in registered else "GoogleSans-Bold"
            bold = "GoogleSans-Bold"
            ital = "GoogleSans-Italic" if has_ital else reg
        except Exception:
            reg, med, semi, bold, ital = (
                "Helvetica",
                "Helvetica",
                "Helvetica-Bold",
                "Helvetica-Bold",
                "Helvetica-Oblique",
            )

    code_files = {
        "GoogleSansCode-Regular": fonts_dir / "GoogleSansCode-Regular.ttf",
        "GoogleSansCode-Medium": fonts_dir / "GoogleSansCode-Medium.ttf",
        "GoogleSansCode-Bold": fonts_dir / "GoogleSansCode-Bold.ttf",
    }
    if code_files["GoogleSansCode-Regular"].is_file():
        try:
            for name, path in code_files.items():
                if path.is_file() and name not in registered:
                    pdfmetrics.registerFont(TTFont(name, str(path)))
                    registered.add(name)
            mono = "GoogleSansCode-Regular"
            mono_med = (
                "GoogleSansCode-Medium"
                if "GoogleSansCode-Medium" in registered
                else ("GoogleSansCode-Bold" if "GoogleSansCode-Bold" in registered else mono)
            )
        except Exception:
            mono, mono_med = "Courier", "Courier-Bold"

    return reg, med, semi, bold, ital, mono, mono_med


FONT_REG, FONT_MED, FONT_SEMI, FONT_BOLD, FONT_ITAL, FONT_MONO, FONT_MONO_MED = _register_google_sans()

# Skala tipografi Butterick / Swiss Editorial
BODY = ParagraphStyle(
    "body", fontName=FONT_REG, fontSize=9.5, leading=14.0, textColor=INK, splitLongWords=1
)
BODY_SEMI = ParagraphStyle("body_semi", BODY, fontName=FONT_SEMI, textColor=INK_STRONG)
SMALL = ParagraphStyle("small", BODY, fontSize=8.3, leading=11.8)
SMALL_SEMI = ParagraphStyle("small_semi", SMALL, fontName=FONT_SEMI, textColor=INK_STRONG)
MUTED = ParagraphStyle("muted", SMALL, textColor=MUTED_INK)
TINY = ParagraphStyle("tiny", BODY, fontSize=7.5, leading=10.5, textColor=MUTED_INK)
MONO = ParagraphStyle("mono", SMALL, fontName=FONT_MONO, fontSize=7.8, leading=11.0, textColor=INK_STRONG)
MONO_TIGHT = ParagraphStyle("mono_tight", MONO, fontSize=7.2, leading=9.8)

KICKER = ParagraphStyle("kicker", BODY, fontName=FONT_SEMI, fontSize=7.5, leading=10.0, textColor=ACCENT)
H1 = ParagraphStyle("h1", BODY, fontName=FONT_BOLD, fontSize=15.0, leading=19.5, textColor=INK_STRONG)
H2 = ParagraphStyle(
    "h2",
    BODY,
    fontName=FONT_SEMI,
    fontSize=11.2,
    leading=15.0,
    textColor=INK_STRONG,
    spaceBefore=10,
    spaceAfter=4,
    keepWithNext=1,
)
H3 = ParagraphStyle(
    "h3", BODY, fontName=FONT_SEMI, fontSize=9.8, leading=13.5, textColor=INK_STRONG, keepWithNext=1
)

COVER_PILL = ParagraphStyle("cover_pill", BODY, fontName=FONT_BOLD, fontSize=7.2, leading=9.5, textColor=ACCENT)
COVER_KICKER = ParagraphStyle("cover_kicker", BODY, fontName=FONT_SEMI, fontSize=8.0, leading=11.0, textColor=MUTED_INK)
COVER_TITLE = ParagraphStyle("cover_title", BODY, fontName=FONT_BOLD, fontSize=23.5, leading=28.5, textColor=INK_STRONG)
COVER_SUB = ParagraphStyle("cover_sub", BODY, fontName=FONT_REG, fontSize=10.2, leading=14.5, textColor=MUTED_INK)
KPI_LABEL = ParagraphStyle("kpi_label", TINY, fontName=FONT_SEMI, fontSize=7.0, leading=9.5, textColor=SUBTLE_INK)
KPI_VAL = ParagraphStyle("kpi_val", BODY, fontName=FONT_BOLD, fontSize=15.5, leading=19.0, textColor=INK_STRONG)
KPI_SUB = ParagraphStyle("kpi_sub", TINY, fontSize=7.3, leading=9.8, textColor=MUTED_INK)
TH_STYLE = ParagraphStyle("th", SMALL, fontName=FONT_SEMI, fontSize=7.8, leading=10.5, textColor=INK_STRONG)


def _find_its_logo() -> Path | None:
    """Cari berkas logo resmi ITS lokal secara relatif terhadap repo atau CWD."""
    candidates = [
        Path(__file__).resolve().parents[3] / "docs" / "assets" / "logos" / "its.png",
        Path(__file__).resolve().parents[3] / "docs" / "assets" / "logo-its.png",
        Path.cwd() / "docs" / "assets" / "logos" / "its.png",
        Path.cwd() / "docs" / "assets" / "logo-its.png",
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def safe(value, limit=MAX_TEXT):
    """Siapkan teks apa pun untuk Paragraph.

    Paragraph membaca markup seperti <img src=...>, padahal isi pcap dikendalikan penyerang,
    jadi < > & wajib di-escape. Karakter di luar cp1252 ditulis sebagai \\uXXXX,
    sehingga domain yang memakai huruf mirip (homoglyph) tetap terlihat jelas.
    """
    text = "-" if value is None or value == "" else str(value)
    if len(text) > limit:
        text = f"{text[:limit]} ... (dipotong, total {len(text)} karakter)"
    text = "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in text)
    return escape(text.encode("cp1252", "backslashreplace").decode("cp1252"))


def _fmt_bytes(n) -> str:
    if not isinstance(n, (int, float)) or n < 0:
        return "-"
    if n < 1024:
        return f"{int(n)} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n / (1024 * 1024):.2f} MB"


def _some(items, sep=", "):
    items = list(items)
    if not items:
        return "-"
    head = sep.join(str(x) for x in items[:MAX_ITEMS])
    return f"{head} (+{len(items) - MAX_ITEMS} lainnya)" if len(items) > MAX_ITEMS else head


def _make_numbered_canvas(case_name: str):
    """Canvas dua lintasan untuk garis aksen sampul, running header tipis, dan Halaman X dari Y."""
    header_title = f"LAPORAN FORENSIK JARINGAN  |  KASUS {case_name[:42]}"

    class _NumberedCanvas(pdfcanvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_page_states = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total_pages = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self._draw_chrome(total_pages)
                super().showPage()
            super().save()

        def _draw_chrome(self, total_pages: int):
            self.saveState()
            page_num = self._pageNumber
            if page_num == 1:
                # Garis aksen korporat tipis di puncak sampul editorial
                self.setFillColor(ACCENT)
                self.rect(MARGIN_X, A4[1] - 11.5 * mm, WIDTH, 2.8, fill=1, stroke=0)
            else:
                y_hdr = A4[1] - 12.0 * mm
                self.setFont(FONT_SEMI, 7.3)
                self.setFillColor(INK_STRONG)
                self.drawString(MARGIN_X, y_hdr, header_title)
                self.setFont(FONT_REG, 7.3)
                self.setFillColor(MUTED_INK)
                self.drawRightString(A4[0] - MARGIN_X, y_hdr, "TLP:AMBER  |  KELOMPOK 3 ITS")
                self.setStrokeColor(RULE)
                self.setLineWidth(0.4)
                self.line(MARGIN_X, y_hdr - 2.6 * mm, A4[0] - MARGIN_X, y_hdr - 2.6 * mm)

            # Running footer tipis pada setiap halaman (mempertahankan kalimat UTC/WIB)
            y_ftr = 10.5 * mm
            self.setStrokeColor(RULE)
            self.setLineWidth(0.4)
            self.line(MARGIN_X, y_ftr + 3.8 * mm, A4[0] - MARGIN_X, y_ftr + 3.8 * mm)
            self.setFont(FONT_REG, 7.3)
            self.setFillColor(MUTED_INK)
            self.drawString(MARGIN_X, y_ftr, "Semua waktu dalam UTC kecuali diberi label WIB")
            self.drawRightString(A4[0] - MARGIN_X, y_ftr, f"Halaman {page_num} dari {total_pages}")
            self.restoreState()

    return _NumberedCanvas


def _section_header(kicker: str, title: str, subtitle: str | None = None) -> Table:
    """Judul seksi bergaya Swiss editorial: kicker aksen + judul Google Sans Bold + hairline 0.5 pt."""
    rows = [
        [Paragraph(safe(kicker, 60), KICKER)],
        [Paragraph(safe(title, MAX_CELL), H1)],
    ]
    if subtitle:
        rows.append([Paragraph(safe(subtitle, MAX_CELL), MUTED)])
    tbl = Table(
        rows,
        colWidths=[WIDTH],
        style=[
            ("LINEBELOW", (0, -1), (-1, -1), 0.5, RULE),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 1),
            ("BOTTOMPADDING", (0, 0), (-1, -2), 1),
            ("BOTTOMPADDING", (0, -1), (-1, -1), 6),
        ],
        hAlign="LEFT",
    )
    tbl.keepWithNext = True
    return tbl


def _hairline_table(headers: tuple, rows: list, widths_mm: tuple, *, mono_cols: set[int] | None = None) -> Table:
    """Tabel korporat editorial: latar header terang, 0 garis vertikal, repeatRows=1."""
    mono_cols = mono_cols or set()
    total_mm = sum(widths_mm)
    col_widths = [WIDTH * (w / total_mm) for w in widths_mm]

    def _cell(val, col_idx: int):
        if isinstance(val, Paragraph):
            return val
        st = MONO_TIGHT if col_idx in mono_cols else SMALL
        return Paragraph(safe(val, MAX_CELL), st)

    data = [[Paragraph(safe(h, 60), TH_STYLE) for h in headers]]
    for row in rows:
        data.append([_cell(v, idx) for idx, v in enumerate(row)])

    style = [
        ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
        ("LINEABOVE", (0, 0), (-1, 0), 0.8, RULE_DARK),
        ("LINEBELOW", (0, 0), (-1, 0), 0.6, RULE_MED),
        ("LINEBELOW", (0, 1), (-1, -2), 0.35, RULE_LIGHT),
        ("LINEBELOW", (0, -1), (-1, -1), 0.8, RULE_DARK),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    return Table(data, colWidths=col_widths, repeatRows=1, style=style, hAlign="LEFT")


def _kv_hairline_table(rows: list[tuple[str, str, ParagraphStyle]], label_mm: float = 42.0) -> Table:
    """Tabel pasangan kunci-nilai bergaya hairline tanpa garis vertikal."""
    data = [[Paragraph(safe(k, 80), SMALL_SEMI), Paragraph(safe(v, MAX_CELL), st)] for k, v, st in rows]
    style = [
        ("LINEABOVE", (0, 0), (-1, 0), 0.8, RULE_DARK),
        ("LINEBELOW", (0, 0), (-1, -2), 0.35, RULE_LIGHT),
        ("LINEBELOW", (0, -1), (-1, -1), 0.8, RULE_DARK),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
    ]
    return Table(data, colWidths=[label_mm * mm, WIDTH - label_mm * mm], style=style, hAlign="LEFT")


def write_pdf(case, out_dir):
    """Tulis report.pdf korporat 11 bagian dari CaseData. Return path berkasnya."""
    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    out = out_path / "report.pdf"

    doc = SimpleDocTemplate(
        str(out),
        pagesize=A4,
        leftMargin=MARGIN_X,
        rightMargin=MARGIN_X,
        topMargin=MARGIN_TOP,
        bottomMargin=MARGIN_BOTTOM,
        title=f"Laporan forensik jaringan: {case.name}",
        author="Kelompok 3 - Sarjana Teknologi Informasi FTEIC ITS",
    )

    sec_num = 0

    def next_kicker(prefix: str = "SECTION") -> str:
        nonlocal sec_num
        sec_num += 1
        return f"{prefix} {sec_num:02d}"

    story = [
        *_sec_cover(case),
        PageBreak(),
        *_sec_executive_summary(case, next_kicker()),
        *_sec_scope_and_evidence(case, next_kicker()),
        *_sec_attack_lifecycle(case, next_kicker()),
        *_sec_network_breakdown(case, next_kicker()),
        *_sec_hosts_and_objects(case, next_kicker()),
        *_sec_technical_findings(case, next_kicker()),
    ]
    if case.agent_findings is not None:
        story.extend(_sec_layer5b_audit(case, next_kicker()))
    story.extend(_sec_remediation_playbook(case, next_kicker()))
    story.extend(_sec_appendix_ioc(case, "APPENDIX A"))
    story.extend(_sec_appendix_custody(case, "APPENDIX B"))

    doc.build(story, canvasmaker=_make_numbered_canvas(case.name))
    return out


# ---------------------------------------------------------------------------
# Bagian 1: Cover Page Editorial Asimetris & Document Control
# ---------------------------------------------------------------------------
def _sec_cover(case) -> list:
    now_utc = dt.datetime.now(dt.timezone.utc)
    r = case.integrity
    m = case.manifest

    # Baris teratas: Pill TLP:AMBER di kiri + Logo resmi ITS di kanan (latar putih bersih)
    pill_table = Table(
        [[Paragraph("TLP:AMBER", COVER_PILL), Paragraph("FINAL DIGITAL FORENSICS INCIDENT REPORT", COVER_KICKER)]],
        colWidths=[22 * mm, WIDTH - 64 * mm],
        style=[
            ("BOX", (0, 0), (0, 0), 0.7, ACCENT),
            ("BACKGROUND", (0, 0), (0, 0), LOW_BG),
            ("ALIGN", (0, 0), (0, 0), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (0, 0), 4),
            ("RIGHTPADDING", (0, 0), (0, 0), 4),
            ("LEFTPADDING", (1, 0), (1, 0), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ],
    )

    logo_path = _find_its_logo()
    if logo_path is not None:
        logo_img = Image(str(logo_path), width=36 * mm, height=12.8 * mm)
        top_row = Table(
            [[pill_table, logo_img]],
            colWidths=[WIDTH - 40 * mm, 40 * mm],
            style=[
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("ALIGN", (1, 0), (1, 0), "RIGHT"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 0),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 0),
            ],
            hAlign="LEFT",
        )
    else:
        top_row = pill_table

    # Judul besar editorial + subjudul
    title_block = [
        Paragraph("Laporan Investigasi Forensik Jaringan", COVER_TITLE),
        Spacer(1, 5),
        Paragraph(
            f"Kasus {safe(case.name, 80)}  |  Kelompok 3, Sarjana Teknologi Informasi FTEIC ITS",
            COVER_SUB,
        ),
        Spacer(1, 3),
        Paragraph(
            f"Diterbitkan {fmt_utc(now_utc)} UTC ({fmt_wib(now_utc)} WIB)  |  "
            "Standar NIST SP 800-86, SANS FOR572, dan RFC 3227",
            TINY,
        ),
    ]

    # Strip Verifikasi Integritas (hairline kiri 3pt, tint halus, tanpa blok gelap berat)
    is_fail = bool(r.problems)
    v_fg = CRIT_FG if is_fail else PASS_FG
    v_accent = CRIT_ACCENT if is_fail else PASS_ACCENT
    v_bg = CRIT_BG if is_fail else PASS_BG
    v_desc = (
        "Peringatan: Ditemukan ketidaksesuaian pada verifikasi rantai integritas."
        if is_fail
        else "Rantai hash SHA-256 utuh dan terverifikasi pada saat laporan diterbitkan."
    )
    v_style = ParagraphStyle("verdict_h", BODY, fontName=FONT_BOLD, fontSize=10.5, leading=14, textColor=v_fg)
    verdict_items = [
        Paragraph(f"Integritas bukti: {r.status}  |  {v_desc}", v_style),
        Paragraph("Verifikasi ulang kapan saja: python -m nfp verify", MONO_TIGHT),
        *[Paragraph(f"- {safe(p, 220)}", SMALL) for p in r.problems[:MAX_ITEMS]],
    ]
    verdict_strip = Table(
        [[verdict_items]],
        colWidths=[WIDTH],
        style=[
            ("BACKGROUND", (0, 0), (-1, -1), v_bg),
            ("BOX", (0, 0), (-1, -1), 0.4, RULE),
            ("LINEBEFORE", (0, 0), (0, -1), 3.0, v_accent),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ],
        hAlign="LEFT",
    )

    # 4 Metrik Eksekutif Tipografis (garis bawah tipis, tanpa kotak kartu seragam berat)
    pkt_count = m.get("packets") if m.get("packets") is not None else m.get("packet_count")
    fmt_str = str(m.get("format") or "-").upper()
    size_str = _fmt_bytes(m.get("size_bytes"))
    counts = Counter(a["severity"] for a in case.alerts)
    highest_sev = next((s.upper() for s in SEVERITIES if counts[s]), "NIHIL")

    if case.agent_findings is None:
        k3_lbl = "VERIFIKASI SITASI"
        k3_val = "Tidak aktif"
        k3_sub = "Analisis deterministik saja"
    elif case.agent_handoff_error:
        k3_lbl = "AUDIT LAPISAN 5b"
        k3_val = "DITAHAN"
        k3_sub = "Verifikasi handoff gagal"
    else:
        ok_5b = sum(1 for f in case.agent_findings if f["verified"])
        rej_5b = len(case.agent_findings) - ok_5b
        k3_lbl = "AUDIT LAPISAN 5b"
        k3_val = f"{ok_5b} / {len(case.agent_findings)}"
        k3_sub = f"{rej_5b} dikarantina | mode={case.agent_mode or '-'}"

    affected_cnt = sum(1 for h in case.hosts if h["affected"])
    obj_cnt = len(case.http_objects)

    def _metric(label: str, val: str, sub: str) -> list:
        return [
            Paragraph(safe(label, 40), KPI_LABEL),
            Spacer(1, 2),
            Paragraph(safe(val, 40), KPI_VAL),
            Spacer(1, 1),
            Paragraph(safe(sub, 60), KPI_SUB),
        ]

    col_w = (WIDTH - 12 * mm) / 4.0
    kpi_strip = Table(
        [
            [
                _metric("TOTAL PAKET", str(pkt_count if pkt_count is not None else "-"), f"{fmt_str} | {size_str}"),
                "",
                _metric("ALERT DETEKTOR", str(len(case.alerts)), f"Tertinggi: {highest_sev}"),
                "",
                _metric(k3_lbl, k3_val, k3_sub),
                "",
                _metric("HOST & ARTEFAK", f"{affected_cnt} / {len(case.hosts)}", f"{obj_cnt} objek HTTP karantina"),
            ]
        ],
        colWidths=[col_w, 4 * mm, col_w, 4 * mm, col_w, 4 * mm, col_w],
        style=[
            ("LINEABOVE", (0, 0), (0, 0), 1.5, ACCENT),
            ("LINEABOVE", (2, 0), (2, 0), 1.5, CRIT_ACCENT if case.alerts else PASS_ACCENT),
            ("LINEABOVE", (4, 0), (4, 0), 1.5, ACCENT),
            ("LINEABOVE", (6, 0), (6, 0), 1.5, MUTED_INK),
            ("LINEBELOW", (0, 0), (0, 0), 0.4, RULE),
            ("LINEBELOW", (2, 0), (2, 0), 0.4, RULE),
            ("LINEBELOW", (4, 0), (4, 0), 0.4, RULE),
            ("LINEBELOW", (6, 0), (6, 0), 0.4, RULE),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 0),
            ("RIGHTPADDING", (0, 0), (-1, -1), 2),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ],
        hAlign="LEFT",
    )

    # Tabel Kontrol Dokumen & Identitas Bukti (hairline)
    doc_rows: list[tuple[str, str, ParagraphStyle]] = [
        ("Identitas Kasus / Versi", f"{case.name}  |  Dokumen v1.0 (Final)  |  TLP:AMBER", SMALL),
        ("Disusun Oleh", "Kelompok 3 - Program Studi Sarjana Teknologi Informasi, FTEIC ITS", SMALL),
    ]
    for e in case.evidence:
        lbl = f"Berkas Bukti ({e['detail']})" if e["detail"] else "Berkas Bukti"
        doc_rows.append((lbl, e["name"], SMALL_SEMI))
        doc_rows.append(("SHA-256 Bukti (Intake)", e["sha256"], MONO_TIGHT))
    doc_rows.extend(
        [
            (
                "Format & Rentang Waktu",
                f"{fmt_str} ({m.get('size_bytes', '-')} byte)  |  "
                f"{m.get('first_utc') or m.get('first_packet_utc') or '-'} s.d. "
                f"{m.get('last_utc') or m.get('last_packet_utc') or '-'}",
                SMALL,
            ),
            (
                "Engine & TLS Key Log",
                f"{m.get('extractor_engine') or '-'}  |  TLS Key Log: {m.get('keylog_status') or '-'}",
                SMALL,
            ),
            ("Rantai Penguasaan", f"{r.entries} entri tercatat  |  {r.files_checked} berkas diverifikasi", SMALL),
        ]
    )
    if r.head:
        doc_rows.append(("Hash Akhir Custody (Head)", r.head, MONO_TIGHT))

    return [
        top_row,
        Spacer(1, 18),
        *title_block,
        Spacer(1, 14),
        verdict_strip,
        Spacer(1, 14),
        kpi_strip,
        Spacer(1, 16),
        Paragraph(safe("Kontrol Dokumen & Identitas Bukti Primer"), H2),
        _kv_hairline_table(doc_rows, label_mm=44.0),
    ]


# ---------------------------------------------------------------------------
# Bagian 2: Executive Summary (BLUF) & 4-Level Risk Rating Matrix
# ---------------------------------------------------------------------------
def _sec_executive_summary(case, kicker: str) -> list:
    story = [
        _section_header(
            kicker,
            "Ringkasan Eksekutif & Matriks Tingkat Risiko",
            "Ikhtisar Bottom Line Up Front (BLUF) untuk pimpinan, penguji, dan tim respons insiden.",
        ),
        Spacer(1, 8),
    ]

    counts = Counter(a["severity"] for a in case.alerts)
    affected = [h for h in case.hosts if h["affected"]]
    has_exfil = any(a["type"] == "data_exfiltration" for a in case.alerts)

    if not case.alerts:
        bluf_rows = [
            (
                "Ringkasan Kejadian",
                "Tidak ditemukan aktivitas yang melewati ambang detektor deterministik pada rekaman paket ini. "
                "Temuan negatif (negative finding) dicatat secara eksplisit sesuai prinsip objektivitas NIST SP 800-86.",
                BODY,
            ),
            (
                "Jendela Pengamatan",
                f"{case.manifest.get('first_utc') or '-'} hingga {case.manifest.get('last_utc') or '-'}",
                SMALL,
            ),
            (
                "Cakupan & Eksfiltrasi",
                f"{len(case.hosts)} host teramati, 0 host terdampak, tidak ada indikasi eksfiltrasi data terkonfirmasi.",
                SMALL,
            ),
            (
                "Status Integritas",
                f"Integritas bukti {case.integrity.status} ({case.integrity.entries} entri custody, "
                f"{case.integrity.files_checked} berkas terverifikasi).",
                SMALL,
            ),
        ]
    else:
        levels = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])
        first = case.alerts[0]
        last_end = max(a["end"] for a in case.alerts)
        dwell_sec = max(0, int((last_end - first["start"]).total_seconds()))
        dwell_str = f"{dwell_sec} detik" if dwell_sec < 120 else f"{dwell_sec // 60} menit {dwell_sec % 60} detik"
        host_names = (
            ", ".join(h["ip"] + (f" ({h['hostname']})" if h["hostname"] else "") for h in affected[:MAX_ITEMS])
            if affected
            else "tidak ada host LAN internal yang cocok pada hosts.json"
        )
        exfil_verdict = (
            "Terdeteksi indikasi eksfiltrasi data yang memerlukan eskalasi segera."
            if has_exfil
            else "Tidak ditemukan bukti eksfiltrasi data massal melewati ambang detektor pada rekaman ini."
        )
        bluf_rows = [
            (
                "Ringkasan Kejadian",
                f"Investigasi mendeteksi {len(case.alerts)} alert ({levels}). Aktivitas paling awal adalah "
                f"{first['label']} dari {first['src']} ke {first['dst']}.",
                BODY,
            ),
            (
                "Jendela & Dwell Time",
                f"{fmt_utc(first['start'])} hingga {fmt_utc(last_end)} UTC "
                f"({fmt_wib(first['start'])} hingga {fmt_wib(last_end)} WIB) | Rentang aktif: {dwell_str}.",
                SMALL,
            ),
            ("Host LAN Terdampak", host_names, SMALL),
            ("Putusan Eksfiltrasi", exfil_verdict, SMALL),
        ]

    story.append(_kv_hairline_table(bluf_rows, label_mm=40.0))
    story.append(Spacer(1, 10))
    story.append(Paragraph("Matriks Penilaian Tingkat Risiko (4 Tingkat)", H2))

    matrix_rows = []
    for sev_label, desc in RISK_MATRIX_DEFS:
        sev_key = sev_label.lower()
        fg, _, _ = SEVERITY_COLORS[sev_key]
        cnt = counts[sev_key]
        sev_para = Paragraph(
            f"<b>{sev_label}</b>",
            ParagraphStyle(f"rm_{sev_key}", SMALL, fontName=FONT_BOLD, textColor=fg),
        )
        matrix_rows.append((sev_para, str(cnt), desc))

    story.append(_hairline_table(("Tingkat Risiko", "Temuan", "Kriteria Dampak & Prioritas Respons"), matrix_rows, (28, 16, 130)))
    story.append(Spacer(1, 12))
    return story


# ---------------------------------------------------------------------------
# Bagian 3: Engagement Scope, NIST SP 800-86 Methodology & Evidence Integrity
# ---------------------------------------------------------------------------
def _sec_scope_and_evidence(case, kicker: str) -> list:
    m = case.manifest
    has_keylog = bool(m.get("has_keylog")) or str(m.get("keylog_status") or "").startswith("tersedia")
    vis_note = (
        "TLS Key Log tersedia sehingga payload HTTPS pada sesi yang cocok telah didekripsi dan diekspor ke karantina."
        if has_keylog
        else "TLS Key Log tidak tersedia pada kasus ini; analisis lalu lintas terenkripsi berfokus pada metadata "
        "handshake TLS (SNI, sertifikat, JA4) dan korelasi aliran Zeek tanpa mendekripsi payload aplikasi."
    )
    pipeline_note = (
        "Analisis dijalankan secara read-only sesuai NIST SP 800-86 dan RFC 3227: berkas bukti asli dihitung hash "
        "SHA-256 sebelum disalin ke working copy dan tidak pernah dimodifikasi selama Modul 1 hingga Modul 5"
        + (" serta audit sitasi Lapisan 5b." if case.agent_findings is not None else ".")
    )

    story = [
        _section_header(
            kicker,
            "Ruang Lingkup, Metodologi & Integritas Bukti",
            "Kepatuhan prosedur akuisisi read-only, keterbatasan visibilitas sensor, dan inventaris bukti master.",
        ),
        Spacer(1, 7),
        Paragraph(safe(pipeline_note), BODY),
        Spacer(1, 4),
        Paragraph(safe(vis_note), MUTED),
        Spacer(1, 8),
        Paragraph("Inventaris Bukti Master (Master Evidence Table)", H2),
    ]

    ev_rows = []
    pkt_count = m.get("packets") if m.get("packets") is not None else m.get("packet_count")
    window = (
        f"{m.get('first_utc') or m.get('first_packet_utc') or '-'} .. "
        f"{m.get('last_utc') or m.get('last_packet_utc') or '-'}"
    )
    for idx, e in enumerate(case.evidence, 1):
        ev_rows.append(
            (
                f"EVID-NET-{idx:02d}",
                e["name"],
                f"{str(m.get('format') or '-').upper()} / {_fmt_bytes(m.get('size_bytes'))} ({pkt_count or '-'} pkt)",
                window,
                e["sha256"],
            )
        )
    if not ev_rows:
        ev_rows.append(
            (
                "EVID-NET-01",
                m.get("file") or "-",
                f"{str(m.get('format') or '-').upper()} / {_fmt_bytes(m.get('size_bytes'))} ({pkt_count or '-'} pkt)",
                window,
                m.get("evidence_sha256") or "-",
            )
        )
    story.append(
        _hairline_table(
            ("ID Bukti", "Nama Berkas", "Format / Ukuran", "Rentang Paket (UTC)", "SHA-256 Intake"),
            ev_rows,
            (22, 34, 30, 38, 50),
            mono_cols={0, 4},
        )
    )

    story.append(Spacer(1, 4))
    story.append(Paragraph(safe("Lingkungan Perangkat & Versi Tervalidasi"), H2))
    tool_rows = [
        ("Runtime Python", f"Python {platform.python_version()} ({platform.system()} {platform.release()})"),
        ("Mesin Ekstraksi (Modul 3)", str(m.get("extractor_engine") or "zeek + tshark / python-fallback")),
        ("Indeks Paket", f"SQLite {sqlite3.sqlite_version} (mode read-only immutable)"),
        ("Generator Laporan", f"ReportLab {reportlab.__version__} (Font: {FONT_REG} / {FONT_MONO})"),
    ]
    if case.agent_findings is not None:
        tool_rows.append(
            (
                "Triase & Verifier",
                f"mode={case.agent_mode or '-'} (diminta: {case.agent_requested_mode or case.agent_mode or '-'})",
            )
        )
    story.append(_hairline_table(("Komponen", "Versi / Konfigurasi Aktif"), tool_rows, (54, 120)))
    story.append(Spacer(1, 12))
    return story


# ---------------------------------------------------------------------------
# Bagian 4: Attack Lifecycle, Flat Editorial Timeline Chart & MITRE ATT&CK Matrix
# ---------------------------------------------------------------------------
def _timeline_chart(alerts: list) -> Drawing | None:
    """Grafik vektor datar bergaya editorial memetakan rentang alert sepanjang sumbu UTC."""
    if not alerts:
        return None
    w = float(WIDTH)
    lanes_order = list(dict.fromkeys(a["label"] for a in alerts))[:6]
    row_h = 18.0
    pad_top, pad_bot = 18.0, 22.0
    label_w = 118.0
    chart_w = w - label_w - 10.0
    h = pad_top + len(lanes_order) * row_h + pad_bot

    d = Drawing(w, h)
    # Garis atas & bawah tipis (tanpa kotak berat sekeliling)
    d.add(Line(0, h - 1, w, h - 1, strokeColor=RULE, strokeWidth=0.4))
    d.add(Line(0, 1, w, 1, strokeColor=RULE, strokeWidth=0.4))

    # Judul mikro kiri atas & legenda datar kanan atas
    d.add(String(0, h - 11.5, "DISTRIBUSI KRONOLOGIS ALERT (UTC)", fontName=FONT_SEMI, fontSize=6.8, fillColor=SUBTLE_INK))
    leg_x = w - 164.0
    for sev in SEVERITIES:
        _, acc, _ = SEVERITY_COLORS[sev]
        d.add(Circle(leg_x, h - 9.0, 2.8, fillColor=acc, strokeColor=None))
        d.add(String(leg_x + 5, h - 11.3, sev.upper(), fontName=FONT_REG, fontSize=6.2, fillColor=MUTED_INK))
        leg_x += 41.0

    t_min = min(a["start"] for a in alerts).timestamp()
    t_max = max(a["end"] for a in alerts).timestamp()
    span = max(t_max - t_min, 1.0)

    axis_y = pad_bot - 4.0
    d.add(Line(label_w, axis_y, label_w + chart_w, axis_y, strokeColor=RULE_MED, strokeWidth=0.6))
    for i in range(4):
        frac = i / 3.0
        x = label_w + frac * chart_w
        d.add(Line(x, axis_y, x, h - pad_top, strokeColor=RULE_LIGHT, strokeWidth=0.4))
        ts_val = dt.datetime.fromtimestamp(t_min + frac * span, tz=dt.timezone.utc)
        anchor = "start" if i == 0 else ("end" if i == 3 else "middle")
        d.add(
            String(
                x,
                6.0,
                ts_val.strftime("%H:%M:%S UTC"),
                fontName=FONT_MONO,
                fontSize=6.4,
                fillColor=MUTED_INK,
                textAnchor=anchor,
            )
        )

    lane_y = {}
    for idx, lbl in enumerate(lanes_order):
        y = h - pad_top - (idx + 0.5) * row_h
        lane_y[lbl] = y
        short_lbl = lbl[:24] + ("..." if len(lbl) > 24 else "")
        d.add(String(0, y - 2.5, short_lbl, fontName=FONT_MED, fontSize=7.3, fillColor=INK_STRONG))
        d.add(Line(label_w, y, label_w + chart_w, y, strokeColor=RULE_LIGHT, strokeWidth=0.45))

    for a in alerts:
        y = lane_y.get(a["label"])
        if y is None:
            continue
        _, acc, _ = SEVERITY_COLORS.get(a["severity"], (LOW_FG, LOW_ACCENT, LOW_BG))
        x1 = label_w + ((a["start"].timestamp() - t_min) / span) * chart_w
        x2 = label_w + ((a["end"].timestamp() - t_min) / span) * chart_w
        if x2 - x1 > 4:
            d.add(Rect(x1, y - 3.2, max(x2 - x1, 4), 6.4, fillColor=acc, strokeColor=None, rx=1.5, ry=1.5))
        else:
            d.add(Circle(x1, y, 3.6, fillColor=acc, strokeColor=WHITE, strokeWidth=0.5))
    return d


def _sec_attack_lifecycle(case, kicker: str) -> list:
    story = [
        _section_header(
            kicker,
            "Siklus Serangan, Linimasa Insiden & Matriks MITRE ATT&CK",
            "Rekonstruksi kronologis kejadian dan pemetaan bukti terhadap kerangka MITRE ATT&CK.",
        ),
        Spacer(1, 7),
    ]
    if not case.alerts:
        story.append(
            Paragraph(
                "Tidak ada tahapan serangan atau teknik MITRE ATT&CK yang teramati melewati ambang detektor pada kasus ini.",
                BODY,
            )
        )
        story.append(Spacer(1, 12))
        return story

    chart = _timeline_chart(case.alerts)
    if chart is not None:
        story.extend([chart, Spacer(1, 8)])

    rows = []
    for a in case.alerts:
        fg, _, _ = SEVERITY_COLORS.get(a["severity"], (LOW_FG, LOW_ACCENT, LOW_BG))
        time_cell = Paragraph(
            f"{safe(fmt_utc(a['start']))} UTC<br/><font color='#475569' size='7.2'>({safe(fmt_wib(a['start']))} WIB)</font>",
            SMALL,
        )
        sev_cell = Paragraph(
            f"<b>{a['severity'].upper()}</b>",
            ParagraphStyle("tl_sev", SMALL, fontName=FONT_BOLD, fontSize=7.4, textColor=fg),
        )
        rows.append(
            (
                time_cell,
                a["alert_id"],
                a["label"] + (f" [{', '.join(map(str, a['attack'][:3]))}]" if a["attack"] else ""),
                sev_cell,
                f"{a['src']} -> {a['dst']}",
                f"{len(a['frames'])} pkt",
            )
        )
    story.append(
        _hairline_table(
            ("Mulai (UTC / WIB)", "ID", "Temuan & ATT&CK", "Tingkat", "Sumber -> Tujuan", "Frame"),
            rows,
            (36, 16, 44, 16, 46, 16),
            mono_cols={1},
        )
    )

    # Matriks MITRE ATT&CK
    tech_map: dict[str, list[str]] = {}
    for a in case.alerts:
        for tid in a["attack"]:
            tstr = str(tid).strip()
            if not tstr:
                continue
            tech_map.setdefault(tstr, [])
            if a["alert_id"] not in tech_map[tstr]:
                tech_map[tstr].append(a["alert_id"])

    story.append(Spacer(1, 5))
    story.append(Paragraph(safe("Matriks Taktik & Teknik MITRE ATT&CK"), H2))
    if tech_map:
        m_rows = []
        for tid in sorted(tech_map):
            tactic, tname = ATTACK_CATALOG.get(tid, ("Observasi Forensik", "Teknik Terkait Detektor"))
            aids = tech_map[tid]
            m_rows.append((tactic, tid, tname, str(len(aids)), ", ".join(aids[:10])))
        story.append(
            _hairline_table(
                ("Taktik ATT&CK", "ID Teknik", "Nama Teknik", "Jumlah", "Alert Terkait"),
                m_rows,
                (36, 22, 66, 14, 36),
                mono_cols={1, 4},
            )
        )
    else:
        story.append(
            Paragraph(
                "Alert yang muncul bersifat anomali protokol/TLS tanpa pemetaan ID teknik ATT&CK eksplisit.",
                MUTED,
            )
        )
    story.append(Spacer(1, 12))
    return story


# ---------------------------------------------------------------------------
# Bagian 5: Network Traffic & Protocol Breakdown (SANS FOR572)
# ---------------------------------------------------------------------------
def _protocol_bar_chart(items: list[tuple[str, int]], title: str) -> Drawing | None:
    """Grafik batang horizontal datar editorial untuk distribusi log/protokol Zeek."""
    clean = [(str(k), int(v)) for k, v in items if int(v) > 0][:6]
    if not clean:
        return None
    w = float(WIDTH)
    row_h = 15.0
    pad_top, pad_bot = 16.0, 8.0
    label_w = 78.0
    val_w = 46.0
    bar_max_w = w - label_w - val_w - 10.0
    h = pad_top + len(clean) * row_h + pad_bot
    max_val = max(v for _, v in clean) or 1

    d = Drawing(w, h)
    d.add(String(0, h - 10.5, title.upper(), fontName=FONT_SEMI, fontSize=6.8, fillColor=SUBTLE_INK))
    d.add(Line(0, h - 13.5, w, h - 13.5, strokeColor=RULE_LIGHT, strokeWidth=0.4))

    for idx, (label, val) in enumerate(clean):
        y = h - pad_top - (idx + 0.5) * row_h
        d.add(String(0, y - 2.5, label[:16], fontName=FONT_MED, fontSize=7.4, fillColor=INK_STRONG))
        d.add(Rect(label_w, y - 4.0, bar_max_w, 8.0, fillColor=HEADER_BG, strokeColor=None, rx=1.5, ry=1.5))
        bw = max(3.0, (val / max_val) * bar_max_w)
        d.add(Rect(label_w, y - 4.0, bw, 8.0, fillColor=ACCENT, strokeColor=None, rx=1.5, ry=1.5))
        d.add(
            String(
                w,
                y - 2.5,
                f"{val:,}",
                fontName=FONT_MONO,
                fontSize=7.2,
                fillColor=MUTED_INK,
                textAnchor="end",
            )
        )
    return d


def _sec_network_breakdown(case, kicker: str) -> list:
    story = [
        _section_header(
            kicker,
            "Profil Lalu Lintas Jaringan & Distribusi Protokol",
            "Ringkasan makro aliran Zeek, pembicara internal/eksternal utama, dan observasi HTTP/DNS/TLS (SANS FOR572).",
        ),
        Spacer(1, 7),
    ]
    ts = case.traffic_stats or {}
    if not ts.get("has_zeek"):
        story.append(
            Paragraph(
                "Direktori log Zeek (zeek/*.log) tidak disertakan pada paket artefak minimal ini. "
                "Ringkasan lalu lintas merujuk pada manifest.json dan daftar alert Modul 4.",
                MUTED,
            )
        )
        story.append(Spacer(1, 12))
        return story

    log_counts = ts.get("log_counts") or {}
    dns_s = ts.get("dns_summary") or {}
    http_s = ts.get("http_summary") or {}
    ssl_s = ts.get("ssl_summary") or {}
    summary_line = (
        f"Total sesi Zeek conn.log: {log_counts.get('conn', 0)} aliran "
        f"(keluar {_fmt_bytes(ts.get('total_orig_bytes', 0))}, masuk {_fmt_bytes(ts.get('total_resp_bytes', 0))}) | "
        f"DNS: {dns_s.get('total_queries', 0)} kueri ({dns_s.get('unique_domains', 0)} domain unik) | "
        f"HTTP: {http_s.get('total_requests', 0)} permintaan | "
        f"TLS/SSL: {ssl_s.get('total_handshakes', 0)} handshake "
        f"({ssl_s.get('missing_sni_count', 0)} tanpa SNI)."
    )
    story.append(Paragraph(safe(summary_line), BODY))
    story.append(Spacer(1, 6))

    svc_items = ts.get("service_counts") or [(k.upper(), v) for k, v in log_counts.items()]
    bar = _protocol_bar_chart(svc_items, "Distribusi Layanan / Protokol Teramati (Jumlah Sesi)")
    if bar is not None:
        story.extend([bar, Spacer(1, 8)])

    top_int = ts.get("top_internal") or []
    if top_int:
        story.append(Paragraph(safe("Top Host Internal (Volume & Jumlah Aliran)"), H2))
        i_rows = [
            (r["ip"], str(r["flows"]), _fmt_bytes(r["bytes_out"]), _fmt_bytes(r["bytes_in"]))
            for r in top_int
        ]
        story.append(_hairline_table(("IP Internal", "Aliran", "Volume Keluar", "Volume Masuk"), i_rows, (54, 24, 48, 48), mono_cols={0}))
        story.append(Spacer(1, 6))

    top_ext = ts.get("top_external") or []
    if top_ext:
        story.append(Paragraph(safe("Top Tujuan Eksternal (IP Ter-defang & Domain/SNI Terkait)"), H2))
        e_rows = [
            (
                defang_ip(r["ip"]),
                str(r["flows"]),
                _fmt_bytes(r["bytes_out"]),
                _fmt_bytes(r["bytes_in"]),
                ", ".join(d.replace(".", "[.]") for d in (r.get("domains") or [])) or "-",
            )
            for r in top_ext
        ]
        story.append(
            _hairline_table(
                ("IP Eksternal (Defanged)", "Aliran", "Keluar", "Masuk", "Domain / SNI"),
                e_rows,
                (44, 16, 26, 26, 62),
                mono_cols={0, 4},
            )
        )
    story.append(Spacer(1, 12))
    return story


# ---------------------------------------------------------------------------
# Bagian 6: Compromised Host, Asset Inventory & Quarantined HTTP Objects
# ---------------------------------------------------------------------------
def _sec_hosts_and_objects(case, kicker: str) -> list:
    story = [
        _section_header(
            kicker,
            "Inventaris Host Terdampak & Artefak HTTP Terkarantina",
            "Pemetaan aset internal (hosts.json) beserta status kompromi dan berkas HTTP yang dinetralkan.",
        ),
        Spacer(1, 7),
    ]
    affected = [h for h in case.hosts if h["affected"]]
    display_hosts = affected if affected else case.hosts[:12]

    if not display_hosts:
        story.append(Paragraph("Tidak ada host yang tercatat pada hosts.json untuk kasus ini.", BODY))
    else:
        rows = []
        for h in display_hosts:
            status = "Confirmed / Terdampak" if h["affected"] else "Teramati (Bersih)"
            rows.append(
                (
                    h["ip"],
                    h["hostname"] or "-",
                    h["mac"] or "-",
                    status,
                    str(h["alerts"]),
                    _some(h["user_agents"], "; "),
                )
            )
        story.append(
            _hairline_table(
                ("IP", "Nama Host", "MAC", "Status Aset", "Alert", "User-Agent"),
                rows,
                (25, 34, 31, 24, 12, 48),
                mono_cols={0, 2},
            )
        )
        story.extend(
            [
                Spacer(1, 3),
                Paragraph(
                    f"Ringkasan: {len(affected)} host jaringan lokal muncul pada alert dari total {len(case.hosts)} host teramati.",
                    TINY,
                ),
            ]
        )

    if case.http_objects:
        story.append(Paragraph(safe("Objek HTTP Terkarantina (Ekstensi Netral .bin.quarantine)"), H2))
        obj_rows = [
            (
                obj.get("filename") or obj.get("quarantine_file"),
                obj.get("mime_type"),
                _fmt_bytes(obj.get("size_bytes")),
                "Ya" if obj.get("decrypted_tls") else "Tidak",
                obj.get("zeek_uid") or obj.get("uid"),
                str(obj.get("sha256") or "")[:24] + ("..." if len(str(obj.get("sha256") or "")) > 24 else ""),
            )
            for obj in case.http_objects[:MAX_OBJECTS]
        ]
        story.append(
            _hairline_table(
                ("Berkas", "MIME", "Ukuran", "TLS", "Zeek UID", "SHA-256 (Prefix)"),
                obj_rows,
                (38, 32, 18, 12, 32, 42),
                mono_cols={4, 5},
            )
        )
    story.append(Spacer(1, 12))
    return story


# ---------------------------------------------------------------------------
# Bagian 7: Detailed Technical Findings + Packet Proof + Wireshark/tshark Filters
# ---------------------------------------------------------------------------
def _sec_technical_findings(case, kicker: str) -> list:
    header = _section_header(
        kicker,
        "Rincian Temuan Teknis, Packet Proof & Filter Reproduksi",
        "Setiap temuan detektor Modul 4 dilengkapi bukti paket deterministik, filter Wireshark, dan perintah tshark.",
    )
    if not case.alerts:
        return [KeepTogether([header, Spacer(1, 7), Paragraph("Tidak ada temuan detektor Modul 4.", BODY)]), Spacer(1, 12)]

    pcap_name = str(case.manifest.get("file") or "evidence.pcap")
    story: list = []
    for idx, a in enumerate(case.alerts):
        fg, acc, bg = SEVERITY_COLORS.get(a["severity"], (LOW_FG, LOW_ACCENT, LOW_BG))
        score_str = "" if a["score"] is None else f" | Skor {a['score']}"
        attack_str = f" | MITRE ATT&CK: {', '.join(map(str, a['attack']))}" if a["attack"] else ""
        pill_style = ParagraphStyle(f"pill_{idx}", TINY, fontName=FONT_BOLD, textColor=fg)

        finding_hdr = Table(
            [
                [
                    Paragraph(safe(f"{a['alert_id']} - {a['label']}", MAX_CELL), H3),
                    Paragraph(safe(f"{a['severity'].upper()}{score_str}", 40), pill_style),
                ],
                [
                    Paragraph(
                        safe(
                            f"Aliran: {a['src']} -> {a['dst']}  |  "
                            f"{fmt_utc(a['start'])} s.d. {fmt_utc(a['end'])} UTC ({fmt_wib(a['start'])} WIB){attack_str}",
                            MAX_CELL,
                        ),
                        MUTED,
                    ),
                    "",
                ],
            ],
            colWidths=[WIDTH - 38 * mm, 38 * mm],
            style=[
                ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
                ("BACKGROUND", (1, 0), (1, 0), bg),
                ("LINEBEFORE", (0, 0), (0, -1), 2.8, acc),
                ("LINEBELOW", (0, -1), (-1, -1), 0.4, RULE),
                ("SPAN", (0, 1), (1, 1)),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ],
            hAlign="LEFT",
        )

        # Jaga format eksak untuk daftar frame sangat panjang (kontrak test_pdf_survives_hostile_and_huge_input)
        frames = f"{a['filter']} ({len(a['frames'])} paket)" if a["filter"] else "tidak ada nomor paket"
        tshark_filter = a["filter"] if (a["filter"] and len(a["filter"]) <= 180) else ""
        if len(a["filter"]) > MAX_TEXT:
            frames = (
                f"{len(a['frames'])} paket, dari nomor {a['frames'][0]} sampai {a['frames'][-1]}. "
                "Filter lengkap ada di timeline.html."
            )
            tshark_filter = f"frame.number >= {a['frames'][0]} && frame.number <= {a['frames'][-1]}"
        elif not tshark_filter and a["frames"]:
            tshark_filter = f"frame.number >= {a['frames'][0]} && frame.number <= {a['frames'][-1]}"
        elif not tshark_filter:
            tshark_filter = f"ip.addr == {host_ip(a['dst'])}"

        tshark_cmd = f'tshark -r "{pcap_name[:80]}" -Y "{tshark_filter}"'

        proof_box = Table(
            [
                [Paragraph(safe(f"Packet Proof (Wireshark): {frames}", MAX_TEXT + 100), MONO)],
                [Paragraph(safe(f"Zeek UID               : {_some(a['zeek_uid'], ', ')}"), MONO)],
                [Paragraph(safe(f"Verifikasi tshark      : {tshark_cmd}", 360), MONO_TIGHT)],
            ],
            colWidths=[WIDTH],
            style=[
                ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
                ("BOX", (0, 0), (-1, -1), 0.45, RULE),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
            ],
            hAlign="LEFT",
        )

        head_block = [header, Spacer(1, 7), finding_hdr, Spacer(1, 4)] if idx == 0 else [finding_hdr, Spacer(1, 4)]
        story.extend(
            [
                KeepTogether(head_block),
                *[Paragraph(f"- {safe(r)}", SMALL) for r in a["reasons"][:MAX_ITEMS]],
                Spacer(1, 4),
                proof_box,
                Spacer(1, 9),
            ]
        )
    return story


# ---------------------------------------------------------------------------
# Bagian 8: Layer 5b AI Triage Audit & Quarantined Claims Transparency
# ---------------------------------------------------------------------------
def _sec_layer5b_audit(case, kicker: str) -> list:
    """Audit transparan Lapisan 5b.

    ATURAN KEAMANAN KERAS: field `claim` milik temuan `verified=False` TIDAK PERNAH dicetak.
    """
    story = [
        _section_header(
            kicker,
            "Audit Triase AI & Transparansi Klaim Dikarantina (Lapisan 5b)",
            "Kebijakan proof-carrying verification: hanya klaim bersitasi paket deterministik yang diterima.",
        ),
        Spacer(1, 7),
    ]

    if case.agent_handoff_error:
        err_box = Table(
            [
                [
                    Paragraph(
                        f"Temuan Lapisan 5b ditahan karena verifikasi integritas/sitasi gagal: "
                        f"{safe(case.agent_handoff_error)}",
                        ParagraphStyle("err5b", SMALL, fontName=FONT_SEMI, textColor=CRIT_FG),
                    )
                ]
            ],
            colWidths=[WIDTH],
            style=[
                ("BACKGROUND", (0, 0), (-1, -1), CRIT_BG),
                ("LINEBEFORE", (0, 0), (0, -1), 3.0, CRIT_ACCENT),
                ("BOX", (0, 0), (-1, -1), 0.4, RULE),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ],
            hAlign="LEFT",
        )
        return story + [err_box, Spacer(1, 12)]

    ok = [f for f in case.agent_findings if f["verified"]]
    rejected_items = [f for f in case.agent_findings if not f["verified"]]

    if case.agent_mode == "local":
        method_label = "Pemilihan sitasi dibantu Ollama lokal (mode=local)."
    elif case.agent_mode == "off":
        method_label = "Triase berbasis aturan luring (mode=off)."
    elif case.agent_mode:
        method_label = f"Mode triase Lapisan 5b: {case.agent_mode}."
    else:
        method_label = "Hasil terverifikasi Lapisan 5b."

    fallback_note = ""
    if case.agent_requested_mode and case.agent_mode and case.agent_requested_mode != case.agent_mode:
        fallback_note = f" Fallback otomatis dari mode={case.agent_requested_mode} ke mode={case.agent_mode}."

    audit_summary_rows = [
        ("Metode & Mode Eksekusi", f"{method_label}{fallback_note}", SMALL),
        (
            "Ringkasan Gerbang Verifikasi",
            f"{len(case.agent_findings)} total klaim dievaluasi  |  "
            f"{len(ok)} LULUS (terverifikasi)  |  {len(rejected_items)} DIKARANTINA / DITOLAK",
            SMALL_SEMI,
        ),
    ]
    if case.agent_trace_sha256:
        audit_summary_rows.append(("SHA-256 Jejak Audit (Trace)", case.agent_trace_sha256, MONO_TIGHT))

    story.append(_kv_hairline_table(audit_summary_rows, label_mm=46.0))
    story.append(Spacer(1, 8))

    if ok:
        story.append(Paragraph(safe("Temuan Terverifikasi (Lulus Citation Verifier)"), H2))
        for f in ok:
            attack = f" [{', '.join(map(str, f['attack']))}]" if f.get("attack") else ""
            header_txt = f"{f['tactic']}{attack}" + (f" | {f['alert_id']}" if f.get("alert_id") else "")
            cites = _some(f["citations"], ", ")

            parts = [
                Paragraph(safe(header_txt, MAX_CELL), H3),
                Spacer(1, 2),
                Paragraph(safe(f["claim"]), BODY),
            ]
            rel = f.get("relation")
            if isinstance(rel, dict):
                if isinstance(rel.get("summary"), str) and rel["summary"].strip():
                    parts.append(Paragraph(f"Korelasi: {safe(rel['summary'])}", SMALL))
                elif f.get("previous_alert_id") and "basis" in rel:
                    parts.append(
                        Paragraph(
                            safe(
                                f"Korelasi: {rel.get('basis', '-')} dengan {f['previous_alert_id']} "
                                f"(selisih {rel.get('elapsed_seconds', 0)} detik)"
                            ),
                            SMALL,
                        )
                    )
            host_ev = f.get("host_evidence")
            if isinstance(host_ev, dict):
                if isinstance(host_ev.get("summary"), str) and host_ev["summary"].strip():
                    parts.append(Paragraph(f"Bukti host: {safe(host_ev['summary'])}", SMALL))
                else:
                    h_items = [
                        f"{k}={v.get('value')} (frame {v.get('frame_number')})"
                        for k, v in host_ev.items()
                        if isinstance(v, dict) and v.get("value") is not None
                    ]
                    if h_items:
                        parts.append(Paragraph(safe(f"Bukti host: {', '.join(h_items)}"), SMALL))
            target_ev = f.get("target_evidence")
            if isinstance(target_ev, dict):
                if isinstance(target_ev.get("summary"), str) and target_ev["summary"].strip():
                    parts.append(Paragraph(f"Target: {safe(target_ev['summary'])}", SMALL))
                else:
                    t_items = [
                        f"{k} ({v})"
                        for k, v in target_ev.items()
                        if isinstance(v, int) and not isinstance(v, bool)
                    ]
                    if t_items:
                        parts.append(Paragraph(safe(f"Indikator target data: {', '.join(t_items)}"), SMALL))
            parts.append(Paragraph(safe(f"Sitasi terverifikasi: {cites}"), MONO_TIGHT))
            if f.get("filter"):
                parts.append(Paragraph(safe(f"Filter Wireshark: {f['filter']}"), MONO_TIGHT))

            card = Table(
                [[parts]],
                colWidths=[WIDTH],
                style=[
                    ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
                    ("LINEBEFORE", (0, 0), (0, -1), 2.5, PASS_ACCENT),
                    ("BOX", (0, 0), (-1, -1), 0.4, RULE),
                    ("LEFTPADDING", (0, 0), (-1, -1), 8),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ],
                hAlign="LEFT",
            )
            story.extend([KeepTogether([card]), Spacer(1, 6)])
    else:
        story.append(
            Paragraph(
                "Tidak ada klaim Lapisan 5b yang lolos verifikasi sitasi penuh; seluruh klaim yang gagal "
                "ditahan pada tabel karantina di bawah ini.",
                MUTED,
            )
        )
        story.append(Spacer(1, 6))

    if rejected_items:
        story.append(Paragraph(safe("Tabel Audit Klaim Dikarantina (Ditolak Verifier)"), H2))
        story.append(
            Paragraph(
                "Klaim berikut ditolak oleh Citation Verifier deterministik karena sitasi tidak konsisten dengan "
                "alerts.json, zeek/*.log, atau packets.sqlite. Teks klaim tak terverifikasi tidak ditampilkan.",
                ParagraphStyle("quar_intro", TINY, spaceAfter=4, keepWithNext=1),
            )
        )

        rej_rows = []
        for idx, item in enumerate(rejected_items[:MAX_ITEMS], 1):
            aid = item.get("alert_id") or f"Kandidat #{idx}"
            uid_str = item.get("zeek_uid") or "-"
            frame_val = item.get("frame_number")
            ref_str = f"UID {uid_str} | frame {frame_val}" if frame_val else f"UID {uid_str}"
            reason_txt = item.get("reason") or "Sitasi tidak konsisten dengan bukti sumber."
            status_cell = Paragraph(
                "<b>DITOLAK / KARANTINA</b>",
                ParagraphStyle("rej_st", TINY, fontName=FONT_BOLD, textColor=CRIT_FG),
            )
            rej_rows.append((aid, ref_str, status_cell, Paragraph(safe(reason_txt, 900), SMALL)))

        story.append(
            _hairline_table(
                ("Alert / Kandidat", "Zeek UID & Frame", "Status", "Alasan Penolakan Verifier (Fakta Bukti)"),
                rej_rows,
                (26, 36, 26, 86),
                mono_cols={0, 1},
            )
        )

    story.append(Spacer(1, 12))
    return story


# ---------------------------------------------------------------------------
# Bagian 9: Actionable Containment, Eradication, Remediation & Detection Engineering
# ---------------------------------------------------------------------------
def _sec_remediation_playbook(case, kicker: str) -> list:
    story = [
        _section_header(
            kicker,
            "Rekomendasi Kontainmen, Remediasi & Detection Engineering",
            "Rencana aksi operasional tiga horizon yang diturunkan langsung dari temuan kasus beserta aturan deteksi.",
        ),
        Spacer(1, 7),
    ]

    types = {a["type"] for a in case.alerts}
    short_term: list[str] = []
    medium_term: list[str] = []
    long_term: list[str] = [
        "Terapkan arsitektur Zero Trust dengan MFA tahan phishing (FIDO2/WebAuthn) untuk seluruh akun administratif.",
        "Pertahankan retensi log Zeek terpusat dan rolling PCAP buffer pada segmen kritis disertai uji tabletop berkala.",
    ]

    if "http_c2" in types or "c2_beacon" in types:
        short_term.append(
            "Isolasi host internal terdampak dari jaringan produksi, blokir IP/domain C2 ter-defang pada firewall/proxy/DNS sinkhole, dan audit proses aktif (PowerShell/LOLBin)."
        )
        medium_term.append(
            "Aktifkan PowerShell Script Block Logging (Event ID 4104), Constrained Language Mode, serta blokir akses HTTP langsung ke IP mentah eksternal melalui web proxy."
        )
    if "executable_download" in types:
        short_term.append(
            "Lakukan pemindaian EDR/forensik disk pada host pengunduh untuk memastikan biner/berkas terkarantina belum dieksekusi atau menanam persistensi."
        )
        medium_term.append(
            "Terapkan kebijakan allowlisting aplikasi (WDAC/AppLocker) dan inspeksi MIME/magic-bytes pada gateway web."
        )
    if "dns_tunneling" in types:
        short_term.append(
            "Sinkhole domain induk terindikasi tunneling, cabut izin resolusi DNS langsung keluar (UDP/TCP 53) kecuali dari resolver internal."
        )
        medium_term.append(
            "Aktifkan DNS Response Policy Zones (RPZ) serta pembatasan laju kueri TXT/NULL dan entropi subdomain di resolver."
        )
    if "data_exfiltration" in types:
        short_term.append(
            "Blokir sesi keluar menuju endpoint tujuan eksfiltrasi, rotasi kredensial/API key terkait, dan nilai klasifikasi data yang berpotensi keluar."
        )
        medium_term.append(
            "Pasang kontrol Data Loss Prevention (DLP) serta peringatan anomali rasio volume unggah/unduh per host."
        )
    if "tls_anomaly" in types:
        short_term.append(
            "Verifikasi kepemilikan sertifikat self-signed/kedaluwarsa atau koneksi TLS tanpa SNI terhadap inventaris layanan sah."
        )
        medium_term.append(
            "Standarisasi manajemen PKI/rotasi sertifikat otomatis dan aktifkan pemantauan fingerprint JA4 secara kontinu."
        )

    if not short_term:
        short_term.append(
            "Tidak diperlukan tindakan isolasi darurat; arsipkan berkas bukti dan custody.jsonl sebagai baseline audit kepatuhan."
        )
    if not medium_term:
        medium_term.append(
            "Tinjau berkala ambang rules/detectors.json dan perluas daftar watchlist JA4 untuk ancaman baru."
        )

    pb_rows = [
        (
            Paragraph("<b>Short-Term</b><br/><font color='#475569' size='7.3'>0 - 72 Jam</font>", SMALL),
            Paragraph(safe(" ".join(short_term), 1100), SMALL),
        ),
        (
            Paragraph("<b>Medium-Term</b><br/><font color='#475569' size='7.3'>1 - 4 Minggu</font>", SMALL),
            Paragraph(safe(" ".join(medium_term), 1100), SMALL),
        ),
        (
            Paragraph("<b>Long-Term</b><br/><font color='#475569' size='7.3'>1 - 6 Bulan</font>", SMALL),
            Paragraph(safe(" ".join(long_term), 1100), SMALL),
        ),
    ]
    story.append(_hairline_table(("Horizon Prioritas", "Tindakan Operasional & Penguatan Kontrol"), pb_rows, (36, 138)))
    story.append(Spacer(1, 4))

    # Detection Engineering Block (Suricata / Wireshark signature berbasis kasus nyata)
    story.append(Paragraph(safe("Detection Engineering (Aturan Deteksi Siap Terapkan)"), H2))
    rules_lines = _build_detection_rules(case)
    rule_box = Table(
        [[Paragraph(safe(line, 320), MONO_TIGHT)] for line in rules_lines],
        colWidths=[WIDTH],
        style=[
            ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
            ("BOX", (0, 0), (-1, -1), 0.45, RULE),
            ("LINEBEFORE", (0, 0), (0, -1), 2.5, ACCENT),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ],
        hAlign="LEFT",
    )
    story.append(rule_box)
    story.append(Spacer(1, 12))
    return story


def _build_detection_rules(case) -> list[str]:
    """Turunkan aturan deteksi Suricata/Wireshark konkret dari temuan aktual kasus."""
    lines: list[str] = []
    sid = 9300001
    for a in case.alerts[:4]:
        dst_ip = host_ip(a["dst"])
        aid = str(a["alert_id"])[:24]
        atype = str(a["type"])[:32]
        if atype == "http_c2":
            lines.append(
                f'alert http any any -> {dst_ip} any (msg:"NFP {aid} HTTP C2/Staging ke {dst_ip}"; '
                f'flow:established,to_server; classtype:trojan-activity; sid:{sid}; rev:1;)'
            )
        elif atype == "dns_tunneling":
            lines.append(
                f'alert dns any any -> any 53 (msg:"NFP {aid} Dugaan DNS Tunneling"; '
                f'dns.query; bsize:>40; classtype:bad-unknown; sid:{sid}; rev:1;)'
            )
        elif atype == "c2_beacon":
            lines.append(
                f'alert tcp any any -> {dst_ip} any (msg:"NFP {aid} C2 Beacon ke {dst_ip}"; '
                f'flow:to_server; threshold:type threshold, track by_src, count 8, seconds 600; sid:{sid}; rev:1;)'
            )
        elif atype == "data_exfiltration":
            lines.append(
                f'alert tcp any any -> {dst_ip} any (msg:"NFP {aid} Potensi Eksfiltrasi ke {dst_ip}"; '
                f'flow:established,to_server; stream_size:client,>,1048576; sid:{sid}; rev:1;)'
            )
        elif atype == "executable_download":
            lines.append(
                f'alert http {dst_ip} any -> any any (msg:"NFP {aid} Unduhan Biner Eksekusi"; '
                f'flow:established,to_client; file.magic; content:"PE32"; sid:{sid}; rev:1;)'
            )
        else:
            lines.append(
                f'alert tls any any -> {dst_ip} any (msg:"NFP {aid} Anomali TLS ke {dst_ip}"; '
                f'flow:established; classtype:misc-activity; sid:{sid}; rev:1;)'
            )
        sid += 1
    if not lines:
        lines.append(
            "# Baseline pemantauan: tidak ada IOC aktif dari kasus ini. Pertahankan pemindaian rules/detectors.json dan rules/ja4_watchlist.json."
        )
    return lines


# ---------------------------------------------------------------------------
# Bagian 10: Appendix A - Defanged IOCs & STIX 2.1 Reference
# ---------------------------------------------------------------------------
def _sec_appendix_ioc(case, kicker: str) -> list:
    story = [
        _section_header(
            kicker,
            "Lampiran A: Indicators of Compromise (IOC) Ter-defang & Referensi STIX 2.1",
            "Seluruh IOC jaringan ditulis dalam format defanged ([.], hxxp://) untuk mencegah aktivasi tak sengaja.",
        ),
        Spacer(1, 7),
    ]

    if case.azure_meta and case.azure_meta.get("has_stix"):
        am = case.azure_meta
        stix_info = (
            f"Bundel Proof-Carrying STIX 2.1 tersedia: {am.get('stix_file')} "
            f"(ID: {am.get('stix_bundle_id') or '-'}, {am.get('stix_object_count', 0)} objek"
            + (", dilengkapi token timestamp RFC 3161 .tsr)." if am.get("has_tsr") else ").")
        )
        story.extend([Paragraph(safe(stix_info), SMALL_SEMI), Spacer(1, 6)])

    iocs = (case.defanged_iocs or [])[:MAX_IOCS]
    if not iocs:
        story.append(
            Paragraph(
                "Tidak ada indikator eksternal (IOC) yang perlu di-defang pada kasus ini.",
                MUTED,
            )
        )
        story.append(Spacer(1, 12))
        return story

    rows = [
        (
            i["category"],
            i["type"],
            i["value"],
            i["context"],
            ", ".join(i["finding_ids"][:6]) or "-",
        )
        for i in iocs
    ]
    story.append(
        _hairline_table(
            ("Kategori", "Tipe", "Indikator (Defanged)", "Konteks Observasi", "Alert"),
            rows,
            (22, 16, 68, 46, 22),
            mono_cols={2, 4},
        )
    )
    story.append(Spacer(1, 12))
    return story


# ---------------------------------------------------------------------------
# Bagian 11: Appendix B - RFC 3227 Chain of Custody Ledger & Verification Proof
# ---------------------------------------------------------------------------
def _sec_appendix_custody(case, kicker: str) -> list:
    r = case.integrity
    story = [
        _section_header(
            kicker,
            "Lampiran B: Rantai Penguasaan Bukti (Chain of Custody RFC 3227)",
            "Catatan kronologis tidak terputus dari intake bukti, ekstraksi, deteksi, hingga penutupan kasus.",
        ),
        Spacer(1, 7),
    ]

    if not case.custody:
        story.append(Paragraph("custody.jsonl tidak ditemukan atau kosong pada direktori kasus ini.", MUTED))
        story.append(Spacer(1, 10))
        return story

    rows = [
        (
            str(e.get("seq") or idx),
            str(e.get("ts_utc", "-")).replace("T", " ").rstrip("Z"),
            e.get("action"),
            e.get("module") or e.get("tool") or "-",
            e.get("path") or e.get("detail") or "-",
            (e.get("sha256") or "")[:18] + ("..." if e.get("sha256") else "-"),
        )
        for idx, e in enumerate(case.custody[:MAX_CUSTODY], 1)
    ]
    story.append(
        _hairline_table(
            ("No", "Waktu UTC", "Aksi", "Modul / Alat", "Berkas / Detail", "SHA-256"),
            rows,
            (10, 32, 32, 24, 48, 28),
            mono_cols={0, 1, 5},
        )
    )
    if len(case.custody) > MAX_CUSTODY:
        story.extend(
            [
                Spacer(1, 4),
                Paragraph(
                    f"Menampilkan {MAX_CUSTODY} dari {len(case.custody)} entri. Catatan lengkap tersimpan di custody.jsonl.",
                    TINY,
                ),
            ]
        )

    story.append(Spacer(1, 8))
    proof_lines = [
        f"Status Verifikasi Akhir : {r.status} ({r.entries} entri | {r.files_checked} berkas diverifikasi)",
        f"Hash Akhir Log (Head)   : {r.head or '-'}",
        f'Perintah Re-Verifikasi  : python -m nfp verify --case "{case.name[:60]}"'
        + (f" --head {r.head}" if r.head else ""),
    ]
    proof_box = Table(
        [[Paragraph(safe(ln, 320), MONO_TIGHT)] for ln in proof_lines],
        colWidths=[WIDTH],
        style=[
            ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
            ("BOX", (0, 0), (-1, -1), 0.45, RULE),
            ("LINEBEFORE", (0, 0), (0, -1), 2.5, PASS_ACCENT if not r.problems else CRIT_ACCENT),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ],
        hAlign="LEFT",
    )
    story.append(proof_box)
    return story
