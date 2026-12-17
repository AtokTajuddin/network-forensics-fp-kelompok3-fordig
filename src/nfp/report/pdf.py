"""Bangun report.pdf: laporan forensik jaringan korporat (standar NIST SP 800-86 & RFC 3227)."""
from __future__ import annotations

import datetime as dt
import os
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape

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
    TableStyle,
)

from nfp.report.data import SEVERITIES, fmt_utc, fmt_wib

MARGIN_X = 16 * mm
MARGIN_TOP = 20 * mm
MARGIN_BOTTOM = 18 * mm
WIDTH = A4[0] - 2 * MARGIN_X

# Palet korporat DFIR (WCAG AA compliant)
NAVY = colors.HexColor("#0F2942")
COBALT = colors.HexColor("#1D4ED8")
INK = colors.HexColor("#0F172A")
SLATE = colors.HexColor("#475569")
MUTED_INK = colors.HexColor("#64748B")
SURFACE = colors.HexColor("#F1F5F9")
ZEBRA = colors.HexColor("#F8FAFC")
BORDER = colors.HexColor("#CBD5E1")
WHITE = colors.white

PASS_FG = colors.HexColor("#15803D")
PASS_BG = colors.HexColor("#DCFCE7")
FAIL_FG = colors.HexColor("#B91C1C")
FAIL_BG = colors.HexColor("#FEE2E2")
MED_FG = colors.HexColor("#B45309")
MED_BG = colors.HexColor("#FEF3C7")
LOW_FG = colors.HexColor("#1D4ED8")
LOW_BG = colors.HexColor("#DBEAFE")

SEVERITY_COLORS = {
    "critical": (FAIL_FG, FAIL_BG),
    "high": (FAIL_FG, FAIL_BG),
    "medium": (MED_FG, MED_BG),
    "low": (LOW_FG, LOW_BG),
}

# Batas isi. Data lengkap selalu ada di alerts.json, hosts.json, dan custody.jsonl.
MAX_CELL = 250       # karakter per sel tabel agar baris tidak melebihi satu halaman
MAX_TEXT = 1500      # karakter per paragraf
MAX_ITEMS = 20       # uid, User-Agent, dan alasan per temuan atau host
MAX_CUSTODY = 300    # entri custody di lampiran
MAX_OBJECTS = 40     # objek HTTP terkarantina di tabel aset


def _discover_fonts() -> tuple[str, str, str, str]:
    """Daftarkan font lokal Poppins + Consolas bila tersedia; fallback aman ke Helvetica/Courier."""
    candidates = [
        Path.home() / "AppData" / "Local" / "Microsoft" / "Windows" / "Fonts",
        Path("C:/Windows/Fonts"),
        Path("/usr/share/fonts/truetype/poppins"),
        Path("/usr/share/fonts/truetype/dejavu"),
    ]

    def find_ttf(name: str) -> Path | None:
        for base in candidates:
            p = base / name
            if p.is_file():
                return p
        return None

    sans_reg, sans_bold, sans_med, mono = "Helvetica", "Helvetica-Bold", "Helvetica-Bold", "Courier"
    p_reg = find_ttf("Poppins-Regular.ttf")
    p_bold = find_ttf("Poppins-Bold.ttf")
    p_semi = find_ttf("Poppins-SemiBold.ttf") or p_bold
    p_ital = find_ttf("Poppins-Italic.ttf")
    if p_reg and p_bold:
        try:
            registered = set(pdfmetrics.getRegisteredFontNames())
            if "NFP-Poppins" not in registered:
                pdfmetrics.registerFont(TTFont("NFP-Poppins", str(p_reg)))
                pdfmetrics.registerFont(TTFont("NFP-Poppins-Bold", str(p_bold)))
                pdfmetrics.registerFont(TTFont("NFP-Poppins-SemiBold", str(p_semi)))
                if p_ital:
                    pdfmetrics.registerFont(TTFont("NFP-Poppins-Italic", str(p_ital)))
                pdfmetrics.registerFontFamily(
                    "NFP-Poppins",
                    normal="NFP-Poppins",
                    bold="NFP-Poppins-Bold",
                    italic="NFP-Poppins-Italic" if p_ital else "NFP-Poppins",
                    boldItalic="NFP-Poppins-Bold",
                )
            sans_reg = "NFP-Poppins"
            sans_bold = "NFP-Poppins-Bold"
            sans_med = "NFP-Poppins-SemiBold"
        except Exception:
            sans_reg, sans_bold, sans_med = "Helvetica", "Helvetica-Bold", "Helvetica-Bold"

    c_reg = find_ttf("consola.ttf")
    if c_reg:
        try:
            if "NFP-Consolas" not in set(pdfmetrics.getRegisteredFontNames()):
                pdfmetrics.registerFont(TTFont("NFP-Consolas", str(c_reg)))
            mono = "NFP-Consolas"
        except Exception:
            mono = "Courier"

    return sans_reg, sans_bold, sans_med, mono


FONT_REG, FONT_BOLD, FONT_SEMI, FONT_MONO = _discover_fonts()

BODY = ParagraphStyle("body", fontName=FONT_REG, fontSize=9.5, leading=13.5, textColor=INK, splitLongWords=1)
SMALL = ParagraphStyle("small", BODY, fontSize=8.3, leading=11.5)
MUTED = ParagraphStyle("muted", SMALL, textColor=SLATE)
TINY = ParagraphStyle("tiny", BODY, fontSize=7.5, leading=10, textColor=SLATE)
MONO = ParagraphStyle("mono", SMALL, fontName=FONT_MONO, fontSize=7.6, leading=10.5, textColor=INK)
MONO_TIGHT = ParagraphStyle("mono_tight", MONO, fontSize=7.2, leading=9.5)
HEAD_DARK = ParagraphStyle("head_dark", SMALL, fontName=FONT_SEMI, textColor=WHITE)
HEAD_SUB = ParagraphStyle("head_sub", SMALL, fontName=FONT_SEMI, textColor=NAVY)
COVER_KICKER = ParagraphStyle("kicker", BODY, fontName=FONT_SEMI, fontSize=7.5, leading=10, textColor=colors.HexColor("#93C5FD"))
COVER_TITLE = ParagraphStyle("cover_title", BODY, fontName=FONT_BOLD, fontSize=18, leading=22, textColor=WHITE)
COVER_SUB = ParagraphStyle("cover_sub", BODY, fontName=FONT_REG, fontSize=8.8, leading=12, textColor=colors.HexColor("#CBD5E1"))
KPI_LABEL = ParagraphStyle("kpi_label", TINY, fontName=FONT_SEMI, fontSize=7.2, textColor=SLATE)
KPI_VAL = ParagraphStyle("kpi_val", BODY, fontName=FONT_BOLD, fontSize=13, leading=16, textColor=NAVY)
KPI_SUB = ParagraphStyle("kpi_sub", TINY, fontSize=7.2, leading=9.5, textColor=MUTED_INK)
H2 = ParagraphStyle("h2", BODY, fontName=FONT_BOLD, fontSize=11.5, leading=15, textColor=WHITE)
H3 = ParagraphStyle("h3", BODY, fontName=FONT_SEMI, fontSize=10, leading=13.5, textColor=NAVY, spaceBefore=6, keepWithNext=1)


def _find_its_logo() -> Path | None:
    """Cari berkas logo resmi ITS secara relatif terhadap repo atau CWD."""
    candidates = [
        Path(__file__).resolve().parents[3] / "docs" / "assets" / "logo-its.png",
        Path.cwd() / "docs" / "assets" / "logo-its.png",
    ]
    for p in candidates:
        if p.is_file():
            return p
    return None


def safe(value, limit=MAX_TEXT):
    """Siapkan teks apa pun untuk Paragraph.

    Paragraph membaca markup seperti <img src=...>, padahal isi pcap dikendalikan penyerang,
    jadi < > & wajib di-escape. Karakter di luar font bawaan PDF ditulis sebagai \\uXXXX,
    sehingga domain yang memakai huruf mirip (homoglyph) justru terlihat.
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


def _make_numbered_canvas(case_name: str):
    """Kelas Canvas dua lintasan untuk header berjalan dan 'Halaman X dari Y'."""
    header_title = f"LAPORAN FORENSIK JARINGAN | KASUS {case_name[:42]}"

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
            # Running header pada halaman isi (halaman 2+)
            if page_num > 1:
                y_hdr = A4[1] - 11.5 * mm
                self.setFont(FONT_SEMI, 7.5)
                self.setFillColor(NAVY)
                self.drawString(MARGIN_X, y_hdr, header_title)
                self.setFont(FONT_REG, 7.5)
                self.setFillColor(SLATE)
                self.drawRightString(A4[0] - MARGIN_X, y_hdr, "TLP:AMBER | KELOMPOK 3 ITS")
                self.setStrokeColor(BORDER)
                self.setLineWidth(0.5)
                self.line(MARGIN_X, y_hdr - 2.5 * mm, A4[0] - MARGIN_X, y_hdr - 2.5 * mm)

            # Running footer pada setiap halaman (mempertahankan kalimat UTC/WIB)
            y_ftr = 9.5 * mm
            self.setStrokeColor(BORDER)
            self.setLineWidth(0.5)
            self.line(MARGIN_X, y_ftr + 4 * mm, A4[0] - MARGIN_X, y_ftr + 4 * mm)
            self.setFont(FONT_REG, 7.5)
            self.setFillColor(SLATE)
            self.drawString(MARGIN_X, y_ftr, "Semua waktu dalam UTC kecuali diberi label WIB")
            self.drawRightString(A4[0] - MARGIN_X, y_ftr, f"Halaman {page_num} dari {total_pages}")
            self.restoreState()

    return _NumberedCanvas


def _section_banner(title: str) -> Table:
    """Header bagian berwarna Deep Navy dengan garis aksen Forensic Cobalt."""
    tbl = Table(
        [[Paragraph(safe(title, MAX_CELL), H2)]],
        colWidths=[WIDTH],
        style=[
            ("BACKGROUND", (0, 0), (-1, -1), NAVY),
            ("LINEBEFORE", (0, 0), (0, -1), 3.5, COBALT),
            ("LEFTPADDING", (0, 0), (-1, -1), 9),
            ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ],
        hAlign="LEFT",
    )
    tbl.keepWithNext = True
    return tbl


def write_pdf(case, out_dir):
    """Tulis report.pdf korporat dari CaseData. Return path berkasnya."""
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
    story = [
        *_cover(case),
        PageBreak(),
        *_summary(case),
        *_assets_and_hosts(case),
        *_timeline(case),
        *_findings(case),
        *_agent(case),
        *_custody(case),
    ]
    doc.build(story, canvasmaker=_make_numbered_canvas(case.name))
    return out


def _cover(case) -> list:
    now_utc = dt.datetime.now(dt.timezone.utc)
    r = case.integrity
    m = case.manifest

    # 1. Deep Navy Cover Banner + Logo ITS dalam bingkai putih bersih
    left_banner = [
        Paragraph("CONFIDENTIAL | DIGITAL FORENSICS INCIDENT REPORT (TLP:AMBER)", COVER_KICKER),
        Spacer(1, 3),
        Paragraph("Laporan Forensik Jaringan", COVER_TITLE),
        Spacer(1, 2),
        Paragraph(
            f"Kasus {safe(case.name, 80)} | Kelompok 3, Sarjana Teknologi Informasi FTEIC ITS",
            COVER_SUB,
        ),
        Paragraph(
            f"Dibuat {fmt_utc(now_utc)} UTC ({fmt_wib(now_utc)} WIB) | Standar NIST SP 800-86 & RFC 3227",
            COVER_SUB,
        ),
    ]

    logo_path = _find_its_logo()
    if logo_path is not None:
        logo_img = Image(str(logo_path), width=35 * mm, height=12.5 * mm)
        logo_box = Table(
            [[logo_img]],
            colWidths=[39 * mm],
            style=[
                ("BACKGROUND", (0, 0), (-1, -1), WHITE),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 2 * mm),
                ("RIGHTPADDING", (0, 0), (-1, -1), 2 * mm),
                ("TOPPADDING", (0, 0), (-1, -1), 2 * mm),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2 * mm),
            ],
        )
        banner_cells = [[left_banner, logo_box]]
        banner_widths = [WIDTH - 46 * mm, 46 * mm]
    else:
        banner_cells = [[left_banner]]
        banner_widths = [WIDTH]

    banner = Table(
        banner_cells,
        colWidths=banner_widths,
        style=[
            ("BACKGROUND", (0, 0), (-1, -1), NAVY),
            ("LINEBELOW", (0, 0), (-1, -1), 3, COBALT),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("LEFTPADDING", (0, 0), (-1, -1), 12),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 12),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
        ],
        hAlign="LEFT",
    )

    # 2. Integrity Verdict Banner
    is_fail = bool(r.problems)
    verdict_fg = FAIL_FG if is_fail else PASS_FG
    verdict_bg = FAIL_BG if is_fail else PASS_BG
    verdict_sub = "Peringatan: Ditemukan Ketidaksesuaian Integritas" if is_fail else "Rantai Hash SHA-256 Utuh & Terverifikasi"
    verdict_title_style = ParagraphStyle("v_title", BODY, fontName=FONT_BOLD, fontSize=11, leading=14, textColor=verdict_fg)
    verdict_body = [
        Paragraph(f"Integritas bukti: {r.status} | {verdict_sub}", verdict_title_style),
        Paragraph(
            "Status saat laporan dibuat. Periksa ulang kapan saja dengan: python -m nfp verify",
            TINY,
        ),
        *[Paragraph(f"- {safe(p, 220)}", SMALL) for p in r.problems[:MAX_ITEMS]],
    ]
    verdict = Table(
        [[verdict_body]],
        colWidths=[WIDTH],
        style=[
            ("BACKGROUND", (0, 0), (-1, -1), verdict_bg),
            ("BOX", (0, 0), (-1, -1), 0.6, verdict_fg),
            ("LINEBEFORE", (0, 0), (0, -1), 4, verdict_fg),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ],
        hAlign="LEFT",
    )

    # 3. 4 Executive KPI Cards
    pkt_count = m.get("packets") if m.get("packets") is not None else m.get("packet_count")
    fmt_str = str(m.get("format") or "-").upper()
    size_str = _fmt_bytes(m.get("size_bytes"))

    counts = Counter(a["severity"] for a in case.alerts)
    highest_sev = next((s.upper() for s in SEVERITIES if counts[s]), "NIHIL")

    if case.agent_findings is None:
        kpi3_label = "VERIFIKASI SITASI"
        kpi3_val = "Tidak aktif"
        kpi3_sub = "Analisis deterministik saja"
    elif case.agent_handoff_error:
        kpi3_label = "VERIFIKASI LAPISAN 5b"
        kpi3_val = "DITAHAN"
        kpi3_sub = "Verifikasi handoff gagal"
    else:
        ok_5b = sum(1 for f in case.agent_findings if f["verified"])
        rej_5b = len(case.agent_findings) - ok_5b
        kpi3_label = "VERIFIKASI LAPISAN 5b"
        kpi3_val = f"{ok_5b} Lulus"
        kpi3_sub = f"{rej_5b} klaim dikarantina | mode={case.agent_mode or '-'}"

    affected_cnt = sum(1 for h in case.hosts if h["affected"])
    obj_cnt = len(case.http_objects)

    def kpi_cell(label: str, val: str, sub: str) -> list:
        return [
            Paragraph(safe(label, 40), KPI_LABEL),
            Spacer(1, 2),
            Paragraph(safe(val, 40), KPI_VAL),
            Paragraph(safe(sub, 60), KPI_SUB),
        ]

    col_w = (WIDTH - 9 * mm) / 4
    kpi_row = [
        kpi_cell("BUKTI & PAKET", str(pkt_count if pkt_count is not None else "-"), f"{fmt_str} | {size_str}"),
        "",
        kpi_cell("ALERT DETEKTOR", str(len(case.alerts)), f"Tertinggi: {highest_sev}"),
        "",
        kpi_cell(kpi3_label, kpi3_val, kpi3_sub),
        "",
        kpi_cell("HOST & ARTEFAK", f"{affected_cnt} / {len(case.hosts)}", f"{obj_cnt} objek HTTP karantina"),
    ]
    kpi_table = Table(
        [kpi_row],
        colWidths=[col_w, 3 * mm, col_w, 3 * mm, col_w, 3 * mm, col_w],
        style=[
            ("BACKGROUND", (0, 0), (0, 0), SURFACE),
            ("BACKGROUND", (2, 0), (2, 0), SURFACE),
            ("BACKGROUND", (4, 0), (4, 0), SURFACE),
            ("BACKGROUND", (6, 0), (6, 0), SURFACE),
            ("BOX", (0, 0), (0, 0), 0.5, BORDER),
            ("BOX", (2, 0), (2, 0), 0.5, BORDER),
            ("BOX", (4, 0), (4, 0), 0.5, BORDER),
            ("BOX", (6, 0), (6, 0), 0.5, BORDER),
            ("LINEABOVE", (0, 0), (0, 0), 2.5, NAVY),
            ("LINEABOVE", (2, 0), (2, 0), 2.5, FAIL_FG if case.alerts else PASS_FG),
            ("LINEABOVE", (4, 0), (4, 0), 2.5, COBALT),
            ("LINEABOVE", (6, 0), (6, 0), 2.5, SLATE),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 7),
            ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ("TOPPADDING", (0, 0), (-1, -1), 7),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
        ],
        hAlign="LEFT",
    )

    # 4. Executive Evidence & Chain Summary Table
    meta_rows = []
    for e in case.evidence:
        lbl = f"Bukti ({e['detail']})" if e["detail"] else "Bukti"
        meta_rows.append((lbl, e["name"], SMALL))
        meta_rows.append(("SHA-256 Bukti", e["sha256"], MONO))
    meta_rows.extend(
        [
            ("Format & Ukuran", f"{m.get('format') or '-'} ({m['size_bytes']} byte)" if m.get("size_bytes") else m.get("format"), SMALL),
            ("Jumlah Paket", pkt_count, SMALL),
            ("Paket Pertama (UTC)", m.get("first_utc") or m.get("first_packet_utc"), SMALL),
            ("Paket Terakhir (UTC)", m.get("last_utc") or m.get("last_packet_utc"), SMALL),
            ("TLS Key Log", m.get("keylog_status"), SMALL),
        ]
    )
    if m.get("extractor_engine"):
        meta_rows.append(("Engine Ekstraksi", m.get("extractor_engine"), SMALL))
    meta_rows.append(("Entri & Head Custody", f"{r.entries} entri | {r.files_checked} berkas dicek", SMALL))
    if r.head:
        meta_rows.append(("Hash Akhir Log (Head)", r.head, MONO))

    meta_cells = [
        [Paragraph(safe(k, 80), HEAD_SUB), Paragraph(safe(v, MAX_CELL), st)]
        for k, v, st in meta_rows
    ]
    meta_table = _zebra_table(meta_cells, [40 * mm, WIDTH - 40 * mm], header=False)

    return [
        banner,
        Spacer(1, 7),
        verdict,
        Spacer(1, 8),
        kpi_table,
        Spacer(1, 10),
        Paragraph("Identitas Bukti & Ringkasan Rantai Custody", H3),
        Spacer(1, 3),
        meta_table,
    ]


def _summary(case) -> list:
    story = [_section_banner("1. Ringkasan Eksekutif & Cakupan Investigasi"), Spacer(1, 6)]
    if not case.alerts:
        story.append(
            Paragraph(
                "Tidak ada aktivitas yang melewati ambang detektor deterministik pada rekaman paket ini. "
                "Seluruh artefak tetap tercatat pada rantai hash custody.jsonl untuk audit kepatuhan.",
                BODY,
            )
        )
    else:
        counts = Counter(a["severity"] for a in case.alerts)
        levels = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])
        first, last = case.alerts[0], max(a["end"] for a in case.alerts)
        story.append(
            Paragraph(
                f"Investigasi mendeteksi {len(case.alerts)} alert ({levels}) pada rentang "
                f"{fmt_utc(first['start'])} hingga {fmt_utc(last)} UTC. "
                f"Aktivitas paling awal adalah {safe(first['label'], MAX_CELL)} dari {safe(first['src'], MAX_CELL)} "
                f"ke {safe(first['dst'], MAX_CELL)}.",
                BODY,
            )
        )
        affected = [h for h in case.hosts if h["affected"]]
        if affected:
            names = ", ".join(
                h["ip"] + (f" ({h['hostname']})" if h["hostname"] else "") for h in affected[:MAX_ITEMS]
            )
            story += [Spacer(1, 4), Paragraph(f"Host jaringan lokal yang muncul di alert: {safe(names)}.", BODY)]

    scope_suffix = (
        " dilengkapi sintesis kill-chain terverifikasi Lapisan 5b."
        if case.agent_findings is not None
        else "."
    )
    story += [
        Spacer(1, 4),
        Paragraph(
            "Metodologi analisis mengikuti tahapan read-only RFC 3227 dan NIST SP 800-86 melalui Modul 1 hingga 5"
            + scope_suffix
            + " Alert adalah hasil aturan deteksi otomatis; kesimpulan akhir analis diverifikasi langsung "
            "melalui nomor paket dan filter Wireshark pada Bagian 4.",
            MUTED,
        ),
        Spacer(1, 10),
    ]
    return story


def _assets_and_hosts(case) -> list:
    story = [_section_banner("2. Inventaris Aset, Profil Host & Objek HTTP Terkarantina"), Spacer(1, 6)]
    affected = [h for h in case.hosts if h["affected"]]
    if not affected:
        story.append(Paragraph("Tidak ada host jaringan lokal yang muncul di alert.", BODY))
    else:
        rows = [
            (
                h["ip"],
                h["hostname"],
                h["mac"],
                h["role"],
                str(h["alerts"]),
                _some(h["user_agents"], "; "),
            )
            for h in affected
        ]
        story.append(
            _grid(
                ("IP", "Nama Host", "MAC", "Peran", "Alert", "User-Agent"),
                rows,
                (26, 34, 30, 22, 12, 54),
            )
        )
        story += [
            Spacer(1, 3),
            Paragraph(
                f"Menampilkan {len(affected)} host jaringan lokal terdampak dari total {len(case.hosts)} host teramati.",
                TINY,
            ),
        ]

    if case.http_objects:
        story += [Spacer(1, 8), Paragraph("Objek HTTP Terkarantina (Ekstensi Netral .bin.quarantine)", H3), Spacer(1, 3)]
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
            _grid(
                ("Berkas", "MIME", "Ukuran", "TLS", "Zeek UID", "SHA-256 (Prefix)"),
                obj_rows,
                (38, 34, 18, 12, 32, 44),
            )
        )
    story.append(Spacer(1, 10))
    return story


def _timeline_chart(alerts: list) -> Drawing | None:
    """Grafik vektor kronologis ReportLab memetakan alert sepanjang sumbu waktu UTC."""
    if not alerts:
        return None
    w = float(WIDTH)
    lanes_order = list(dict.fromkeys(a["label"] for a in alerts))[:6]
    row_h = 16.0
    pad_top, pad_bot = 16.0, 22.0
    label_w = 112.0
    chart_w = w - label_w - 14.0
    h = pad_top + len(lanes_order) * row_h + pad_bot

    d = Drawing(w, h)
    d.add(Rect(0, 0, w, h, fillColor=WHITE, strokeColor=BORDER, strokeWidth=0.6))

    # Legenda mini di pojok kanan atas
    leg_x = w - 165.0
    for sev in SEVERITIES:
        fg, _ = SEVERITY_COLORS[sev]
        d.add(Circle(leg_x, h - 8.5, 3, fillColor=fg, strokeColor=None))
        d.add(String(leg_x + 5, h - 11, sev.upper(), fontName=FONT_REG, fontSize=6.2, fillColor=SLATE))
        leg_x += 40.0

    t_min = min(a["start"] for a in alerts).timestamp()
    t_max = max(a["end"] for a in alerts).timestamp()
    span = max(t_max - t_min, 1.0)

    # Grid vertikal + label sumbu waktu UTC
    axis_y = pad_bot - 4.0
    d.add(Line(label_w, axis_y, label_w + chart_w, axis_y, strokeColor=BORDER, strokeWidth=0.8))
    for i in range(4):
        frac = i / 3.0
        x = label_w + frac * chart_w
        d.add(Line(x, axis_y, x, h - pad_top, strokeColor=SURFACE, strokeWidth=0.6))
        ts_val = dt.datetime.fromtimestamp(t_min + frac * span, tz=dt.timezone.utc)
        anchor = "start" if i == 0 else ("end" if i == 3 else "middle")
        d.add(String(x, 6.0, ts_val.strftime("%H:%M:%S UTC"), fontName=FONT_MONO, fontSize=6.3, fillColor=SLATE, textAnchor=anchor))

    # Jalur per tipe alert
    lane_y = {}
    for idx, lbl in enumerate(lanes_order):
        y = h - pad_top - (idx + 0.5) * row_h
        lane_y[lbl] = y
        if idx % 2 == 1:
            d.add(Rect(1, y - row_h / 2, w - 2, row_h, fillColor=ZEBRA, strokeColor=None))
        short_lbl = lbl[:22] + ("..." if len(lbl) > 22 else "")
        d.add(String(6, y - 2.5, short_lbl, fontName=FONT_SEMI, fontSize=7, fillColor=NAVY))
        d.add(Line(label_w, y, label_w + chart_w, y, strokeColor=BORDER, strokeWidth=0.3))

    # Plot setiap alert
    for a in alerts:
        y = lane_y.get(a["label"])
        if y is None:
            continue
        fg, _ = SEVERITY_COLORS.get(a["severity"], (COBALT, LOW_BG))
        x1 = label_w + ((a["start"].timestamp() - t_min) / span) * chart_w
        x2 = label_w + ((a["end"].timestamp() - t_min) / span) * chart_w
        if x2 - x1 > 4:
            d.add(Rect(x1, y - 3.5, max(x2 - x1, 4), 7, fillColor=fg, strokeColor=WHITE, strokeWidth=0.4, rx=2, ry=2))
        else:
            d.add(Circle(x1, y, 3.8, fillColor=fg, strokeColor=WHITE, strokeWidth=0.5))
    return d


def _timeline(case) -> list:
    story = [_section_banner("3. Linimasa Insiden Kronologis (UTC & WIB)"), Spacer(1, 6)]
    if not case.alerts:
        return story + [Paragraph("Tidak ada kejadian yang tercatat pada linimasa.", BODY), Spacer(1, 10)]

    chart = _timeline_chart(case.alerts)
    if chart is not None:
        story += [chart, Spacer(1, 6)]

    rows = []
    for a in case.alerts:
        time_cell = Paragraph(
            f"{safe(fmt_utc(a['start']))} UTC<br/><font color='#475569' size='7.3'>({safe(fmt_wib(a['start']))} WIB)</font>",
            SMALL,
        )
        rows.append(
            (
                time_cell,
                a["alert_id"],
                a["label"] + (f" [{', '.join(map(str, a['attack'][:3]))}]" if a["attack"] else ""),
                a["severity"].upper(),
                f"{a['src']} -> {a['dst']}",
                str(len(a["frames"])) + " pkt",
            )
        )
    story.append(
        _grid(
            ("Mulai (UTC / WIB)", "ID", "Temuan & ATT&CK", "Tingkat", "Sumber -> Tujuan", "Frame"),
            rows,
            (37, 17, 44, 16, 48, 16),
        )
    )
    story.append(Spacer(1, 10))
    return story


def _findings(case) -> list:
    """Kartu terstruktur per alert Modul 4; alasan dan filter tetap mengalir aman antar halaman."""
    banner = _section_banner("4. Rincian Temuan Teknis Detektor (Modul 4)")
    if not case.alerts:
        return [KeepTogether([banner, Spacer(1, 6), Paragraph("Tidak ada temuan detektor.", BODY)]), Spacer(1, 10)]

    story: list = []
    for idx, a in enumerate(case.alerts):
        fg, bg = SEVERITY_COLORS.get(a["severity"], (COBALT, LOW_BG))
        score = "" if a["score"] is None else f" | Skor {a['score']}"
        attack = f" | MITRE ATT&CK {', '.join(map(str, a['attack']))}" if a["attack"] else ""
        pill_style = ParagraphStyle("sev_pill", TINY, fontName=FONT_BOLD, textColor=fg)

        header_card = Table(
            [
                [
                    Paragraph(safe(f"{a['alert_id']}: {a['label']}", MAX_CELL), H3),
                    Paragraph(safe(f"{a['severity'].upper()}{score}", 40), pill_style),
                ],
                [
                    Paragraph(
                        safe(
                            f"{a['src']} ke {a['dst']} | "
                            f"{fmt_utc(a['start'])} sampai {fmt_utc(a['end'])} UTC ({fmt_wib(a['start'])} WIB){attack}",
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
                ("LINEBEFORE", (0, 0), (0, -1), 3, fg),
                ("SPAN", (0, 1), (1, 1)),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ],
            hAlign="LEFT",
        )

        frames = f"{a['filter']} ({len(a['frames'])} paket)" if a["filter"] else "tidak ada nomor paket"
        if len(a["filter"]) > MAX_TEXT:
            frames = (
                f"{len(a['frames'])} paket, dari nomor {a['frames'][0]} sampai {a['frames'][-1]}. "
                "Filter lengkap ada di timeline.html."
            )

        filter_box = Table(
            [
                [Paragraph(safe(f"Filter Wireshark: {frames}", MAX_TEXT + 100), MONO)],
                [Paragraph(safe(f"uid Zeek: {_some(a['zeek_uid'], ', ')}"), MONO)],
            ],
            colWidths=[WIDTH],
            style=[
                ("BACKGROUND", (0, 0), (-1, -1), ZEBRA),
                ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ],
            hAlign="LEFT",
        )

        head_block = [banner, Spacer(1, 6), header_card, Spacer(1, 3)] if idx == 0 else [header_card, Spacer(1, 3)]
        story += [
            KeepTogether(head_block),
            *[Paragraph(f"- {safe(r)}", SMALL) for r in a["reasons"][:MAX_ITEMS]],
            Spacer(1, 3),
            filter_box,
            Spacer(1, 8),
        ]
    return story


def _agent(case) -> list:
    """Bagian 5: Sintesis kill-chain terverifikasi & tabel audit klaim dikarantina (Lapisan 5b).

    ATURAN KEAMANAN KERAS: field `claim` milik temuan `verified=False` TIDAK PERNAH dicetak.
    """
    if case.agent_findings is None:
        return []
    story = [_section_banner("5. Sintesis Kill-Chain & Audit Verifikasi AI (Lapisan 5b)"), Spacer(1, 6)]

    if case.agent_handoff_error:
        err_box = Table(
            [
                [
                    Paragraph(
                        f"Temuan Lapisan 5b tidak ditampilkan karena verifikasi integritas/sitasi gagal: "
                        f"{safe(case.agent_handoff_error)}",
                        ParagraphStyle("err5b", SMALL, fontName=FONT_SEMI, textColor=FAIL_FG),
                    )
                ]
            ],
            colWidths=[WIDTH],
            style=[
                ("BACKGROUND", (0, 0), (-1, -1), FAIL_BG),
                ("LINEBEFORE", (0, 0), (0, -1), 3.5, FAIL_FG),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ],
            hAlign="LEFT",
        )
        return story + [err_box, Spacer(1, 8)]

    ok = [f for f in case.agent_findings if f["verified"]]
    rejected_items = [f for f in case.agent_findings if not f["verified"]]

    if case.agent_mode == "local":
        method_label = "Pemilihan sitasi dibantu Ollama lokal (mode=local)."
    elif case.agent_mode == "off":
        method_label = "Triase berbasis aturan luring (mode=off)."
    else:
        method_label = "Sintesis kill-chain Lapisan 5b."

    summary_text = (
        f"{method_label} Hanya klaim yang sitasinya cocok dengan log dan nomor paket "
        f"yang ditampilkan: {len(ok)} dari {len(case.agent_findings)} klaim."
    )
    if case.agent_requested_mode and case.agent_mode and case.agent_requested_mode != case.agent_mode:
        reason = f" ({case.agent_status})" if case.agent_status and case.agent_status != "ok" else ""
        summary_text += f" Fallback otomatis dari mode={case.agent_requested_mode} ke mode={case.agent_mode}{reason}."
    if case.agent_truncated:
        summary_text += " Cakupan terbatas; sebagian alert belum ditinjau."

    story += [Paragraph(safe(summary_text), BODY), Spacer(1, 6)]

    for f in ok:
        attack = f" ({', '.join(map(str, f['attack']))})" if f["attack"] else ""
        extra_lines = []
        if f.get("relation") and f.get("previous_alert_id"):
            rel = f["relation"]
            extra_lines.append(
                f"Korelasi: {rel.get('basis', '-')} dengan {f['previous_alert_id']} "
                f"(selisih {rel.get('elapsed_seconds', 0)} detik)"
            )
        if f.get("host_evidence"):
            hp = ", ".join(
                f"{k}={v.get('value')} (frame {v.get('frame_number')})"
                for k, v in f["host_evidence"].items()
                if isinstance(v, dict)
            )
            if hp:
                extra_lines.append(f"Bukti host: {hp}")

        card_rows = [
            [Paragraph(safe(f"{f['tactic']}{attack}", MAX_CELL), H3)],
            [Paragraph(safe(f["claim"]), SMALL)],
        ]
        for line in extra_lines:
            card_rows.append([Paragraph(safe(line), MUTED)])
        card_rows.append([Paragraph(safe(f"Sitasi: {_some(f['citations'], ', ')}"), MONO)])
        if f.get("filter"):
            card_rows.append([Paragraph(safe(f"Filter Wireshark: {f['filter']}"), MONO)])

        card = Table(
            card_rows,
            colWidths=[WIDTH],
            style=[
                ("BACKGROUND", (0, 0), (-1, -1), ZEBRA),
                ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
                ("LINEBEFORE", (0, 0), (0, -1), 3, PASS_FG),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ],
            hAlign="LEFT",
        )
        story.append(KeepTogether([card, Spacer(1, 6)]))

    if rejected_items:
        story += [
            Spacer(1, 4),
            Paragraph("Audit Klaim Dikarantina (Ditolak Deterministic Citation Verifier)", H3),
            Paragraph(
                "Tabel berikut merinci kandidat klaim yang ditolak verifikator beserta kontras fakta pada bukti sumber. "
                "Teks klaim tak terverifikasi sengaja tidak ditampilkan.",
                TINY,
            ),
            Spacer(1, 4),
        ]
        audit_rows = []
        for idx, rf in enumerate(rejected_items[:MAX_ITEMS], 1):
            aid = rf.get("alert_id") or f"Kandidat #{idx}"
            uid_val = rf.get("zeek_uid") or "-"
            frm_val = f"frame {rf['frame_number']}" if rf.get("frame_number") else "-"
            reason_val = rf.get("reason") or "Ditolak verifikator sitasi (bukti pendukung tidak cocok)."
            audit_rows.append((aid, f"{uid_val} | {frm_val}", "DITOLAK", reason_val))
        story.append(
            _grid(
                ("Alert / Kandidat", "Zeek UID & Frame", "Status", "Alasan Penolakan Verifier (Fakta Bukti)"),
                audit_rows,
                (26, 36, 18, 98),
                cell_limit=600,
            )
        )
        story.append(Spacer(1, 8))
    return story


def _custody(case) -> list:
    story = [
        PageBreak(),
        _section_banner("6. Lampiran: Rantai Penguasaan Bukti (Chain of Custody RFC 3227)"),
        Spacer(1, 6),
        Paragraph("Isi custody.jsonl saat laporan dibuat. Hash akhir log (head):", SMALL),
        Spacer(1, 3),
        Table(
            [[Paragraph(safe(case.integrity.head or "-"), MONO)]],
            colWidths=[WIDTH],
            style=[
                ("BACKGROUND", (0, 0), (-1, -1), SURFACE),
                ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ],
            hAlign="LEFT",
        ),
        Spacer(1, 6),
    ]
    if len(case.custody) > MAX_CUSTODY:
        story.append(
            Paragraph(
                f"Ditampilkan {MAX_CUSTODY} dari {len(case.custody)} entri. Daftar lengkap ada di custody.jsonl.",
                SMALL,
            )
        )
    if not case.custody:
        return story + [Paragraph("Tidak ada entri yang bisa dibaca.", BODY)]
    rows = [(e["ts_utc"], e["action"], e["module"], e["path"], e["sha256"]) for e in case.custody[:MAX_CUSTODY]]
    return story + [_grid(("Waktu (UTC)", "Aksi", "Modul", "Berkas", "SHA-256"), rows, (43, 35, 15, 37, 48), mono_last=True)]


def _some(items, sep):
    """Gabungkan paling banyak MAX_ITEMS nilai, dan sebutkan sisanya."""
    text = sep.join(map(str, items[:MAX_ITEMS]))
    return text + (f"{sep}dan {len(items) - MAX_ITEMS} lagi" if len(items) > MAX_ITEMS else "")


def _grid(header, rows, widths_mm, *, mono_last: bool = False, cell_limit: int = MAX_CELL):
    cells = [[Paragraph(safe(h, 80), HEAD_DARK) for h in header]]
    for row in rows:
        rendered = []
        for idx, v in enumerate(row):
            if isinstance(v, Paragraph):
                rendered.append(v)
            else:
                st = MONO_TIGHT if (mono_last and idx == len(row) - 1) else SMALL
                rendered.append(Paragraph(safe(v, cell_limit), st))
        cells.append(rendered)
    return _zebra_table(cells, [w * mm for w in widths_mm], header=True)


def _zebra_table(cells, widths, *, header: bool = True):
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LINEBELOW", (0, 0), (-1, -1), 0.4, BORDER),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
        for i in range(1, len(cells)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), ZEBRA))
    else:
        for i in range(len(cells)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), ZEBRA))
    return Table(cells, colWidths=widths, style=TableStyle(style), repeatRows=1 if header else 0, hAlign="LEFT")
