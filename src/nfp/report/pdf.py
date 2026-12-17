"""Bangun report.pdf: laporan forensik siap cetak dari CaseData yang sama dengan timeline.html."""
import datetime as dt
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from nfp.report.data import SEVERITIES, fmt_utc, fmt_wib

MARGIN = 18 * mm
WIDTH = A4[0] - 2 * MARGIN
INK, INK_2, RULE = colors.HexColor("#191919"), colors.HexColor("#595959"), colors.HexColor("#c2c2c2")
GOOD, BAD = colors.HexColor("#006c10"), colors.HexColor("#b3261e")

# Batas isi. Data lengkap selalu ada di alerts.json, hosts.json, dan custody.jsonl.
MAX_CELL = 250       # karakter per sel tabel, karena baris tabel tidak boleh melebihi satu halaman
MAX_TEXT = 1500      # karakter per paragraf
MAX_ITEMS = 20       # uid, User-Agent, dan alasan per temuan atau host
MAX_CUSTODY = 300    # entri custody di lampiran

BODY = ParagraphStyle("body", fontName="Helvetica", fontSize=10, leading=14, textColor=INK, splitLongWords=1)
SMALL = ParagraphStyle("small", BODY, fontSize=8.5, leading=11.5)
MUTED = ParagraphStyle("muted", SMALL, textColor=INK_2)
MONO = ParagraphStyle("mono", SMALL, fontName="Courier", fontSize=8, leading=10.5)
HEAD = ParagraphStyle("head", SMALL, fontName="Helvetica-Bold", textColor=INK_2)
H1 = ParagraphStyle("h1", BODY, fontName="Helvetica-Bold", fontSize=20, leading=25)
H2 = ParagraphStyle("h2", BODY, fontName="Helvetica-Bold", fontSize=13, leading=17, spaceBefore=16, spaceAfter=6, keepWithNext=1)
H3 = ParagraphStyle("h3", BODY, fontName="Helvetica-Bold", fontSize=10.5, leading=14, spaceBefore=10, keepWithNext=1)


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


def write_pdf(case, out_dir):
    """Tulis report.pdf dari CaseData. Return path berkasnya."""
    out = Path(out_dir) / "report.pdf"

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(INK_2)
        canvas.drawString(MARGIN, 10 * mm, "Semua waktu dalam UTC kecuali diberi label WIB")
        canvas.drawRightString(A4[0] - MARGIN, 10 * mm, f"Halaman {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(str(out), pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN,
                            topMargin=MARGIN, bottomMargin=MARGIN,
                            title=f"Laporan forensik jaringan: {case.name}", author="Kelompok 3")
    story = [*_title(case), *_summary(case), *_evidence(case), *_hosts(case), *_timeline(case),
             *_findings(case), *_agent(case), *_custody(case)]
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return out


def _title(case):
    r = case.integrity
    color = BAD if r.problems else GOOD
    badge = Table([[Paragraph(f"Integritas bukti: {r.status}",
                              ParagraphStyle("badge", BODY, fontName="Helvetica-Bold", fontSize=12, textColor=color))]],
                  colWidths=[WIDTH], style=[("BOX", (0, 0), (-1, -1), 1.2, color), ("LEFTPADDING", (0, 0), (-1, -1), 10),
                                            ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)])
    return [
        Paragraph("Laporan Forensik Jaringan", H1),
        Paragraph(f"Kasus {safe(case.name)}. Dibuat {fmt_utc(dt.datetime.now(dt.timezone.utc))} UTC.", MUTED),
        Spacer(1, 10), badge, Spacer(1, 4),
        Paragraph("Status saat laporan dibuat. Periksa ulang kapan saja dengan: python -m nfp verify", MUTED),
        *[Paragraph(f"- {safe(p)}", SMALL) for p in r.problems[:MAX_ITEMS]],
    ]


def _summary(case):
    story = [Paragraph("1. Ringkasan eksekutif", H2)]
    if not case.alerts:
        return story + [Paragraph("Tidak ada aktivitas yang melewati ambang detektor pada rekaman ini.", BODY)]
    counts = Counter(a["severity"] for a in case.alerts)
    levels = ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s])
    first, last = case.alerts[0], max(a["end"] for a in case.alerts)
    story.append(Paragraph(
        f"Ditemukan {len(case.alerts)} alert ({levels}) antara {fmt_utc(first['start'])} dan {fmt_utc(last)} UTC. "
        f"Aktivitas paling awal adalah {safe(first['label'], MAX_CELL)} dari {safe(first['src'], MAX_CELL)} "
        f"ke {safe(first['dst'], MAX_CELL)}.", BODY))
    affected = [h for h in case.hosts if h["affected"]]
    if affected:
        names = ", ".join(h["ip"] + (f" ({h['hostname']})" if h["hostname"] else "") for h in affected[:MAX_ITEMS])
        story += [Spacer(1, 4), Paragraph(f"Host jaringan lokal yang muncul di alert: {safe(names)}.", BODY)]
    story += [Spacer(1, 4), Paragraph("Alert adalah hasil aturan deteksi otomatis. Kesimpulan akhir perlu dipastikan "
                                      "analis lewat nomor paket pada bagian 5.", BODY)]
    return story


def _evidence(case):
    m = case.manifest
    rows = []
    for e in case.evidence:
        label = f"Bukti ({e['detail']})" if e["detail"] else "Bukti"
        rows += [(label, e["name"], SMALL), ("SHA-256", e["sha256"], MONO)]
    rows += [
        ("Format", m.get("format"), SMALL),
        ("Ukuran", f"{m['size_bytes']} byte" if m.get("size_bytes") else None, SMALL),
        ("Jumlah paket", m.get("packets") if m.get("packets") is not None else m.get("packet_count"), SMALL),
        ("Paket pertama", m.get("first_utc") or m.get("first_packet_utc"), SMALL),
        ("Paket terakhir", m.get("last_utc") or m.get("last_packet_utc"), SMALL),
        ("TLS key log", m.get("keylog_status"), SMALL),
    ]
    if m.get("extractor_engine"):
        rows.append(("Engine ekstraksi", m.get("extractor_engine"), SMALL))
    cells = [[Paragraph(safe(k, MAX_CELL), HEAD), Paragraph(safe(v, MAX_CELL), style)] for k, v, style in rows]
    return [Paragraph("2. Identitas bukti", H2), _table(cells, [38 * mm, WIDTH - 38 * mm], header=False)]


def _hosts(case):
    story = [Paragraph("3. Profil host terdampak", H2)]
    affected = [h for h in case.hosts if h["affected"]]
    if not affected:
        return story + [Paragraph("Tidak ada host jaringan lokal yang muncul di alert.", BODY)]
    rows = [(h["ip"], h["hostname"], h["mac"], h["role"], h["alerts"],
             _some(h["user_agents"], "; ")) for h in affected]
    return story + [_grid(("IP", "Nama host", "MAC", "Peran", "Alert", "User-Agent"), rows, (25, 37, 31, 24, 11, 46))]


def _timeline(case):
    story = [Paragraph("4. Linimasa serangan", H2)]
    if not case.alerts:
        return story + [Paragraph("Tidak ada kejadian.", BODY)]
    rows = [(fmt_utc(a["start"]), a["alert_id"], a["label"], a["severity"], a["src"], a["dst"]) for a in case.alerts]
    return story + [_grid(("Mulai (UTC)", "ID", "Temuan", "Tingkat", "Sumber", "Tujuan"), rows, (34, 18, 38, 18, 30, 36))]


def _findings(case):
    """Satu blok per alert. Paragraf biasa, bukan tabel, supaya bisa bersambung ke halaman berikutnya."""
    story = [Paragraph("5. Temuan dan bukti", H2)]
    if not case.alerts:
        return story + [Paragraph("Tidak ada temuan.", BODY)]
    for a in case.alerts:
        score = "" if a["score"] is None else f", skor {a['score']}"
        attack = f" | MITRE ATT&CK {', '.join(map(str, a['attack']))}" if a["attack"] else ""
        frames = f"{a['filter']} ({len(a['frames'])} paket)" if a["filter"] else "tidak ada nomor paket"
        if len(a["filter"]) > MAX_TEXT:
            frames = (f"{len(a['frames'])} paket, dari nomor {a['frames'][0]} sampai {a['frames'][-1]}. "
                      "Filter lengkap ada di timeline.html.")
        story += [
            KeepTogether([
                Paragraph(safe(f"{a['alert_id']}: {a['label']}", MAX_CELL), H3),
                Paragraph(safe(f"{a['severity']}{score}{attack}", MAX_CELL), MUTED),
                Paragraph(safe(f"{a['src']} ke {a['dst']}", MAX_CELL), SMALL),
                Paragraph(f"{fmt_utc(a['start'])} sampai {fmt_utc(a['end'])} UTC ({fmt_wib(a['start'])} WIB)", SMALL),
            ]),
            *[Paragraph(f"- {safe(r)}", SMALL) for r in a["reasons"][:MAX_ITEMS]],
            Paragraph(safe(f"Paket: {frames}", MAX_TEXT + 100), MONO),
            Paragraph(safe(f"uid Zeek: {_some(a['zeek_uid'], ', ')}"), MONO),
        ]
    return story


def _agent(case):
    """Bagian terpisah untuk Lapisan 5b. Klaim yang tidak terverifikasi hanya dihitung, tidak ditampilkan."""
    if case.agent_findings is None:
        return []
    story = [Paragraph("6. Sintesis kill-chain (Lapisan 5b)", H2)]
    if case.agent_handoff_error:
        story.append(
            Paragraph(
                f"Temuan Lapisan 5b tidak ditampilkan karena verifikasi integritas/sitasi gagal: "
                f"{safe(case.agent_handoff_error)}",
                BODY,
            )
        )
        return story

    ok = [f for f in case.agent_findings if f["verified"]]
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

    story.append(Paragraph(safe(summary_text), BODY))
    for f in ok:
        attack = f" ({', '.join(map(str, f['attack']))})" if f["attack"] else ""
        story += [Paragraph(safe(f"{f['tactic']}{attack}", MAX_CELL), H3), Paragraph(safe(f["claim"]), SMALL),
                  Paragraph(safe(f"Sitasi: {_some(f['citations'], ', ')}"), MONO)]
    return story


def _custody(case):
    story = [PageBreak(), Paragraph("Lampiran: rantai penguasaan bukti", H2),
             Paragraph("Isi custody.jsonl saat laporan dibuat. Hash akhir log:", SMALL),
             Paragraph(safe(case.integrity.head), MONO), Spacer(1, 6)]
    if len(case.custody) > MAX_CUSTODY:
        story.append(Paragraph(f"Ditampilkan {MAX_CUSTODY} dari {len(case.custody)} entri. "
                               "Daftar lengkap ada di custody.jsonl.", SMALL))
    if not case.custody:
        return story + [Paragraph("Tidak ada entri yang bisa dibaca.", BODY)]
    rows = [(e["ts_utc"], e["action"], e["module"], e["path"], e["sha256"]) for e in case.custody[:MAX_CUSTODY]]
    return story + [_grid(("Waktu (UTC)", "Aksi", "Modul", "Berkas", "SHA-256"), rows, (43, 34, 15, 34, 48))]


def _some(items, sep):
    """Gabungkan paling banyak MAX_ITEMS nilai, dan sebutkan sisanya."""
    text = sep.join(map(str, items[:MAX_ITEMS]))
    return text + (f"{sep}dan {len(items) - MAX_ITEMS} lagi" if len(items) > MAX_ITEMS else "")


def _grid(header, rows, widths_mm):
    cells = [[Paragraph(h, HEAD) for h in header]]
    cells += [[Paragraph(safe(v, MAX_CELL), SMALL) for v in row] for row in rows]
    return _table(cells, [w * mm for w in widths_mm])


def _table(cells, widths, header=True):
    style = [("VALIGN", (0, 0), (-1, -1), "TOP"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, RULE),
             ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 6),
             ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]
    return Table(cells, colWidths=widths, style=TableStyle(style), repeatRows=1 if header else 0, hAlign="LEFT")
