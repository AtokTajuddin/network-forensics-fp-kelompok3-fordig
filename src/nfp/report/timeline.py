"""Bangun timeline.html: satu berkas mandiri tanpa server, CDN, maupun internet."""
import datetime as dt
import math
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from nfp.report.data import SEVERITIES, fmt_utc, fmt_wib

STEPS = (1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400)
MAX_TICKS = 7
MAX_ROWS = 6      # baris bertumpuk per jenis alert, supaya grafik tidak memanjang tanpa batas
MIN_WIDTH = 1.5   # persen lebar grafik yang disediakan untuk alert sesaat

# autoescape=True wajib: nama domain, User-Agent, dan URI berasal dari pcap yang
# dikendalikan penyerang, jadi HTML di dalamnya harus tampil sebagai teks biasa.
_env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"),
                   autoescape=True, undefined=StrictUndefined, trim_blocks=True, lstrip_blocks=True)
_env.filters["utc"] = fmt_utc
_env.filters["wib"] = fmt_wib


def write_timeline(case, out_dir):
    """Tulis timeline.html dari CaseData. Return path berkasnya."""
    html = _env.get_template("timeline.html.j2").render(
        case=case,
        chart=build_chart(case.alerts),
        severities=SEVERITIES,
        types=sorted({(a["type"], a["label"]) for a in case.alerts}, key=lambda t: t[1]),
        alert_hosts=sorted({h for a in case.alerts for h in a["hosts"]}),
        created=dt.datetime.now(dt.timezone.utc),
    )
    out = Path(out_dir) / "timeline.html"
    out.write_text(html, encoding="utf-8", newline="\n")
    return out


def build_chart(alerts):
    """Hitung posisi tiap alert (persen) pada sumbu waktu, satu jalur per jenis alert."""
    if not alerts:
        return None
    first = min(a["start"] for a in alerts).timestamp()
    last = max(a["end"] for a in alerts).timestamp()
    pad = max((last - first) * 0.03, 0.5)  # ruang kosong di kedua ujung
    t0, span = first - pad, last - first + 2 * pad

    lanes = {}
    for i, a in enumerate(alerts, 1):
        left = (a["start"].timestamp() - t0) / span * 100
        width = (a["end"] - a["start"]).total_seconds() / span * 100
        lane = lanes.setdefault(a["type"], {"label": a["label"], "ends": [], "marks": []})
        # Taruh di baris pertama yang kosong supaya alert yang bersamaan tidak saling menutupi.
        row = next((r for r, end in enumerate(lane["ends"]) if end <= left), len(lane["ends"]))
        if row == len(lane["ends"]):
            lane["ends"].append(0)
        lane["ends"][row] = left + max(width, MIN_WIDTH)
        lane["marks"].append({"n": i, "alert": a, "left": left, "width": width, "row": row % MAX_ROWS})
    for lane in lanes.values():
        lane["rows"] = min(len(lane["ends"]), MAX_ROWS)
    return {"lanes": list(lanes.values()), "ticks": _ticks(t0, span)}


def _ticks(t0, span):
    """Pilih jarak label waktu yang bulat, paling banyak sekitar MAX_TICKS label."""
    step = next((s for s in STEPS if span / s <= MAX_TICKS), 86400 * math.ceil(span / 86400 / MAX_TICKS))
    same_day = math.floor(t0 / 86400) == math.floor((t0 + span) / 86400)
    fmt = ("" if same_day else "%m-%d ") + ("%H:%M:%S" if step < 60 else "%H:%M")
    ticks = []
    t = math.ceil(t0 / step) * step
    while t <= t0 + span:
        left = (t - t0) / span * 100
        if 2 <= left <= 98:  # label di ujung akan terpotong
            ticks.append({"left": left, "label": dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime(fmt)})
        t += step
    return ticks
