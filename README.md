<div align="center">

# 🕵️ Network Forensics Pipeline

**Pipeline untuk akuisisi, analisis, dan pelaporan bukti digital dari lalu lintas jaringan.**

![Status](https://img.shields.io/badge/status-draft%20%2F%20WIP-orange?style=for-the-badge)
![Course](https://img.shields.io/badge/final%20project-digital%20forensics-blueviolet?style=for-the-badge)
![License](https://img.shields.io/badge/license-TBD-lightgrey?style=for-the-badge)

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white)
![Wireshark](https://img.shields.io/badge/Wireshark-tshark-1679A7?style=flat-square&logo=wireshark&logoColor=white)
![Zeek](https://img.shields.io/badge/Zeek-candidate-555?style=flat-square)
![Suricata](https://img.shields.io/badge/Suricata-candidate-EF3B2D?style=flat-square)
![Docker](https://img.shields.io/badge/Docker-optional-2496ED?style=flat-square&logo=docker&logoColor=white)

</div>

> [!WARNING]
> README ini masih **mentahan**. Scope, tools, dan arsitektur belum final dan bisa berubah total.
> Bagian bertanda `TBD` berarti belum diputuskan.

---

## 📌 Daftar Isi

- [Latar Belakang](#-latar-belakang)
- [Tujuan](#-tujuan)
- [Gambaran Pipeline](#-gambaran-pipeline)
- [Kandidat Tools](#-kandidat-tools)
- [Rencana Struktur Repo](#-rencana-struktur-repo)
- [Quick Start](#-quick-start)
- [Roadmap](#-roadmap)
- [Pertanyaan Terbuka](#-pertanyaan-terbuka)
- [Tim](#-tim)
- [Lisensi](#-lisensi)

---

## 🧭 Latar Belakang

Saat terjadi insiden keamanan (malware, exfiltration, intrusi, dll), lalu lintas jaringan sering jadi salah satu sumber bukti paling lengkap. Masalahnya, analisis PCAP secara manual itu lambat, tidak konsisten, dan sulit direproduksi.

Project ini mencoba membangun **pipeline network forensics** yang membawa data mentah (PCAP / log) sampai menjadi **temuan dan laporan** yang terstruktur, dengan tetap menjaga **integritas bukti** (hashing, chain of custody).

## 🎯 Tujuan

> Masih tentatif — akan dipersempit setelah scope fix.

- [ ] Akuisisi atau ingest file PCAP dengan verifikasi integritas (SHA-256)
- [ ] Parsing & ekstraksi metadata: flow, DNS, HTTP, TLS, file transfer
- [ ] Deteksi aktivitas mencurigakan (rule-based dan/atau heuristik)
- [ ] Rekonstruksi timeline kejadian
- [ ] Ekstraksi artefak (file, kredensial plaintext, IOC)
- [ ] Generate laporan forensik (Markdown / HTML / PDF)

## 🔄 Gambaran Pipeline

```mermaid
flowchart LR
    A[📥 Acquisition<br/>PCAP / live capture] --> B[🔐 Preservation<br/>hash + metadata]
    B --> C[🧩 Parsing<br/>tshark / Zeek]
    C --> D[🔍 Analysis<br/>rules / heuristik / IOC]
    D --> E[🕒 Timeline &<br/>Correlation]
    E --> F[📄 Reporting]
```

| Tahap | Input | Output | Status |
|-------|-------|--------|--------|
| Acquisition | Interface / file `.pcap` | `.pcap` / `.pcapng` | `TBD` |
| Preservation | `.pcap` | Hash + chain of custody log | `TBD` |
| Parsing | `.pcap` | Log terstruktur (JSON / CSV) | `TBD` |
| Analysis | Log terstruktur | Alert / temuan | `TBD` |
| Timeline | Temuan + log | Timeline kronologis | `TBD` |
| Reporting | Semua di atas | Laporan akhir | `TBD` |

## 🧰 Kandidat Tools

Belum dipilih final — ini daftar yang sedang dipertimbangkan:

| Kategori | Kandidat |
|----------|----------|
| Capture | `tcpdump`, `dumpcap`, Wireshark |
| Parsing | `tshark`, Zeek, `pyshark`, `scapy` |
| Deteksi | Suricata, Zeek scripts, YARA, Sigma |
| Ekstraksi artefak | NetworkMiner, `tcpflow`, Zeek file extraction |
| Analisis / visualisasi | Python (pandas), Jupyter, ELK / OpenSearch, Grafana |
| Orkestrasi | Bash / Python CLI, Docker Compose |

## 🗂️ Rencana Struktur Repo

```text
.
├── data/
│   ├── raw/          # PCAP asli (read-only, jangan di-commit)
│   └── processed/    # hasil parsing
├── evidence/         # hash, chain of custody log
├── src/
│   ├── acquire/
│   ├── parse/
│   ├── analyze/
│   └── report/
├── rules/            # Suricata / YARA / Sigma rules
├── notebooks/        # eksplorasi & analisis
├── reports/          # output laporan
├── docs/             # dokumentasi & paper
└── README.md
```

## 🚀 Quick Start

> `TBD` — akan diisi setelah ada implementasi awal.

```bash
# clone
git clone <repo-url>
cd final-project-digital-forensics

# setup (rencana)
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# jalankan pipeline (rencana)
python -m src.pipeline --pcap data/raw/sample.pcap --out reports/
```

## 🗺️ Roadmap

- [ ] **Fase 0 — Scoping:** tentukan studi kasus, dataset, dan tools
- [ ] **Fase 1 — Ingest & Preservation:** load PCAP + hashing + logging
- [ ] **Fase 2 — Parsing:** ekstraksi protokol utama (DNS, HTTP, TLS)
- [ ] **Fase 3 — Analysis:** rules deteksi + ekstraksi IOC
- [ ] **Fase 4 — Timeline & Reporting:** laporan otomatis
- [ ] **Fase 5 — Evaluasi & Dokumentasi:** uji dengan dataset, tulis laporan akhir

## ❓ Pertanyaan Terbuka

Hal-hal yang perlu diputuskan sebelum lanjut:

1. **Studi kasus apa?** Malware C2, data exfiltration, brute force, phishing, atau generic?
2. **Dataset dari mana?** Capture sendiri di lab, atau publik (mis. Malware-Traffic-Analysis.net, CIC-IDS, CTU-13)?
3. **Offline (PCAP) atau real-time (live capture)?**
4. **Seberapa otomatis?** CLI sederhana, dashboard, atau full stack (ELK)?
5. **Output akhir:** tool, laporan investigasi, atau keduanya?

## 👥 Tim

| Nama | Peran |
|------|-------|
| `TBD` | `TBD` |

## 📜 Lisensi

`TBD`

---

<div align="center">
<sub>Final Project — Digital Forensics · Draft v0.1</sub>
</div>
