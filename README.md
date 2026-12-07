# Network Forensics Pipeline

Pipeline forensik jaringan luring untuk mengolah rekaman lalu lintas paket `.pcap` dan `.pcapng` (beserta TLS key log bila tersedia) menjadi linimasa serangan UTC, profil host terdampak, dan laporan investigasi yang tertaut hingga nomor paket. Proyek ini dikerjakan oleh Kelompok 3 sebagai Proyek Akhir (Proyek 5) mata kuliah Digital Forensics (ET234712), Program Studi Sarjana Teknologi Informasi, FTEIC, Institut Teknologi Sepuluh Nopember.

Dokumen perencanaan lengkap tersedia pada [Rencana Proyek Akhir Network Forensics Pipeline.pdf](./Rencana%20Proyek%20Akhir%20Network%20Forensics%20Pipeline.pdf).

## Arsitektur Sistem

Sistem memisahkan lapisan inti deterministik (Zona A) dari lapisan agen triase opsional (Zona B). Modul 1 sampai 5 berjalan penuh secara luring tanpa ketergantungan internet maupun model bahasa. Lapisan 5b hanya membaca artefak hasil ekstraksi dan deteksi secara read-only untuk menyusun korelasi kill-chain MITRE ATT&CK serta tanya jawab forensik interaktif.

```mermaid
flowchart TD
    IN["Bukti Masukan (Read-Only): .pcap / .pcapng + TLS Key Log opsional"]

    subgraph ZA["Zona A: Lapisan Inti Deterministik (Offline-First)"]
        M1["1. Collect (manifest.json)"]
        M3["3. Extract (zeek/*.log, hosts.json, http_objects/, packets.sqlite)"]
        M4["4. Detect (alerts.json)"]
        M5["5. Report (timeline.html, report.pdf)"]
        M2["2. Protect (SHA-256 & chained custody.jsonl)"]

        M1 --> M3 --> M4 --> M5
        M1 -. "hash bukti awal" .-> M2
        M3 -. "hash artefak" .-> M2
        M4 -. "hash alerts" .-> M2
        M2 -. "status LULUS/GAGAL" .-> M5
    end

    subgraph ZB["Zona B: Lapisan 5b Opsional (--ai-mode local | api | off)"]
        AG["5b-1. Forensic Triage Agent (5 tool read-only, maks 8 iterasi)"]
        CV["5b-2. Deterministic Citation Verifier (cek uid, frame.number, IP, SHA-256)"]
        OUT["5b-3. Sintesis Kill-Chain ATT&CK & Q&A (agent_findings.json)"]

        AG --> CV --> OUT
    end

    IN --> M1
    M3 --> AG
    M4 --> AG
    AG -. "agent_trace.jsonl" .-> M2
    M3 -. "acuan verifikasi" .-> CV
    M4 -. "acuan verifikasi" .-> CV
    OUT --> M5
```

Tiga batas keamanan forensik yang dijaga pada seluruh alur:

1. Berkas bukti asli dibuka hanya dalam mode baca dan tidak pernah dimodifikasi; analisis dijalankan pada salinan kerja setelah hash SHA-256 awal tercatat pada `custody.jsonl` yang saling merantai (`prev_hash`) sesuai RFC 3227, lalu diverifikasi ulang pada akhir proses.
2. Seluruh deteksi primer (beacon C2, DNS tunneling, eksfiltrasi data, unduhan berkas eksekusi, dan anomali sertifikat TLS) menggunakan aturan deterministik dengan ambang konfigurasi eksternal sehingga setiap alert tertaut langsung ke `zeek_uid` dan `frame.number`.
3. Lapisan 5b dibatasi pada lima tool read-only (`query_alerts`, `get_host_profile`, `query_zeek`, `lookup_packets`, `get_http_object_meta`) dengan batas maksimum 8 iterasi; setiap sitasi divalidasi ulang oleh Deterministic Citation Verifier sebelum tampil di laporan, seluruh jejak panggilan direkam ke `agent_trace.jsonl` lalu di-hash oleh Modul 2, dan sistem beralih otomatis ke `--ai-mode off` bila Ollama lokal tidak aktif.

## Modul dan Kontrak Data

Antarmuka antarmodul dibekukan berbasis berkas terstruktur agar keempat domain dapat dikembangkan paralel menggunakan fixture uji sebelum integrasi Hari 8.

| Berkas / Direktori | Ditulis Oleh | Dibaca Oleh | Isi Pokok |
|---|---|---|---|
| `manifest.json` | Modul 1 (Collect) | Modul 2, 3, 5 | Format berkas, jumlah paket, rentang waktu UTC, selisih jam lokal, status key log |
| `custody.jsonl` | Modul 2 (Protect) | Modul 5, Verifier | Log append-only berantai hash (`prev_hash`) untuk setiap tindakan dan SHA-256 berkas |
| `zeek/*.log` (JSON) | Modul 3 (Extract) | Modul 4, Lapisan 5b | Log `conn`, `dns`, `http`, `ssl`, dan `files` berformat JSON dengan waktu UTC |
| `hosts.json` | Modul 3 (Extract) | Modul 4, 5, Lapisan 5b | Korelasi IP, MAC, nama host (DHCP/NetBIOS/Kerberos), dan daftar User-Agent |
| `http_objects/` | Modul 3 (Extract) | Modul 4, Lapisan 5b | Objek HTTP/HTTPS terekspor berekstensi netral `.bin.quarantine` beserta metadata dan SHA-256 |
| `packets.sqlite` | Modul 3 (Extract) | Modul 4, Lapisan 5b | Indeks paket (`frame.number`, waktu UTC, IP/port, protokol) hasil satu lintasan `tshark` |
| `alerts.json` | Modul 4 (Detect) | Modul 5, Lapisan 5b | Daftar alert deterministik berisi jenis, skor, alasan, kandidat ATT&CK, `zeek_uid`, dan `frame.number` |
| `agent_trace.jsonl` | Lapisan 5b (Agent) | Modul 2, Audit | Jejak lengkap setiap panggilan tool, argumen, ringkasan hasil, dan stempel UTC |
| `agent_findings.json` | Lapisan 5b (Verifier) | Modul 5 (Report) | Narasi kill-chain ATT&CK dengan sitasi terverifikasi serta catatan klaim tertolak |
| `timeline.html`, `report.pdf` | Modul 5 (Report) | Analis dan Penguji | Dasbor linimasa UTC luring dengan filter Wireshark siap salin dan laporan PDF otomatis |

## Antarmuka CLI dan Pembangkitan Dokumen

Status implementasi pipeline saat ini berada pada tahap desain dan penyiapan skema (Hari 1-2). Paket `src/nfp/` belum diimplementasikan; perintah CLI di bawah mendokumentasikan antarmuka target yang akan diintegrasikan pada Hari 8:

```bash
# 1. Jalankan pipeline (rencana CLI; default --ai-mode local, fallback otomatis ke off bila Ollama mati)
python -m nfp run --pcap evidence/case.pcapng --keylog evidence/sslkeys.log --out cases/case_01 --ai-mode local

# 2. Verifikasi integritas bukti asli dan rantai hash custody.jsonl secara mandiri
python -m nfp verify --case cases/case_01

# 3. Tanya jawab forensik berbasis bukti terverifikasi atas direktori kasus
python -m nfp ask --case cases/case_01 --query "Host mana yang pertama mengunduh payload?"
```

Perintah yang sudah aktif pada repositori saat ini adalah pembangkitan ulang PDF proposal dari sumber Python ReportLab (memerlukan Python 3.11+, paket `reportlab`, serta font lokal Poppins dan Consolas pada Windows):

```bash
python scripts/build_proposal_pdf.py
```

## Perangkat dan Lingkungan Pengembangan

Pengembangan utama dan pengujian dijalankan secara lokal di laptop anggota menggunakan Docker (atau WSL2 pada Windows) dengan versi perangkat yang dibekukan:

- Python 3.11+ sebagai bahasa orkestrasi, detektor aturan, verifikator sitasi, dan pembuat laporan (`Jinja2`, `ReportLab`, `sqlite3`, `hashlib`).
- Zeek dalam mode luring dengan keluaran JSON (`LogAscii::use_json=T`) untuk ekstraksi log protokol.
- `tshark` dan `capinfos` dari paket Wireshark untuk validasi metadata capture, dekripsi TLS melalui `tls.keylog_file`, ekspor objek HTTP, dan pembangunan indeks `packets.sqlite`.
- Ollama lokal (misalnya `qwen2.5:7b` atau `llama3.1:8b`) sebagai backend bawaan `--ai-mode local` agar metadata bukti tidak keluar dari perangkat analis; mode `api` bersifat opt-in hanya untuk sampel publik non-sensitif.

Mesin virtual gratis Azure for Students (B1s, B2pts v2, B2ats v2) hanya memiliki RAM 1 GiB, sehingga tidak cukup untuk ekstraksi Zeek atas rekaman puluhan megabita maupun inferensi Ollama lokal. VM Azure hanya digunakan untuk uji cadangan ringan dan selalu dihentikan lewat portal Azure (Stop/Deallocate) agar kuota kredit tidak terus berkurang.

## Struktur Repositori

Struktur di bawah adalah tata letak target yang dibakukan untuk pengembangan empat domain paralel (direktori `scripts/` dan dokumen proposal sudah tersedia pada repositori saat ini):

```text
network-forensics-fp-kelompok3-fordig/
  src/nfp/
    cli.py                 # Orkestrator CLI: nfp run, verify, ask (Nisrina)
    collect/               # Modul 1: magic, capinfos, salinan kerja, manifest.json (Atha)
    protect/               # Modul 2: SHA-256, chained custody.jsonl, verify (Nisrina)
    extract/               # Modul 3: Zeek JSON, tshark TLS, hosts.json, packets.sqlite (Atha)
    detect/                # Modul 4: 4 detektor aturan -> alerts.json (Oscaryavat)
    report/                # Modul 5: timeline.html luring & report.pdf (Nisrina)
    agent/                 # Lapisan 5b: 5 tool read-only, ReAct loop, Citation Verifier (Arya)
  configs/                 # detectors.yaml, allowlist.yaml
  schemas/                 # Skema JSON kontrak antarmodul & fixture uji
  tests/
    unit/                  # Uji unit tiap modul
    eval/                  # Generator PCAP sintetis & evaluasi answer_key.yaml (Oscaryavat)
  scripts/
    build_proposal_pdf.py  # Skrip pembangkit PDF rencana proyek akhir
  docs/                    # Ringkasan teknis satu halaman per domain modul
  Dockerfile               # Lingkungan seragam: Python 3.11+, Zeek, tshark, capinfos (Atha)
```

## Tim Penyusun (Kelompok 3)

Beban implementasi dan pengujian dibagi merata (~25% per anggota) ke dalam empat domain yang ortogonal dengan skema telaah silang melingkar melalui pull request:

| No. | Nama Lengkap | NRP | Domain Modul (~25% Beban) | Peran Telaah Silang |
|---|---|---|---|---|
| 1 | Mochammad Atha Tajuddin | `5027241093` | Modul 1 (Collect) & Modul 3 (Extract): `src/nfp/collect/`, `src/nfp/extract/`, `Dockerfile` | Menelaah Modul 4 (Detect & Evaluasi Ground Truth) |
| 2 | Oscaryavat Viryavan | `5027241053` | Modul 4 (Detect) & Evaluasi Ground Truth: `src/nfp/detect/`, `configs/detectors.yaml`, `tests/eval/` | Menelaah Lapisan 5b (Forensic Triage Agent) |
| 3 | Nisrina Atiqah Dwiputri Ridzki | `5027231075` | Modul 2 (Protect), Modul 5 (Report) & CLI: `src/nfp/protect/`, `src/nfp/report/`, `src/nfp/cli.py` | Menelaah Modul 1 & 3 (Collect & Extract) |
| 4 | Arya Bisma Putra Refman | `5027241036` | Lapisan 5b (Forensic Triage Agent & Citation Verifier): `src/nfp/agent/`, `nfp ask` | Menelaah Modul 2 & 5 (Protect & Report) |

Alokasi di atas merupakan pembagian awal Kelompok 3 pada tahap perencanaan dan dapat disesuaikan berdasarkan kesepakatan tim sebelum pembekuan implementasi.

## Jadwal Pelaksanaan dan Keamanan Data Uji

Pengembangan mengikuti linimasa sepuluh hari menuju evaluasi akhir:

1. Hari 1-2: finalisasi arsitektur, inisialisasi repositori, pengunduhan minimal lima latihan dari Malware-Traffic-Analysis.net beserta penyusunan `answer_key.yaml`, pembangunan `Dockerfile`, dan pembekuan skema JSON/SQLite serta fixture contoh.
2. Hari 3-7: pembangunan paralel pada cabang per domain (`feat/m1-m3-collect-extract`, `feat/m4-detect-eval`, `feat/m2-m5-protect-report`, `feat/l5b-triage-agent`), pengujian unit, penyusunan catatan satu halaman per domain, dan telaah silang pull request.
3. Checkpoint Week 15: pemeriksaan bukti eksekusi setiap modul pada data latihan.
4. Hari 8-10: integrasi end-to-end menjadi satu perintah CLI, pengujian matriks sepuluh kasus (termasuk uji sabotase, tanpa key log, holdout, Citation Verifier, dan fallback luring `--ai-mode off`), penyetelan ambang, penulisan laporan akhir, tag rilis `v1.0`, dan gladi bersih demonstrasi.
5. Week 16: demonstrasi langsung pada berkas bukti publik baru serta pemaparan rancangan dan kode oleh tiap anggota Kelompok 3.

Arsip rekaman dari Malware-Traffic-Analysis.net dibagikan dalam ZIP berpassword dan objek HTTP yang diekspor dapat berisi malware aktif. Seluruh ekstraksi dan pengujian dilakukan di dalam mesin virtual atau kontainer terisolasi tanpa akses jaringan keluar, berkas terekspor disimpan dengan ekstensi netral `.bin.quarantine` tanpa izin eksekusi, dan tidak ada objek hasil ekspor yang pernah dijalankan.
