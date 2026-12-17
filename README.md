<p align="left">
  <img src="./docs/assets/logo-its-banner.png" alt="Institut Teknologi Sepuluh Nopember" height="58">
</p>

# Network Forensics Pipeline

Pipeline forensik jaringan luring dan hibrida cloud untuk mengolah rekaman lalu lintas paket `.pcap` dan `.pcapng` (beserta TLS key log opsional) menjadi linimasa serangan UTC, profil host terdampak, artefak Proof-Carrying STIX 2.1, dan laporan PDF DFIR korporat 11 bagian (tipografi Google Sans) yang tertaut hingga nomor paket. Proyek ini dikerjakan oleh Kelompok 3 sebagai Proyek Akhir (Proyek 5) mata kuliah Digital Forensics (`ET234712`), Program Studi Sarjana Teknologi Informasi, FTEIC, Institut Teknologi Sepuluh Nopember.

- **Pratinjau Web Studio Online (GitHub Pages):** [https://aryarefman.github.io/network-forensics-studio/](https://aryarefman.github.io/network-forensics-studio/) (mode pratinjau statis read-only berisi 7 kasus terverifikasi, log terminal Azure tersanitasi, dan berkas `report.pdf` Google Sans serta `timeline.html` siap buka; jalankan `python -m nfp web` di perangkat lokal untuk analisis PCAP baru, inferensi Ollama lokal, dan koneksi live Azure).
- **Dokumen Perencanaan:** [Rencana Proyek Akhir Network Forensics Pipeline.pdf](./docs/Rencana%20Proyek%20Akhir%20Network%20Forensics%20Pipeline.pdf).

## Ekosistem Teknologi & Standar Forensik

Seluruh ikon merek di bawah ini disimpan lokal secara luring pada `./docs/assets/logos/` dan `src/nfp/web/static/logos/` tanpa ketergantungan CDN eksternal:

| Logo | Teknologi / Standar | Peran pada Pipeline |
|---|---|---|
| <img src="./docs/assets/logos/its.png" height="22" alt="Institut Teknologi Sepuluh Nopember"> | **FTEIC ITS (Kelompok 3)** | Identitas institusional pada sampul laporan DFIR `report.pdf` dan tajuk Web Studio |
| <img src="./docs/assets/logos/azure.svg" height="22" alt="Microsoft Azure"> | **Microsoft Azure** | Brankas bukti WORM 20 hari (`stnfpkel3ev1212`), Event Grid, Container Apps Job `job-nfp`, Workbench ACI `wb-*`, dan telemetri live ARM |
| <img src="./docs/assets/logos/wireshark.svg" height="22" alt="Wireshark"> | **Wireshark / `tshark`** | Dekripsi TLS via `SSLKEYLOGFILE`, ekspor objek HTTP, pembuatan indeks `packets.sqlite`, dan filter verifikasi paket |
| <img src="./docs/assets/logos/zeek.png" height="22" alt="Zeek"> | **Zeek + JA4** | Ekstraksi log protokol JSON (`conn`, `dns`, `http`, `ssl`, `files`) dan sidik jari TLS JA4 di worker cloud & lokal |
| <img src="./docs/assets/logos/ollama.svg" height="22" alt="Ollama"> | **Ollama (Loopback)** | Runtime inferensi lokal privat (`127.0.0.1:11434`) untuk Lapisan 5b tanpa mengirim bukti ke API cloud eksternal |
| <img src="./docs/assets/logos/qwen.svg" height="22" alt="Qwen"> | **Qwen 2.5 (`7b` / `1.5b`)** | Model lokal pilihan kandidat sitasi Lapisan 5b dengan fallback otomatis ke mode aturan luring (`off`) |
| <img src="./docs/assets/logos/python.svg" height="22" alt="Python"> | **Python 3.11+** | Orkestrasi CLI & pipeline, ekstraktor streaming `python-fallback`, detektor aturan, Citation Verifier, ReportLab PDF, dan Web Studio |
| <img src="./docs/assets/logos/sqlite.svg" height="22" alt="SQLite"> | **SQLite (Read-Only)** | Indeks paket 12 kolom (`packets.sqlite`) dibuka dengan `mode=ro&immutable=1` untuk korelasi `frame.number` dan `zeek_uid` |
| <img src="./docs/assets/logos/docker.svg" height="22" alt="Docker"> | **Docker / GHCR** | Container image worker Debian slim (`ghcr.io/atoktajuddin/nfp`) dan workbench audit `wb-*` yang identik lintas lingkungan |
| <img src="./docs/assets/logos/githubactions.svg" height="22" alt="GitHub Actions"> | **GitHub Actions (OIDC)** | Validasi skema `rules/`, build + smoke test image worker/workbench, dan deploy otomatis ke Azure lewat PR ter-approve |
| <img src="./docs/assets/logos/mitre-attack.svg" height="22" alt="MITRE ATT&CK"> | **MITRE ATT&CK** | Pemetaan taktik dan teknik (`T1071.001`, `T1059.001`, `T1105`, `T1036`, `T1071.004`, `T1041`) pada alert, kill-chain, dan matriks laporan |
| <img src="./docs/assets/logos/stix.svg" height="22" alt="OASIS STIX 2.1"> | **OASIS STIX 2.1 + RFC 3161** | Ekspor intelijen ancaman Proof-Carrying (`x_nfp_evidence.digest`, `frame_sha256`) dan stempel waktu kriptografis `.tsr` |

## Arsitektur Sistem, Peran Hibrida & Mode Ganda (Web | Terminal Azure)

Arsitektur proyek memisahkan secara tegas **lapisan inti deterministik (Zona A)** dari **lapisan agen triase AI opsional (Zona B)**, serta membagi peran komputasi antara **Azure Cloud** (`job-nfp` + `wb-*`) dan **Web Studio + Ollama Lokal**:

| Lingkungan | Komponen Utama | Peran Forensik |
|---|---|---|
| **Azure Cloud** (`stnfpkel3ev1212`, Subscription `efcd4c84-c375-46a9-8f97-83aaa0376f84`, `rg-nfp-app` & `rg-nfp-evidence`) | Blob `evidence` (WORM 20 hari, Indonesia Central), Event Grid, Queue `nfp-jobs`, Container Apps Job `job-nfp` (East Asia, Zeek+JA4, `tshark`, STIX 2.1, RFC 3161 TSA), Blob `cases`, Workbench ACI on-demand `wb-arya`/`wb-atha`/`wb-nisrina`/`wb-oscar` | Brankas bukti immutable 20 hari, pemrosesan otomatis scale-to-zero di cloud (`job-nfp`), terminal investigasi dan audit sesi `wb-*`, serta arsip hasil tim (`run.log`, `.stix.json`, `.tsr`) |
| **Web Studio Lokal V3** (`python -m nfp web`) + **Ollama Lokal** (`127.0.0.1:11434`) | Kanvas alur node interaktif dengan toggle **Mode Web** vs **Mode Terminal Azure**, jembatan telemetri live Azure ARM (`rg-nfp-app`, `job-nfp`, `wb-*`, `run.log`), pop-up `Tanya AI Forensik`, konektor Azure DPAPI, `qwen2.5:7b` / `qwen2.5:1.5b` | Investigasi visual luring tanpa ketergantungan internet, inspeksi berdampingan antara tampilan visual Web dan keluaran terminal Azure/CLI nyata pada tiap tahap, serta inferensi AI privat tanpa biaya API cloud eksternal |

Gambar [rancangan target awal](./docs/azure-architecture.png) masih memuat portal Container Apps dan VM uji yang belum dibangun. Keputusan desain arsitektur dicatat pada [Architecture Decision Records](./docs/adr/README.md).

```mermaid
flowchart TD
    IN["Bukti Masukan (Read-Only): .pcap / .pcapng (wajib) + TLS Key Log (opsional)"]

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

    subgraph ZB["Zona B: Lapisan 5b Opsional (--ai-mode local | off)"]
        AG["5b-1. Forensic Triage Agent (5 tool read-only, maks 8 iterasi)"]
        CV["5b-2. Deterministic Citation Verifier (cek uid, frame.number, IP, SHA-256)"]
        OUT["5b-3. Sintesis Kill-Chain ATT&CK & Diagnostik Mismatch (agent_findings.json)"]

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

1. Berkas bukti asli dibuka hanya dalam mode baca (read-only) dan tidak pernah dimodifikasi; analisis berjalan pada salinan kerja (`working/evidence.*`) setelah hash SHA-256 awal tercatat di `custody.jsonl` yang saling merantai (`prev_hash`, `entry_hash`) sesuai RFC 3227, lalu diverifikasi ulang (`evidence_rechecked`) sebelum `case_closed`.
2. Seluruh deteksi primer (Beacon C2, DNS tunneling dengan pengecualian kueri SRV Active Directory, eksfiltrasi data, unduhan berkas eksekusi, anomali sertifikat/JA4 TLS, serta komunikasi C2/staging HTTP `http_c2`) memakai aturan deterministik berambang eksternal (`rules/detectors.json` dan `rules/ja4_watchlist.json`) sehingga setiap alert tertaut langsung ke `zeek_uid` dan `frame.number`.
3. Lapisan 5b dibatasi pada lima tool read-only (`query_alerts`, `get_host_profile`, `query_zeek`, `lookup_packets`, `get_http_object_meta`) dengan batas maksimum 8 panggilan; setiap klaim divalidasi ulang oleh Deterministic Citation Verifier sebelum tampil di laporan, klaim yang tidak cocok dikarantina beserta bukti kontras (`mismatch`), jejak panggilan dicatat di `agent_trace.jsonl`, dan sistem beralih otomatis ke `--ai-mode off` bila Ollama lokal tidak aktif.

### Masukan Bukti: PCAP/PCAPNG (Wajib) dan TLS Key Log (Opsional)

- **Berkas Capture (`.pcap` atau `.pcapng`, wajib):** Pipeline membaca header magic secara streaming (`.pcap` mikrodetik/nanodetik LE/BE dan `.pcapng` termasuk blok SHB/IDB/EPB/DSB) tanpa memuat seluruh file ke RAM.
- **TLS Key Log (`--keylog` / `SSLKEYLOGFILE`, opsional):** Diperlukan hanya bila analis ingin mendekripsi payload HTTPS (TLS 1.2 ECDHE / TLS 1.3) menggunakan kunci sesi `CLIENT_RANDOM` / `CLIENT_TRAFFIC_SECRET_0` atau Decryption Secrets Block (`0x0000000A`) yang tertanam di `.pcapng`. Tanpa key log, pipeline tetap berjalan penuh mengekstrak `conn.log`, `dns.log`, `http.log`, `ssl.log` (SNI, versi TLS, anomali sertifikat, JA4), `files.log`, `hosts.json`, dan `packets.sqlite`.

## Bukti Keberhasilan Setiap Tahap Pipeline

Setiap tahap pipeline menghasilkan artefak terverifikasi hash dengan kriteria lulus yang diuji otomatis:

1. **Modul 1 (Collect):** Validasi magic `.pcap`/`.pcapng`, deteksi DSB (`pcapng_dsb`), validasi key log eksternal opsional, perhitungan SHA-256 streaming, penyalinan ke `working/evidence.<ext>` sesudah pencatatan bukti asli, dan penulisan `manifest.json`.
2. **Modul 2 (Protect):** Pencatatan `evidence_registered`, `artifact_registered` tiap tahap, `evidence_rechecked` wajib sebelum `case_closed`, proteksi handle tertutup, dan pemeriksaan mandiri `nfp verify --head` (0 masalah, 0 peringatan).
3. **Modul 3 (Extract):** Deteksi runtime otomatis (`auto|native|docker|wsl|python`) dengan Zeek JSON + `tshark` maupun fallback streaming pure-Python (`python-fallback`) menghasilkan `zeek/{conn,dns,http,ssl,files}.log`, `hosts.json`, objek karantina `http_objects/*.bin.quarantine` + `index.json`, dan indeks SQLite 12 kolom `packets.sqlite`.
4. **Modul 4 (Detect):** Eksekusi lima detektor deterministik (`c2_beacon`, `dns_tunneling` bebas false positive SRV Active Directory, `data_exfiltration`, `executable_download`/`tls_anomaly`, dan `http_c2` untuk Direct-IP C2, scripting/LOLBin User-Agent & recon AV, serta unduhan berkamuflase MIME) terhadap `rules/detectors.json` dan `rules/ja4_watchlist.json` (bebas JA4 peramban Chrome) menghasilkan `alerts.json` berstempel waktu UTC mikrodetik, endpoint IPv4/IPv6 tervalidasi, dan pemetaan `frame.number`.
5. **Lapisan 5b (Forensic Triage Agent & Citation Verifier):** Penyusunan kill-chain MITRE ATT&CK dan tanya jawab forensik dengan verifikasi sitasi ketat (`schemas/agent_findings.schema.json`). Klaim yang tidak konsisten (misalnya salah nomor frame atau salah koneksi Zeek) ditolak otomatis dengan diagnostik terstruktur (`mismatch.checks_failed`, `expected` vs `observed`) tanpa menampilkan teks bebas model.
6. **Modul 5 (Report Korporat PDF 11 Bagian & Timeline HTML):** Pembangkitan `timeline.html` luring (`Content-Security-Policy: default-src 'none'`) dan `report.pdf` berstandar DFIR korporat 11 bagian (Mandiant / Unit 42 / The DFIR Report / SANS FOR572 / NIST SP 800-86 / RFC 3227) dalam tipografi lokal **Google Sans** & **Google Sans Code** (SIL OFL-1.1): sampul editorial asimetris berlogo ITS (`TLP:AMBER`), Executive Summary BLUF + Matriks Risiko 4 Tingkat, Ruang Lingkup & Master Evidence Table, Siklus Serangan + Grafik Linimasa Vektor + Matriks MITRE ATT&CK, Profil Lalu Lintas & Distribusi Protokol Zeek, Inventaris Host & Objek HTTP Karantina, Rincian Temuan + Packet Proof + perintah `tshark`, Audit Lapisan 5b + Tabel Klaim Dikarantina, Playbook Kontainmen 3 Horizon + Detection Engineering Suricata, Lampiran A IOC Ter-defang (`[.]`, `hxxp://`) + STIX 2.1, dan Lampiran B Chain of Custody RFC 3227 bernomor.
7. **Web Studio Lokal V3, Mode Ganda & Azure ARM Bridge:** Antarmuka lokal (`python -m nfp web`) bergaya studio editorial menampilkan kanvas node berjangkar port SVG, toggle **Mode Web** vs **Mode Terminal Azure** pada setiap langkah pipeline & inspektor (menampilkan perintah `nfp`/`az`/`wb`, `run.log` worker `job-nfp`, dan log container `wb-arya` secara nyata), pop-up langsung `Tanya AI Forensik`, telemetri live Azure ARM (`GET /api/azure/workbench`), auto-connect DPAPI, impor/verifikasi STIX 2.1, serta unggah bukti WORM dengan konfirmasi eksplisit.

### Cuplikan Antarmuka Web Studio V3 (Mode Web & Mode Terminal Azure)

![Kanvas alur pipeline interaktif Web Studio V3](./docs/screenshots/web-studio-canvas.png)

*Kanvas node Web Studio V3 (`Mode Web`) bertipografi Google Sans dan logo merek asli menampilkan ringkasan vital kasus, status setiap modul, cabang `Terverifikasi` vs `Ditolak` pada Citation Verifier, linimasa UTC, dan panel inspektor artefak nyata.*

![Mode Terminal Azure pada Web Studio V3 menampilkan log worker job-nfp dan workbench](./docs/screenshots/web-studio-terminal-azure.png)

*Toggle `Mode Terminal Azure` menyajikan keluaran terminal forensik nyata per tahap: perintah CLI `nfp`/`az`/`wb`, `run.log` eksekusi worker `job-nfp`, dan tail log container `wb-arya` yang tersanitasi.*

![Asisten pop-up Tanya AI Forensik dengan diagnostik mismatch](./docs/screenshots/web-studio-ai-popup.png)

*Asisten pop-up `Tanya AI Forensik` terbuka langsung dari tombol mana saja di studio, menampilkan jawaban terverifikasi, filter Wireshark siap salin, serta alasan penolakan spesifik ketika sitasi bertabrakan dengan bukti.*

![Tampilan Azure Vault dengan telemetri live ARM, tombol Hubungkan Azure, dan unggah WORM](./docs/screenshots/web-studio-azure-worm.png)

*Halaman `Azure & Kasus` menampilkan status autentikasi nyata (`stnfpkel3ev1212`), telemetri live `rg-nfp-app` (`job-nfp-dcq2v`, 4 workbench `wb-*`, rule aktif `cases/_config/`), penjelajah kasus STIX/TSR, dan formulir unggah bukti berpenjaga konfirmasi WORM 20 hari.*

### Cuplikan Laporan PDF Korporat DFIR 11 Bagian (Google Sans)

| Halaman Sampul Editorial & Kontrol Dokumen | Profil Lalu Lintas, Host & Temuan Teknis | Audit Lapisan 5b & Klaim Dikarantina |
|---|---|---|
| ![Sampul laporan PDF korporat Google Sans](./docs/screenshots/report-pdf-cover.png) | ![Profil lalu lintas dan temuan teknis PDF Google Sans](./docs/screenshots/report-pdf-findings.png) | ![Tabel audit klaim dikarantina PDF Google Sans](./docs/screenshots/report-pdf-quarantine.png) |

## Hasil Benchmark 5 PCAP Publik, Kasus Cloud Azure & Pengujian Otomatis

Seluruh pipeline (`Collect -> Protect -> Extract -> Detect -> Lapisan 5b -> Report -> Verify`) telah dijalankan dan diverifikasi pada lima rekaman lalu lintas publik nyata (engine `python-fallback` + detektor V3 + PDF Google Sans 11 bagian) serta satu kasus impor live dari Azure Blob Vault:

| No. | Berkas / Kasus | Sumber | Format & Ukuran | Paket / Host / Objek | Alert Modul 4 (V3) | Hasil Lapisan 5b (Citation Verifier) | PDF Google Sans & Integritas |
|---|---|---|---|---|---|---|---|
| 1 | `2023-07-Unit42-Wireshark-quiz.pcap` | Palo Alto Unit 42 / MTA | `pcap`, `1.42 MB` | `2.497` pkt / `29` host / `3` objek HTTP | `2` (`http_c2`: `623start.site` PowerShell/AV recon `T1071.001, T1059.001` & `guiatelefonos.com/data/czx.jpg` masquerade `T1105, T1036`; `0` FP AD SRV) | `2` lulus / `0` ditolak | `8` hlm, `verify_case` & `verify_handoff` `LULUS` |
| 2 | `ctu13-malware-http.pcap` | Stratosphere Lab CTU-13 | `pcap`, `3.5 KB` | `20` pkt / `2` host / `1` objek HTTP | `1` (`http_c2`: `POST 45.9.74.78/c2sock`, `TeslaBrowser/5.5`, `T1071.001`) | `1` lulus / `0` ditolak | `6` hlm, `verify_case` & `verify_handoff` `LULUS` |
| 3 | `wireshark.pcapng` | Wireshark SampleCaptures | `pcapng`, `301 KB` | `1.095` pkt / `1` host / `70` baris `ssl.log` | `4` (`tls_anomaly`) | `4` lulus / `0` ditolak | `7` hlm, `verify_case` & `verify_handoff` `LULUS` |
| 4 | `cve-2014-0160-heartbleed.pcap` | CVE-2014-0160 OpenSSL Heartbleed | `pcap`, `22 KB` | `23` pkt / `2` host / `0` objek | `1` (`tls_anomaly`) | `1` lulus / `0` ditolak | `6` hlm, `verify_case` & `verify_handoff` `LULUS` |
| 5 | `m57-patents-http.pcap` | Digital Corpora M57-Patents | `pcap`, `218 KB` | `227` pkt / `2` host / `1` objek HTTP | `0` alert (True Negative: lalu lintas Windows Update normal `download.windowsupdate.com`) | `0` alert (triase bersih) | `6` hlm, `verify_case` & `verify_handoff` `LULUS` |
| 6 | `azure-arya-5b-quickstart` | Azure Cloud (`stnfpkel3ev1212`, `job-nfp-dcq2v`) | Impor Blob `cases/` + `evidence/` | Bundel STIX 2.1 + `.tsr` RFC 3161 + `run.log` + PCAP bukti | Terverifikasi `verify_stix_bundle()` (`valid=True`, digest sighting & `frame_sha256` cocok) | Tersedia untuk inspeksi Web Studio & Mode Terminal Azure | `verify_stix_bundle` `LULUS` |

Hasil rangkaian pengujian otomatis pada cabang integrasi (**145 uji otomatis lulus 100%**):

- **Uji Unit (`tests/unit`):** `135` tes lulus (`OK`), mencakup Modul 1-5, Lapisan 5b, konektor Azure ARM/Blob/STIX/WORM, perbaikan workbench, Web Studio V3, dan ekspor statis GitHub Pages.
- **Evaluasi Ground Truth (`tests/eval`):** `2` tes lulus (`OK`), `evaluate.py --synthetic`: `TP=2 FP=0 FN=0 | Precision=1.00 Recall=1.00 F1=1.00`.
- **Uji Integrasi & E2E (`tests/integration`):** `8` tes lulus (`OK`), termasuk eksekusi E2E PCAP nyata sampai `nfp verify --head`, `verify_handoff()`, validasi `schemas/agent_findings.schema.json`, dan `nfp ask --head`.
- **Validasi Rule (`rules/`):** `python .github/scripts/validate_rules.py rules` lulus untuk `rules/detectors.json` dan `rules/ja4_watchlist.json` dengan `0` peringatan.

## Panduan Koneksi Azure Tim & Antarmuka CLI

### Akses Portal Azure & CLI Tim (`@student.its.ac.id`)

1. Buka [portal.azure.com](https://portal.azure.com) dan login dengan akun **`@student.its.ac.id`**.
2. Pilih direktori **Institut Teknologi Sepuluh Nopember** lalu pastikan filter subscription aktif pada **`efcd4c84-c375-46a9-8f97-83aaa0376f84`**.
3. Resource tim berada di dua resource group: **`rg-nfp-app`** (Container Apps Job `job-nfp`, Log Analytics `log-nfp`, Workbench `wb-*`) dan **`rg-nfp-evidence`** (Storage Account **`stnfpkel3ev1212`** berisi container `evidence` dan `cases`, serta Event Grid & Queue `nfp-jobs`).

Untuk menghubungkan laptop ke `stnfpkel3ev1212` satu kali (tersimpan otomatis di DPAPI Windows sehingga Web Studio dan CLI langsung terhubung pada sesi berikutnya):

```powershell
$env:PYTHONPATH = "src"

# Opsi A: Login interaktif Entra ID terintegrasi (menyimpan cache DPAPI lokal di ~/.nfp/azure_auth_record.json)
python -m nfp azure login --account stnfpkel3ev1212
python -m nfp azure status --account stnfpkel3ev1212
python -m nfp azure list --account stnfpkel3ev1212
python -m nfp azure logout --account stnfpkel3ev1212

# Opsi B: Melalui Azure CLI resmi (otomatis terdeteksi oleh DefaultAzureCredential)
az login
az account set --subscription efcd4c84-c375-46a9-8f97-83aaa0376f84
```

Pengguna juga dapat mengklik tombol **`Hubungkan Azure (@student.its.ac.id)`** langsung pada tab **`Azure & Kasus`** di Web Studio lokal (`python -m nfp web`).

### Ringkasan Perintah CLI (`python -m nfp`)

Selama belum ada paket instalasi, set `PYTHONPATH=src` sebelum menjalankan `python -m nfp`:

```powershell
$env:PYTHONPATH = "src"

# 1. Jalankan pipeline penuh pada berkas PCAP/PCAPNG nyata
python -m nfp run --pcap evidence/case.pcapng --keylog evidence/sslkeys.log --out cases/case_01 --ai-mode local

# 2. Jalankan ulang Modul 4 (Detect) saja pada direktori kasus terbuka
python -m nfp detect --case cases/case_01 --config rules/detectors.json --watchlist rules/ja4_watchlist.json --register

# 3. Verifikasi integritas bukti asli, artefak, dan rantai hash custody.jsonl
python -m nfp verify --case cases/case_01 --head <sha256_akhir>

# 4. Bangkitkan ulang timeline.html dan report.pdf (pakai --out untuk kasus tertutup)
python -m nfp report --case cases/case_01 --out cases/case_01-report

# 5. Triase kill-chain Lapisan 5b dan tanya jawab forensik berbasis sitasi terverifikasi
python -m nfp triage --case cases/case_01 --ai-mode off
python -m nfp ask --case cases/case_01 --query "Host mana yang pertama mengunduh payload?" --ai-mode local --head <sha256_akhir>

# 6. Kelola koneksi Azure Blob Storage (status, login, logout, list)
python -m nfp azure status --account stnfpkel3ev1212

# 7. Buka antarmuka Web Studio lokal (default http://127.0.0.1:8765)
python -m nfp web --cases-dir cases --storage-account stnfpkel3ev1212 --open

# 8. Bangun bundel pratinjau statis Web Studio untuk GitHub Pages (tersanitasi, tanpa token/path lokal)
python scripts/export_static_site.py --cases-dir cases --out dist-pages
```

### Pengujian dan Validasi Lokal

```powershell
$env:PYTHONPATH = "src"

# Validasi skema dan rentang aturan di rules/
python .github/scripts/validate_rules.py rules

# Uji unit, evaluasi ground truth (TP/FP/FN/Precision/Recall/F1), dan integrasi
python -m unittest discover -s tests/unit
python -m unittest discover -s tests/eval
python -m unittest discover -s tests/integration
python tests/eval/evaluate.py --synthetic

# Uji cepat Lapisan 5b pada data sintetis tanpa PCAP
$caseDir = python scripts/demo_agent.py
python -m nfp triage --case $caseDir --ai-mode off
python -m nfp ask --case $caseDir --query "frame 7" --ai-mode off
```

Mode `local` menghubungi Ollama di loopback (`127.0.0.1:11434`, mencoba `qwen2.5:7b` lalu `qwen2.5:1.5b` saat HTTP 404 atau timeout; dapat diatur melalui `NFP_OLLAMA_MODEL` dan `NFP_OLLAMA_TIMEOUT`) dan kembali otomatis ke aturan luring (`off`) bila Ollama tidak aktif. Mode `api` selalu beralih ke `off` karena API eksternal dinonaktifkan.

Untuk membangkitkan ulang PDF proposal dari sumber Python ReportLab:

```bash
python scripts/build_proposal_pdf.py
```

## Deployment Azure

Pemrosesan di cloud bersifat **event-driven**: unggah PCAP ke blob `evidence` otomatis memicu analisis. Bila tidak ada kasus, worker turun ke nol replika sehingga kredit tidak terpakai. Perubahan kode dan rule dari tim masuk ke Azure hanya lewat pull request yang sudah di-approve.

```mermaid
flowchart LR
    subgraph GH["GitHub"]
        PR["Pull Request anggota<br/>rules/ · worker/ · src/nfp/"]
        GA["GitHub Actions<br/>rules.yml · worker.yml"]
        PR -- "approve CODEOWNERS<br/>+ merge ke main" --> GA
    end
    GHCR["GHCR (private)<br/>ghcr.io/atoktajuddin/nfp:sha-commit"]

    subgraph AZID["Azure · Indonesia Central (data)"]
        subgraph RGE["rg-nfp-evidence"]
            EV["Blob evidence<br/>immutable 20 hari (WORM)"]
            EG["Event Grid<br/>BlobCreated"]
            Q["Storage Queue<br/>nfp-jobs"]
            CS["Blob cases<br/>hasil per kasus + _config/"]
        end
        LOG["Log Analytics log-nfp<br/>(rg-nfp-app)"]
    end
    subgraph AZEA["Azure · East Asia (compute, rg-nfp-app)"]
        JOB["Container Apps Job job-nfp<br/>env cae-nfp-wp · Debian slim<br/>Zeek+JA4 · tshark · 2 vCPU / 4 GiB<br/>scale-to-zero"]
    end

    AN["Analis"] -- "unggah evidence/case-id/file.pcap" --> EV
    EV --> EG --> Q
    Q -- "KEDA polling 60 dtk" --> JOB
    JOB -- "baca (read-only)" --> EV
    JOB -- "tulis hasil" --> CS
    JOB -. "log" .-> LOG
    GA -- "build + push" --> GHCR
    GHCR -- "pull image" --> JOB
    GA -- "OIDC: upload rules" --> CS
    GA -- "OIDC: update image" --> JOB
```

### Sumber daya (Terraform, folder `infra/`)

Semua resource berada di `var.location` (Indonesia Central), **kecuali** environment dan job Container Apps yang memakai `var.compute_location` (East Asia) karena keterbatasan kapasitas region Indonesia Central (`ManagedEnvironmentCapacityError`). Bukti tetap disimpan di Indonesia Central.

| Resource Group | Nama | Fungsi |
|---|---|---|
| `rg-nfp-evidence` | `stnfpkel3ev1212` (Storage account) | Container `evidence` (bukti asli, immutability 20 hari WORM), `cases` (hasil), queue `nfp-jobs` |
| `rg-nfp-evidence` | `egt-nfp` (Event Grid system topic) | Event `BlobCreated` di `evidence/`, diteruskan ke queue `nfp-jobs` |
| `rg-nfp-app` | `cae-nfp-wp` | Container Apps Environment di **East Asia**, mode Workload Profiles (profile `Consumption`) |
| `rg-nfp-app` | `job-nfp` | Worker event-triggered (East Asia): 1 pesan queue = 1 eksekusi, timeout 30 menit, maks 2 paralel |
| `rg-nfp-app` | `id-nfp-job` | Identity worker: baca `evidence`, tulis `cases`, proses queue |
| `rg-nfp-app` | `id-nfp-github` | Identity GitHub Actions (OIDC, hanya branch `main`): tulis `cases/_config/` saja, update image `job-nfp` |
| `rg-nfp-app` | `log-nfp` | Log Analytics (retensi 30 hari) untuk log eksekusi job dan log watchdog workbench |
| `rg-nfp-app` | `wb-atha`, `wb-nisrina`, `wb-oscar`, `wb-arya` | Workbench on-demand (ACI, Indonesia Central, 1 vCPU / 4 GiB): Stopped saat tidak dipakai. Lihat [Workbench](#workbench) |
| `rg-nfp-app` | `id-nfp-workbench` | Identity workbench: upload `evidence`, tulis `cases/_workbench/` & `cases/_config/` **tanpa delete** (custom role), baca `cases`, queue, eksekusi job, log |
| `rg-nfp-tfstate` | storage state | State Terraform (backend `azurerm`), dibuat sekali di awal |

Akses anggota diatur di `infra/access.tf`. Setiap anggota mendapat:
- **Contributor** di `rg-nfp-app`, untuk memantau eksekusi dan log job.
- **Reader** di `rg-nfp-evidence`.
- **Storage Blob Data Contributor** di `evidence`, untuk mengunggah bukti.
- **Storage Blob Data Reader** di `cases`.

Bukti di `evidence` tetap tidak bisa diubah atau dihapus oleh siapa pun selama masa immutability 20 hari.

### Menyiapkan infrastruktur (khusus pemegang infra)

Anggota lain **tidak perlu** menjalankan Terraform. Langkah ini hanya untuk pemegang infra (Atha):

```bash
# Prasyarat: az CLI (az login ke tenant ITS), Terraform >= 1.6, Docker
cd infra
cp terraform.tfvars.example terraform.tfvars        # isi subscription, region, nama storage, image, anggota
# backend.hcl berisi lokasi state (tidak di-commit)
terraform init -backend-config=backend.hcl

# Token pull GHCR (PAT classic, scope read:packages) hanya lewat env, jangan ditulis ke file
read -s TF_VAR_ghcr_pull_token && export TF_VAR_ghcr_pull_token

terraform plan -out=nfp.tfplan
terraform apply nfp.tfplan
unset TF_VAR_ghcr_pull_token

terraform output github_actions_settings   # nilai untuk Settings -> Secrets and variables -> Actions
```

File rahasia (`terraform.tfvars`, `backend.hcl`, `*.tfplan`, `*.tfstate`, `.env*`) sudah tercantum di `.gitignore`.

### Biaya

- Job hanya ditagih selama eksekusi berjalan. Saat tidak ada kasus, biaya compute nol.
- Setiap subscription mendapat jatah gratis Container Apps per bulan (180.000 vCPU-detik dan 360.000 GiB-detik).
- Biaya tetap yang kecil: blob storage, Log Analytics, dan Event Grid (per operasi).
- Workbench (ACI) tidak mendapat jatah gratis: sekitar US$0,06 per jam selama Running (1 vCPU / 4 GiB, maksimum 4 jam per sesi). Saat Stopped, biayanya nol.

## Modul dan Kontrak Data

Antarmuka antarmodul dibekukan berbasis berkas terstruktur agar keempat domain dapat dikembangkan paralel dan diverifikasi silang:

| Berkas / Direktori | Ditulis Oleh | Dibaca Oleh | Isi Pokok |
|---|---|---|---|
| `manifest.json` | Modul 1 (Collect) | Modul 2, 3, 5 | Format berkas, jumlah paket, rentang waktu UTC, selisih jam lokal, status key log, engine ekstraksi, SHA-256 bukti |
| `custody.jsonl` | Modul 2 (Protect) | Modul 5, Verifier | Log append-only berantai hash (`prev_hash`, `entry_hash`) untuk setiap tindakan dan SHA-256 berkas |
| `zeek/*.log` (JSON) | Modul 3 (Extract) | Modul 4, Lapisan 5b | Log `conn`, `dns`, `http`, `ssl`, dan `files` berformat JSON dengan waktu UTC |
| `hosts.json` | Modul 3 (Extract) | Modul 4, 5, Lapisan 5b | Korelasi IP, MAC, nama host (DHCP/NetBIOS/Kerberos), daftar User-Agent, dan `profile_frames` |
| `http_objects/` | Modul 3 (Extract) | Modul 4, 5, Lapisan 5b | Objek HTTP/HTTPS terekspor berekstensi netral `.bin.quarantine` beserta metadata `index.json` dan SHA-256 |
| `packets.sqlite` | Modul 3 (Extract) | Modul 4, Lapisan 5b | Indeks paket 12 kolom (`frame_number`, `ts_utc`, 5-tuple, `proto`, `tcp_stream`, `zeek_uid`, `src_mac`, `nbns_name`, `kerberos_client`) |
| `alerts.json` | Modul 4 (Detect) | Modul 5, Lapisan 5b | Daftar alert deterministik berisi jenis, skor, alasan, kandidat ATT&CK, `zeek_uid`, dan `frame_number` |
| `agent_trace.jsonl` | Lapisan 5b (Agent) | Modul 2, Audit | Jejak lengkap setiap panggilan tool, argumen, ringkasan hasil, statistik inferensi Ollama, dan stempel UTC |
| `agent_findings.json` | Lapisan 5b (Verifier) | Modul 5 (Report) | Narasi kill-chain ATT&CK dengan sitasi terverifikasi serta diagnostik `mismatch` klaim dikarantina |
| `timeline.html`, `report.pdf` | Modul 5 (Report) | Analis dan Penguji | Dasbor linimasa UTC luring dengan filter Wireshark siap salin dan laporan PDF DFIR korporat |

## Perangkat dan Lingkungan Pengembangan

- Python 3.11+ sebagai bahasa orkestrasi, ekstraksi fallback, detektor aturan, verifikator sitasi, web server lokal, dan pembuat laporan (`Jinja2`, `ReportLab`, `sqlite3`, `hashlib`).
- Zeek dalam mode luring dengan keluaran JSON (`LogAscii::use_json=T`) untuk ekstraksi log protokol (native / Docker / WSL, dengan fallback pure-Python streaming pada host Windows).
- `tshark` dan `capinfos` dari paket Wireshark untuk validasi metadata capture, dekripsi TLS melalui `tls.keylog_file`, ekspor objek HTTP, dan pembangunan indeks `packets.sqlite`.
- Ollama lokal (`qwen2.5:7b` atau `qwen2.5:1.5b`) sebagai backend bawaan `--ai-mode local` agar metadata bukti tidak keluar dari perangkat analis; mode `api` dinonaktifkan dan beralih otomatis ke `off`.
- Konektor opsional Azure Blob Storage (`azure-storage-blob` + `azure-identity`) dengan persistent DPAPI token cache untuk `stnfpkel3ev1212`.

## Struktur Repositori

```text
network-forensics-fp-kelompok3-fordig/
  .github/
    workflows/rules.yml     # PR: validasi rules/ | merge main: upload ke blob cases/_config/
    workflows/worker.yml    # PR: build + smoke test | merge main: push GHCR + update job-nfp
    workflows/workbench.yml # PR: build + uji siklus hidup | merge main: push GHCR | manual: start workbench
    scripts/validate_rules.py
    CODEOWNERS              # rules/ worker/ infra/ .github/ wajib approve Atha
  infra/                    # Terraform Azure: storage, Event Grid, queue, job, identity, akses (Atha)
  rules/                    # Konfigurasi deteksi JSON yang ter-deploy otomatis ke cases/_config/ (Oscaryavat)
    detectors.json          #   ambang detektor, allowlist, port dikecualikan, filter eksternal
    ja4_watchlist.json      #   watchlist JA4 non-browser C2 [{ja4, label}]
  worker/                   # Image worker Debian slim: Dockerfile, nfp.py, requirements.txt (Atha)
    workbench/              #   image workbench: helper wb, watchdog idle/TTL, perekam sesi (Atha)
  src/nfp/
    cli.py                  # Orkestrator CLI: nfp run, detect, verify, report, triage, ask, web, azure
    pipeline.py             # Orkestrator pipeline end-to-end (Collect -> Protect -> Extract -> Detect -> 5b -> Report)
    azure_client.py         # Konektor Azure Blob & ARM telemetry (DPAPI auto-connect, WORM, wb-*) & STIX 2.1 verifier
    collect/                # Modul 1: magic, streaming PCAP/pcapng, DSB, salinan kerja, manifest.json
    protect/                # Modul 2: SHA-256, chained custody.jsonl, verify
    extract/                # Modul 3: multi-engine (Zeek/tshark, Docker, WSL, pure-Python fallback)
    detect/                 # Modul 4: 5 detektor aturan (termasuk http_c2 & filter AD SRV) -> alerts.json
    report/                 # Modul 5: timeline.html luring & report.pdf korporat 11 bagian (NIST SP 800-86 / RFC 3227)
      fonts/                #   static TrueType Google Sans & Google Sans Code (SIL OFL-1.1, offline)
    agent/                  # Lapisan 5b: 5 tool read-only, ReAct loop, Citation Verifier & diagnostik mismatch
    web/                    # Antarmuka Web Studio V3 (Mode Web | Mode Terminal Azure, pop-up AI, logo lokal, Azure ARM)
  schemas/                  # Skema JSON kontrak antarmodul (agent_findings.schema.json)
  tests/
    unit/                   # Uji unit tiap modul (135 tes)
    integration/            # Uji integrasi tim dan E2E pipeline pada PCAP nyata (8 tes)
    eval/                   # Generator PCAP sintetis & evaluasi TP/FP/FN/F1 answer_key.yaml (2 tes)
  scripts/
    export_static_site.py   # Ekspor bundel pratinjau statis GitHub Pages tersanitasi (dist-pages/)
    demo_agent.py           # Pembangkit artefak sintetis 5b tanpa PCAP atau layanan eksternal
    build_proposal_pdf.py   # Skrip pembangkit PDF rencana proyek akhir
  docs/
    assets/                 # Logo resmi ITS (logo-its.png, logo-its-banner.png)
      logos/                #   12 logo merek resmi luring (Azure, Wireshark, Zeek, Ollama, Qwen, Python, SQLite, Docker, GH Actions, MITRE ATT&CK, STIX, ITS)
    screenshots/            # 7 bukti tangkapan layar Web Studio V3 (Mode Web & Terminal Azure) & PDF Google Sans 11 bagian
    adr/                    # Architecture Decision Records
```

## Tim Penyusun (Kelompok 3)

| No. | Nama Lengkap | NRP | Kontribusi & Domain Modul | Peran Telaah Silang |
|---|---|---|---|---|
| 1 | Mochammad Atha Tajuddin | `5027241093` | Spesifikasi & worker Modul 1 (Collect) dan Modul 3 (Extract), Azure Infra Terraform (`infra/`), Container Apps Job `job-nfp` (`worker/`), Workbench `wb-*`, dan CI/CD GitHub Actions (`.github/`) | Menelaah Modul 4 (Detect & Evaluasi Ground Truth) |
| 2 | Oscaryavat Viryavan | `5027241053` | Modul 4 (Detect: `src/nfp/detect/`), konfigurasi deteksi & watchlist JA4 (`rules/`), serta harness Evaluasi Ground Truth (`tests/eval/`) | Menelaah Lapisan 5b (Forensic Triage Agent) |
| 3 | Nisrina Atiqah Dwiputri Ridzki | `5027231075` | Modul 2 (Protect: `src/nfp/protect/`), fondasi Modul 5 (Report: `src/nfp/report/`), dan Shared CLI awal (`src/nfp/cli.py`) | Menelaah Modul 1 & 3 (Collect & Extract) |
| 4 | Arya Bisma Putra Refman | `5027241036` | Lapisan 5b (Forensic Triage Agent, Deterministic Citation Verifier & Diagnostik Mismatch: `src/nfp/agent/`), Integrasi Pipeline Terpadu (`src/nfp/pipeline.py`, implementasi lokal `src/nfp/collect/` & `src/nfp/extract/`), Konektor Azure Blob & Verifikator STIX (`src/nfp/azure_client.py`), Web Studio Lokal (`src/nfp/web/`), Desain Laporan PDF Korporat (`src/nfp/report/pdf.py`), serta QA & Benchmark 5 PCAP Publik | Menelaah Modul 2 & 5 (Protect & Report) |

## Alur Kerja Tim

Semua perubahan masuk lewat **pull request**. Tidak ada yang push langsung ke `main`, dan tidak ada yang mengubah Azure secara manual. Jejak PR menjadi bagian dari traceability proyek.

### Langkah umum

```bash
git switch main && git pull
git switch -c feat/m4-detect-ja4-rule      # nama branch: feat/<modul>-<ringkas>
# ... edit file di folder domain masing-masing ...
git add <file> && git commit -m "detect: tambah watchlist JA4 Cobalt Strike"
git push -u origin feat/m4-detect-ja4-rule
# buka Pull Request ke main di GitHub, lalu minta review sesuai tabel telaah silang di atas
```

### Di folder mana saya bekerja, dan apa yang terjadi setelah merge?

| Folder | Pemilik | Isi | Saat PR dibuka | Setelah PR di-approve & merge |
|---|---|---|---|---|
| `rules/` | Oscaryavat | Rule deteksi JSON (`detectors.json`, `ja4_watchlist.json`). Format: [rules/README.md](./rules/README.md) | Format dan rentang divalidasi otomatis | Ter-upload ke `cases/_config/` dan langsung dipakai kasus berikutnya tanpa build ulang (approve: Atha). Rule juga bisa dipasang dari workbench (`wb rules push`); yang terakhir menang |
| `worker/` | Atha | `Dockerfile`, `nfp.py`, `requirements.txt` | Image di-build + smoke test (Zeek/JA4, `tshark`, Python) | Image `sha-<commit>` di-push ke GHCR dan `job-nfp` otomatis memakai image baru (approve: Atha) |
| `infra/` | Atha | Terraform | Tidak ada workflow | Dijalankan manual oleh Atha (`terraform plan` / `apply`) |
| `src/nfp/<modul>/` | Sesuai tabel tim | Kode modul 1-5, Lapisan 5b, pipeline, Azure client, Web Studio | Review rekan sesuai telaah silang | Terintegrasi pada paket CLI dan Web Studio lokal |

### Menguji lokal dengan Docker worker sebelum PR

Package GHCR bersifat **private** (minta akses `read:packages` ke Atha):

```bash
echo "$GHCR_PAT" | docker login ghcr.io -u <username-github> --password-stdin

# jalankan analisis pada pcap lokal, memakai rule dari repo
docker run --rm -v "$PWD":/data ghcr.io/atoktajuddin/nfp:<tag> \
  run /data/sample.pcap --case demo --out /data/out \
  --watchlist /data/rules/ja4_watchlist.json --no-tsa

# validasi rules sebelum PR
python3 .github/scripts/validate_rules.py rules
```

### Menguji di cloud dan memantau pipeline

Pengujian di cloud hanya untuk validasi akhir. Setiap berkas di `evidence` **tidak bisa dihapus selama 20 hari**.

```bash
# unggah bukti, otomatis memicu job dalam 1-2 menit
az storage blob upload --auth-mode login --account-name stnfpkel3ev1212 -c evidence \
  -f sample.pcap -n <case-id>/sample.pcap

# status eksekusi & log
az containerapp job execution list -n job-nfp -g rg-nfp-app -o table
az containerapp job logs show -n job-nfp -g rg-nfp-app --container nfp --execution <nama-eksekusi> --follow

# hasil
az storage blob list --auth-mode login --account-name stnfpkel3ev1212 -c cases --prefix <case-id>/ -o table
```

Semua langkah di atas juga bisa dijalankan dari workbench (`wb submit`, `wb status`, `wb logs`, `wb cases`). Pesan yang gagal lebih dari 3 kali dipindahkan ke `cases/_failed/`.

### Workbench

Workbench adalah terminal on-demand di Azure, satu per anggota (`wb-<nama>`). Isinya identik dengan worker. Pakai workbench untuk **menyiapkan, menguji, dan memasang rule** (`wb rules`), **membuktikan** hasil pipeline (`wb verify`), **mereproduksi** kasus (`wb replay`), dan **memantau** eksekusi (`wb status`, `wb logs`). Keputusan desainnya ada di [ADR-0004](docs/adr/0004-workbench-on-demand-aci.md).

1. Start lewat Portal (`rg-nfp-app` -> `wb-<nama>` -> **Start**), `az container start -g rg-nfp-app -n wb-<nama>`, atau GitHub *Actions* -> **workbench** -> *Run workflow*.
2. Masuk lewat Portal -> *Containers* -> *Connect* -> **`/bin/bash`**, atau `az container exec -g rg-nfp-app -n wb-<nama> --exec-command /bin/bash`.
3. Ketik `wb` untuk daftar perintah.
4. Tidak perlu dimatikan. Workbench berhenti sendiri setelah 20 menit tanpa aktivitas terminal/CPU (maks 4 jam) dan merekam sesi bash ke `cases/_workbench/<nama>/audit/` dengan hash chain.

Panduan lengkap tersedia di [worker/workbench/README.md](worker/workbench/README.md).

## Keamanan Data Uji

Arsip rekaman dari Malware-Traffic-Analysis.net dibagikan dalam ZIP berpassword dan objek HTTP yang diekspor dapat berisi malware aktif. Seluruh ekstraksi dan pengujian dilakukan di lingkungan terisolasi tanpa akses jaringan keluar, berkas terekspor disimpan dengan ekstensi netral `.bin.quarantine` tanpa izin eksekusi, dan tidak ada objek hasil ekspor yang pernah dijalankan.
