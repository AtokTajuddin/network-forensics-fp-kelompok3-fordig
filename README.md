<p align="left">
  <img src="./docs/assets/logo-its-banner.png" alt="Institut Teknologi Sepuluh Nopember" height="58">
</p>

# Network Forensics Pipeline

Pipeline forensik jaringan luring dan hibrida cloud untuk mengolah rekaman lalu lintas paket `.pcap` dan `.pcapng` (beserta TLS key log opsional) menjadi linimasa serangan UTC, profil host terdampak, artefak Proof-Carrying STIX 2.1, dan laporan PDF forensik 11 bagian yang tertaut hingga nomor paket. Proyek ini dikerjakan oleh Kelompok 3 sebagai Proyek Akhir mata kuliah Digital Forensics (`ET234712`), Program Studi Sarjana Teknologi Informasi, FTEIC, Institut Teknologi Sepuluh Nopember.

- **Laporan Akhir Proyek (25 Halaman):** [Laporan Akhir Proyek Network Forensics Pipeline Kelompok 3.pdf](./docs/Laporan%20Akhir%20Proyek%20Network%20Forensics%20Pipeline%20Kelompok%203.pdf) (format laporan akademik ITS, daftar isi otomatis, hasil pengujian 12 dataset PCAP publik, evaluasi F1 = 1,00, uji sabotase 1-byte, verifikasi langsung Azure Workbench `wb-arya` dan `job-nfp`, serta rekap 154 pengujian otomatis).
- **Pratinjau Web Studio Online (GitHub Pages):** [https://aryarefman.github.io/network-forensics-studio/](https://aryarefman.github.io/network-forensics-studio/) (mode pratinjau statis read-only berisi kasus terverifikasi, log terminal Azure tersanitasi, serta berkas `report.pdf` dan `timeline.html`; jalankan `python -m nfp web` di perangkat lokal untuk analisis PCAP baru, inferensi Ollama lokal, koneksi langsung Azure ARM, dan terminal interaktif WebSocket PTY `wb-arya`).
- **Dokumen Perencanaan Awal:** [Rencana Proyek Akhir Network Forensics Pipeline.pdf](./docs/Rencana%20Proyek%20Akhir%20Network%20Forensics%20Pipeline.pdf).

## Teknologi dan Standar Forensik

Seluruh ikon merek di bawah ini disimpan lokal secara luring pada `./docs/assets/logos/` dan `src/nfp/web/static/logos/` tanpa ketergantungan CDN eksternal:

| Logo | Teknologi / Standar | Peran pada Pipeline |
|---|---|---|
| <img src="./docs/assets/logos/its.png" height="22" alt="Institut Teknologi Sepuluh Nopember"> | **FTEIC ITS (Kelompok 3)** | Identitas institusional pada sampul Laporan Akhir Proyek, laporan DFIR `report.pdf`, dan tajuk Web Studio |
| <img src="./docs/assets/logos/azure.svg" height="22" alt="Microsoft Azure"> | **Microsoft Azure** | Brankas bukti WORM 20 hari (`stnfpkel3ev1212`), Event Grid, Container Apps Job `job-nfp`, Workbench ACI `wb-*` (ARM start/stop/WebSocket PTY), dan telemetri live |
| <img src="./docs/assets/logos/wireshark.svg" height="22" alt="Wireshark"> | **Wireshark / `tshark`** | Dekripsi TLS via `SSLKEYLOGFILE`, ekspor objek HTTP, pembuatan indeks `packets.sqlite`, dan filter verifikasi paket (`TShark 4.4.19` pada worker & workbench Azure) |
| <img src="./docs/assets/logos/zeek.png" height="22" alt="Zeek"> | **Zeek + JA4** | Ekstraksi log protokol JSON (`conn`, `dns`, `http`, `ssl`, `files`) dan sidik jari TLS JA4 (`zeek version 9.0.2` pada worker cloud & `wb-*`) |
| <img src="./docs/assets/logos/ollama.svg" height="22" alt="Ollama"> | **Ollama (Loopback)** | Runtime inferensi lokal privat (`127.0.0.1:11434`) untuk Lapisan 5b tanpa mengirim bukti ke API cloud eksternal |
| <img src="./docs/assets/logos/qwen.svg" height="22" alt="Qwen"> | **Qwen 2.5 (`7b` / `1.5b`)** | Model lokal pilihan kandidat sitasi Lapisan 5b dengan fallback otomatis ke mode aturan luring (`off`) |
| <img src="./docs/assets/logos/python.svg" height="22" alt="Python"> | **Python 3.11+** | Orkestrasi CLI & pipeline, ekstraktor streaming `python-fallback` + karantina XOR `NFPQ`, detektor aturan, Citation Verifier, ReportLab PDF, dan Web Studio |
| <img src="./docs/assets/logos/sqlite.svg" height="22" alt="SQLite"> | **SQLite (Read-Only)** | Indeks paket 12 kolom (`packets.sqlite`) dibuka dengan `mode=ro&immutable=1` untuk korelasi `frame.number` dan `zeek_uid` |
| <img src="./docs/assets/logos/docker.svg" height="22" alt="Docker"> | **Docker / GHCR** | Container image worker Debian slim (`ghcr.io/atoktajuddin/nfp`) dan workbench audit `wb-*` yang identik lintas lingkungan |
| <img src="./docs/assets/logos/githubactions.svg" height="22" alt="GitHub Actions"> | **GitHub Actions (OIDC)** | Validasi skema `rules/`, build + smoke test image worker/workbench, dan deploy otomatis ke Azure lewat PR ter-approve |
| <img src="./docs/assets/logos/mitre-attack.svg" height="22" alt="MITRE ATT&CK"> | **MITRE ATT&CK** | Pemetaan taktik dan teknik (`T1071.001`, `T1059.001`, `T1105`, `T1036`, `T1071.004`, `T1041`) pada alert, kill-chain, dan matriks laporan |
| <img src="./docs/assets/logos/stix.svg" height="22" alt="OASIS STIX 2.1"> | **OASIS STIX 2.1 + RFC 3161** | Ekspor intelijen ancaman Proof-Carrying (`x_nfp_evidence.digest`, `frame_sha256`) dan stempel waktu kriptografis `.tsr` |

## Arsitektur Sistem, Peran Hibrida, dan Web Studio

Arsitektur proyek memisahkan secara tegas **lapisan inti deterministik (Zona A)** dari **lapisan agen triase AI opsional (Zona B)**, serta membagi peran komputasi antara **Azure Cloud** (`job-nfp` + `wb-*`) dan **Web Studio + Ollama Lokal**:

| Lingkungan | Komponen Utama | Peran Forensik |
|---|---|---|
| **Azure Cloud** (`stnfpkel3ev1212`, Subscription `efcd4c84-c375-46a9-8f97-83aaa0376f84`, `rg-nfp-app` & `rg-nfp-evidence`) | Blob `evidence` (WORM 20 hari, Indonesia Central), Event Grid, Queue `nfp-jobs`, Container Apps Job `job-nfp` (East Asia, `zeek 9.0.2` + JA4, `TShark 4.4.19`, STIX 2.1, RFC 3161 TSA), Blob `cases`, Workbench ACI on-demand `wb-arya`/`wb-atha`/`wb-nisrina`/`wb-oscar` | Brankas bukti immutable 20 hari, pemrosesan otomatis scale-to-zero di cloud (`job-nfp`), terminal investigasi dan audit sesi `wb-*`, serta arsip hasil tim (`run.log`, `.stix.json`, `.tsr`) |
| **Web Studio Lokal** (`python -m nfp web`) + **Ollama Lokal** (`127.0.0.1:11434`) | Kanvas alur node interaktif (`Mode Web` & `Mode Terminal Azure`), **Bottom Live Terminal** 3 tab (`Pipeline Live (nfp)`, **Azure Workbench `wb-arya` WebSocket PTY `/bin/bash`** + `Stop wb-arya ($0)`, `Cloud Job Logs (job-nfp)`), **Pop-up Draggable `Tanya AI Forensik`**, konektor Azure DPAPI, `qwen2.5:7b` / `qwen2.5:1.5b` | Investigasi visual luring tanpa ketergantungan internet, kontrol langsung terminal bash `wb-arya` dari browser dengan auto-boot ARM & penghenti billing 1-klik (`$0`), serta inferensi AI lokal tanpa biaya API cloud eksternal |

Catatan mengenai mesin ekstraksi: pada host Windows lokal tanpa binary native Zeek/tshark, pipeline otomatis menjalankan ekstraktor streaming pure-Python (`python-fallback`) dengan magic-byte sniffing PE/ELF dan karantina defang `NFPQ` XOR `0x5A`, sedangkan pada Azure ACI Workbench (`wb-arya`) dan Container Apps Job (`job-nfp`) berjalan penuh di atas `zeek version 9.0.2` (JA4) dan `TShark (Wireshark) 4.4.19`.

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
2. Seluruh deteksi primer (Beacon C2, DNS tunneling dengan pengecualian kueri SRV Active Directory, eksfiltrasi data, unduhan berkas eksekusi termasuk PE/ELF tersamar via magic-byte sniffing, anomali sertifikat/JA4 TLS, serta komunikasi C2/staging HTTP `http_c2`) memakai aturan deterministik berambang eksternal (`rules/detectors.json` dan `rules/ja4_watchlist.json`) sehingga setiap alert tertaut langsung ke `zeek_uid` dan `frame.number`.
3. Lapisan 5b dibatasi pada lima tool read-only (`query_alerts`, `get_host_profile`, `query_zeek`, `lookup_packets`, `get_http_object_meta`) dengan batas maksimum 8 panggilan; setiap klaim divalidasi ulang oleh Deterministic Citation Verifier sebelum tampil di laporan, klaim yang tidak cocok dikarantina beserta bukti kontras (`mismatch`), jejak panggilan dicatat di `agent_trace.jsonl`, dan sistem beralih otomatis ke `--ai-mode off` bila Ollama lokal tidak aktif.

### Masukan Bukti: PCAP/PCAPNG (Wajib) dan TLS Key Log (Opsional)

- **Berkas Capture (`.pcap` atau `.pcapng`, wajib):** Pipeline membaca header magic secara streaming (`.pcap` mikrodetik/nanodetik LE/BE dan `.pcapng` termasuk blok SHB/IDB/EPB/DSB) tanpa memuat seluruh file ke RAM.
- **TLS Key Log (`--keylog` / `SSLKEYLOGFILE`, opsional):** Diperlukan hanya bila analis ingin mendekripsi payload HTTPS (TLS 1.2 ECDHE / TLS 1.3) menggunakan kunci sesi `CLIENT_RANDOM` / `CLIENT_TRAFFIC_SECRET_0` atau Decryption Secrets Block (`0x0000000A`) yang tertanam di `.pcapng`. Tanpa key log, pipeline tetap berjalan penuh mengekstrak `conn.log`, `dns.log`, `http.log`, `ssl.log` (SNI, versi TLS, anomali sertifikat, JA4), `files.log`, `hosts.json`, dan `packets.sqlite`.

## Bukti Keberhasilan Setiap Tahap Pipeline

Setiap tahap pipeline menghasilkan artefak terverifikasi hash dengan kriteria lulus yang diuji otomatis:

1. **Modul 1 (Collect):** Validasi magic `.pcap`/`.pcapng`, deteksi DSB (`pcapng_dsb`), validasi key log eksternal opsional (`external`), perhitungan SHA-256 streaming, penyalinan ke `working/evidence.<ext>` sesudah pencatatan bukti asli, dan penulisan `manifest.json`.
2. **Modul 2 (Protect):** Pencatatan `evidence_registered`, `artifact_registered` tiap tahap, `evidence_rechecked` wajib sebelum `case_closed`, proteksi handle tertutup, dan pemeriksaan mandiri `nfp verify --head` (0 masalah, 0 peringatan; perubahan 1 byte langsung gagal).
3. **Modul 3 (Extract & Malware-Safe Quarantine):** Deteksi runtime otomatis (`auto|native|docker|wsl|python`) dengan Zeek JSON + `tshark` maupun fallback streaming pure-Python (`python-fallback`) menghasilkan `zeek/{conn,dns,http,ssl,files}.log`, `hosts.json`, objek karantina `http_objects/*.bin.quarantine` + `index.json`, dan indeks SQLite 12 kolom `packets.sqlite`. Ekstraktor melakukan **magic-byte sniffing biner** (`MZ` -> `application/x-dosexec`, `\x7fELF` -> `application/x-executable`, `%PDF-`, `PK\x03\x04`) untuk menangkap biner malware yang disamarkan sebagai gambar (`.png`), sekaligus menulis kontainer defang **`NFPQ` + XOR `0x5A`** (`quarantine_encoding: "xor-0x5a"`) ketika terdeteksi biner eksekusi atau saat antivirus/OS memblokir penulisan mentah (mis. Windows Defender `Errno 22`), dengan tetap mempertahankan `sha256` & `size_bytes` mentah asli.
4. **Modul 4 (Detect):** Eksekusi enam kelas deteksi deterministik (`c2_beacon`, `dns_tunneling` bebas false positive SRV Active Directory, `data_exfiltration`, `executable_download`, `tls_anomaly`, dan `http_c2` untuk Direct-IP C2, scripting/LOLBin User-Agent & recon AV, serta unduhan berkamuflase MIME) terhadap `rules/detectors.json` dan `rules/ja4_watchlist.json` (bebas JA4 peramban Chrome) menghasilkan `alerts.json` berstempel waktu UTC mikrodetik, endpoint IPv4/IPv6 tervalidasi, dan pemetaan `frame.number`.
5. **Lapisan 5b (Forensic Triage Agent & Citation Verifier):** Penyusunan kill-chain MITRE ATT&CK dan tanya jawab forensik dengan verifikasi sitasi ketat (`schemas/agent_findings.schema.json`). Klaim yang tidak konsisten (misalnya salah nomor frame atau salah koneksi Zeek) ditolak otomatis dengan diagnostik terstruktur (`mismatch.checks_failed`, `expected` vs `observed`) tanpa menampilkan teks bebas model.
6. **Modul 5 (Report PDF Forensik 11 Bagian & Timeline HTML):** Pembangkitan `timeline.html` luring (`Content-Security-Policy: default-src 'none'`) dan `report.pdf` berstandar DFIR 11 bagian (NIST SP 800-86, SANS FOR572, RFC 3227) dalam tipografi luring Google Sans dan Google Sans Code: halaman sampul berlogo ITS (`TLP:AMBER`), Ringkasan Eksekutif BLUF dan Matriks Risiko 4 Tingkat, Ruang Lingkup dan Tabel Bukti, Siklus Serangan, Grafik Linimasa Vektor dan Matriks MITRE ATT&CK, Profil Lalu Lintas dan Distribusi Protokol Zeek, Inventaris Host dan Objek HTTP Karantina, Rincian Temuan beserta bukti paket dan perintah `tshark`, Audit Lapisan 5b dan Tabel Klaim Dikarantina, Panduan Kontainmen 3 Horizon dan aturan deteksi Suricata, Lampiran A IOC ter-defang (`[.]`, `hxxp://`) dan STIX 2.1, serta Lampiran B Chain of Custody RFC 3227 bernomor.
7. **Web Studio Lokal (Bottom Live Terminal 3 Tab, Azure PTY `wb-arya`, Pop-up AI Draggable):** Antarmuka lokal (`python -m nfp web`) menghadirkan kanvas node berjangkar port SVG, **Bottom Live Terminal** (docked/expanded) dengan 3 tab (`Pipeline Live (nfp)`, **Azure Workbench `wb-arya` WebSocket PTY `/bin/bash`** lewat ARM REST API `start`/`stop`/`exec` dengan auto-boot dan tombol 1-klik `Stop wb-arya ($0)`, serta `Cloud Job Logs (job-nfp)`), **Pop-up Draggable `Tanya AI Forensik`** yang dapat digeser bebas di viewport, telemetri Azure ARM (`GET /api/azure/workbench`), auto-connect DPAPI, impor/verifikasi STIX 2.1, serta unggah bukti WORM dengan konfirmasi eksplisit.

### Cuplikan Antarmuka Web Studio (Kanvas, Live Terminal, Azure PTY `wb-arya`, AI Pop-up & Vault)

![Kanvas alur pipeline interaktif Web Studio](./docs/screenshots/web-studio-canvas.png)

*Kanvas node Web Studio menampilkan ringkasan kasus, status setiap modul, cabang `Terverifikasi` dan `Ditolak` pada Citation Verifier, linimasa UTC, panel inspektor artefak nyata, dan dok terminal bawah.*

![Tab Pipeline Live nfp pada Bottom Live Terminal Web Studio](./docs/screenshots/web-studio-terminal-live.png)

*Tab `Pipeline Live (nfp)` pada Bottom Live Terminal mengalirkan keluaran proses analisis PCAP, verifikasi SHA-256, dan status tiap modul secara waktu nyata.*

![Live Azure Workbench wb-arya WebSocket PTY bash pada Web Studio](./docs/screenshots/web-studio-terminal-azure.png)

*Tab `Azure Workbench (wb-arya)` membuktikan eksekusi sesi interaktif WebSocket PTY `/bin/bash` nyata di Azure ACI (`rg-nfp-app`): ARM auto-boot (42 detik), `wb status` (`job-nfp-dcq2v Succeeded`), `wb cases` (`arya-5b-quickstart`), `zeek version 9.0.2`, `TShark (Wireshark) 4.4.19`, `uname -a`, hingga penghentian 1-klik `Stop wb-arya ($0)` (`WB BERHENTI ($0)`).*

![Tampilan docked Bottom Live Terminal Azure Workbench bersama kanvas pipeline](./docs/screenshots/web-studio-terminal-azure-docked.png)

*Mode docked terminal bawah memungkinkan analis menginspeksi kanvas alur forensik dan menjalankan perintah langsung pada kontainer Azure `wb-arya` secara berdampingan.*

![Asisten pop-up draggable Tanya AI Forensik dengan diagnostik mismatch](./docs/screenshots/web-studio-ai-popup.png)

*Pop-up `Tanya AI Forensik` yang dapat diseret bebas (draggable) terbuka dari halaman mana saja di studio, menampilkan jawaban terverifikasi, filter Wireshark siap salin, serta alasan penolakan spesifik ketika sitasi bertabrakan dengan bukti.*

![Tampilan Azure Vault dengan telemetri live ARM, tombol Hubungkan Azure, dan unggah WORM](./docs/screenshots/web-studio-azure-worm.png)

*Halaman `Azure & Kasus` menampilkan status autentikasi nyata (`stnfpkel3ev1212`), telemetri live `rg-nfp-app` (`job-nfp-dcq2v`, 4 workbench `wb-*`, rule aktif `cases/_config/`), penjelajah kasus STIX/TSR, dan formulir unggah bukti berpenjaga konfirmasi WORM 20 hari.*

### Cuplikan Laporan PDF Forensik 11 Bagian

| Halaman Sampul & Kontrol Dokumen | Profil Lalu Lintas, Host & Temuan Teknis | Audit Lapisan 5b & Klaim Dikarantina |
|---|---|---|
| ![Sampul laporan PDF forensik](./docs/screenshots/report-pdf-cover.png) | ![Profil lalu lintas dan temuan teknis PDF](./docs/screenshots/report-pdf-findings.png) | ![Tabel audit klaim dikarantina PDF](./docs/screenshots/report-pdf-quarantine.png) |

## Hasil Pengujian 12 Dataset PCAP Publik, Kasus Cloud Azure, dan Uji Integritas

Seluruh pipeline (`Collect -> Protect -> Extract -> Detect -> Lapisan 5b -> Report -> Verify`) telah dijalankan dan diverifikasi pada **12 dataset PCAP/PCAPNG publik** (mencakup berbagai kategori serangan, dekripsi TLS key log eksternal dan PCAPNG DSB, karantina malware `xor-0x5a`, serta baseline lalu lintas normal) ditambah satu kasus impor dari Azure Blob Vault:

| No. | Berkas / Kasus | Sumber | Format, Keylog & Ukuran | Paket / Host / Objek | Alert Modul 4 & MITRE ATT&CK | Karantina & Lapisan 5b | Durasi, PDF & Integritas |
|---|---|---|---|---|---|---|---|
| 1 | `2023-07-Unit42-Wireshark-quiz.pcap` | Palo Alto Unit 42 / MTA | `pcap`, `none`, `1.42 MB` | `2.497` pkt / `29` host / `3` obj | `2` (`http_c2`: `623start.site` PowerShell/AV recon & `czx.jpg` masquerade; `0` FP AD SRV) `T1036, T1059.001, T1071.001, T1105` | `raw`; 5b `2/0` | `0.54s`, `8` hlm, `LULUS` |
| 2 | `elastic-dns-tunnel-iodine.pcap` | Elastic Security (`iodine`) | `pcap`, `none`, `77.5 KB` | `438` pkt / `2` host / `0` obj | `1` (`dns_tunneling`: 222 subdomain unik `pirate.sea`, 100% TXT/NULL) `T1071.004` | `-`; 5b `1/0` | `0.40s`, `10` hlm, `LULUS` |
| 3 | `ndpi-emotet-full.pcap` | ntop nDPI / Emotet | `pcap`, `none`, `102.0 KB` | `169` pkt / `9` host / `3` obj | `3` (`executable_download` 2 DLL + `tls_anomaly`) `T1105` | `raw, xor-0x5a`; 5b `3/0` | `0.38s`, `8` hlm, `LULUS` |
| 4 | `ndpi-exe_download_as_png.pcap` | ntop nDPI / Masqueraded PE | `pcap`, `none`, `95.8 KB` | `100` pkt / `2` host / `1` obj | `2` (`executable_download` + `http_c2`: `tablone.png` magic sniff `MZ` -> `application/x-dosexec`) `T1036, T1071.001, T1105` | `xor-0x5a` (`NFPQ`); 5b `2/0` | `0.36s`, `7` hlm, `LULUS` |
| 5 | `ndpi-exe_download.pcap` | ntop nDPI / Direct PE | `pcap`, `none`, `15.2 KB` | `20` pkt / `2` host / `1` obj | `2` (`executable_download` + `http_c2`: `phn34ycjtghm.exe` via `/solar.php`) `T1071.001, T1105` | `xor-0x5a` (`NFPQ`); 5b `2/0` | `0.41s`, `7` hlm, `LULUS` |
| 6 | `ndpi-trickbot.pcap` | ntop nDPI / TrickBot | `pcap`, `none`, `63.2 KB` | `74` pkt / `2` host / `1` obj | `1` (`http_c2`: `POST 82.118.225.196:7080/OK21pqJAtyyGBEo00sk`) `T1071.001` | `raw`; 5b `1/0` | `0.45s`, `6` hlm, `LULUS` |
| 7 | `ctu13-malware-http.pcap` | Stratosphere Lab CTU-13 | `pcap`, `none`, `3.5 KB` | `20` pkt / `2` host / `1` obj | `1` (`http_c2`: `POST 45.9.74.78:80/c2sock`, `TeslaBrowser/5.5`) `T1071.001` | `raw`; 5b `1/0` | `0.51s`, `6` hlm, `LULUS` |
| 8 | `wireshark.pcapng` | Wireshark SampleCaptures | `pcapng`, `none`, `301.3 KB` | `1.095` pkt / `1` host / `70` `ssl.log` | `4` (`tls_anomaly`: SNI kosong pada 4 port TLS) | `-`; 5b `4/0` | `0.49s`, `7` hlm, `LULUS` |
| 9 | `cve-2014-0160-heartbleed.pcap` | CVE-2014-0160 Heartbleed | `pcap`, `none`, `22.2 KB` | `23` pkt / `2` host / `0` obj | `1` (`tls_anomaly`: SNI kosong pada sesi OpenSSL Heartbleed) | `-`; 5b `1/0` | `0.52s`, `6` hlm, `LULUS` |
| 10 | `wireshark-tls13-rfc8446.pcap` + `.keys` | Wireshark RFC 8446 TLS 1.3 | `pcap`, `external`, `4.2 KB` | `13` pkt / `2` host / `0` obj | `1` (`tls_anomaly`; `has_keylog=True, keylog_source=external`) | `-`; 5b `1/0` | `0.53s`, `6` hlm, `LULUS` |
| 11 | `wireshark-http-tls-keylog.pcapng` | Wireshark PCAPNG DSB | `pcapng`, `pcapng_dsb`, `10.3 KB` | `17` pkt / `2` host / `0` obj | `0` alert (`has_keylog=True, keylog_source=pcapng_dsb` terdeteksi otomatis) | `-`; 5b `0/0` | `0.41s`, `5` hlm, `LULUS` |
| 12 | `m57-patents-http.pcap` | Digital Corpora M57-Patents | `pcap`, `none`, `217.7 KB` | `227` pkt / `2` host / `1` obj | `0` alert (True Negative: lalu lintas Windows Update normal `download.windowsupdate.com`) | `raw`; 5b `0/0` | `0.39s`, `6` hlm, `LULUS` |
| 13 | `azure-arya-5b-quickstart` | Azure Cloud (`stnfpkel3ev1212`, `job-nfp-dcq2v`) | Impor Blob `cases/` + `evidence/` | STIX 2.1 + `.tsr` RFC 3161 + `run.log` + PCAP bukti | Terverifikasi `verify_stix_bundle()` (`valid=True`, digest sighting & `frame_sha256` cocok) | Tersedia di Web Studio & Mode Terminal Azure | `verify_stix_bundle` `LULUS` |

**Pembuktian Uji Sabotase 1-Byte (Chain of Custody RFC 3227):** Membalik 1 bit pada salinan `bench-unit42-quiz/working/evidence.pcap` langsung menyebabkan `verify_case(require_closed=True)` berstatus **`GAGAL`** dengan laporan ketidaksesuaian SHA-256 (`tercatat 7349b0ca...` vs `sekarang 5fe06793...`).

Hasil rangkaian pengujian otomatis pada cabang integrasi (**154/154 uji otomatis lulus 100%**):

- **Uji Unit (`tests/unit`):** `144` tes lulus (`OK`), mencakup Modul 1-5, magic-byte sniffing & karantina XOR `NFPQ` (`test_extract.py`), Lapisan 5b, konektor Azure ARM/Blob/STIX/WORM/ACI exec (`test_azure_client.py`), perbaikan workbench, Web Studio (Live Terminal, WebSocket PTY, CSRF, sanitasi), dan ekspor statis GitHub Pages.
- **Evaluasi Ground Truth (`tests/eval`):** `2` tes lulus (`OK`), `evaluate.py --synthetic`: `TP=2 FP=0 FN=0 | Precision=1.00 Recall=1.00 F1=1.00`.
- **Uji Integrasi & E2E (`tests/integration`):** `8` tes lulus (`OK`), termasuk eksekusi E2E PCAP nyata sampai `nfp verify --head`, `verify_handoff()`, validasi `schemas/agent_findings.schema.json`, dan `nfp ask --head`.
- **Validasi Rule, JS & Keamanan Rahasia:** `python .github/scripts/validate_rules.py rules` lulus dengan `0` peringatan, `node --check src/nfp/web/static/app.js` lulus, dan `gitleaks` mendeteksi `0` rahasia bocor.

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

Pengguna juga dapat mengklik tombol **`Hubungkan Azure (@student.its.ac.id)`** langsung pada tab **`Azure & Kasus`** di Web Studio lokal (`python -m nfp web`), lalu menyalakan dan menggunakan terminal bash interaktif **`wb-arya`** langsung dari tab **`Azure Workbench`** pada Bottom Live Terminal (dan klik **`Stop wb-arya ($0)`** setelah selesai).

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

# Uji unit (144), evaluasi ground truth (2), dan integrasi E2E (8) -> total 154/154 PASS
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

### Dokumentasi & Pembangkitan Ulang PDF Proyek

- **Laporan Akhir Proyek (25 halaman):** [docs/Laporan Akhir Proyek Network Forensics Pipeline Kelompok 3.pdf](./docs/Laporan%20Akhir%20Proyek%20Network%20Forensics%20Pipeline%20Kelompok%203.pdf)
- **Dokumen Perencanaan Awal:** [docs/Rencana Proyek Akhir Network Forensics Pipeline.pdf](./docs/Rencana%20Proyek%20Akhir%20Network%20Forensics%20Pipeline.pdf)

```powershell
# Bangkitkan ulang Laporan Akhir Proyek (25 halaman)
python scripts/build_final_report_pdf.py

# Bangkitkan ulang PDF proposal awal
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
        JOB["Container Apps Job job-nfp<br/>env cae-nfp-wp · Debian slim<br/>Zeek 9.0.2+JA4 · TShark 4.4.19 · 2 vCPU / 4 GiB<br/>scale-to-zero"]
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
- **Contributor** di `rg-nfp-app`, untuk memantau eksekusi, log job, dan menyalakan/menghentikan workbench `wb-*`.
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
- Workbench (ACI) tidak mendapat jatah gratis: sekitar US$0,06 per jam selama Running (1 vCPU / 4 GiB, berhenti otomatis setelah 20 menit idle, maksimum 4 jam per sesi, atau dihentikan segera lewat tombol `Stop wb-arya ($0)` di Web Studio). Saat Stopped, biayanya nol.

## Modul dan Kontrak Data

Antarmuka antarmodul dibekukan berbasis berkas terstruktur agar keempat domain dapat dikembangkan paralel dan diverifikasi silang:

| Berkas / Direktori | Ditulis Oleh | Dibaca Oleh | Isi Pokok |
|---|---|---|---|
| `manifest.json` | Modul 1 (Collect) | Modul 2, 3, 5 | Format berkas, jumlah paket, rentang waktu UTC, selisih jam lokal, status key log (`none`/`external`/`pcapng_dsb`), engine ekstraksi, SHA-256 bukti |
| `custody.jsonl` | Modul 2 (Protect) | Modul 5, Verifier | Log append-only berantai hash (`prev_hash`, `entry_hash`) untuk setiap tindakan dan SHA-256 berkas |
| `zeek/*.log` (JSON) | Modul 3 (Extract) | Modul 4, Lapisan 5b | Log `conn`, `dns`, `http`, `ssl`, dan `files` berformat JSON dengan waktu UTC |
| `hosts.json` | Modul 3 (Extract) | Modul 4, 5, Lapisan 5b | Korelasi IP, MAC, nama host (DHCP/NetBIOS/Kerberos), daftar User-Agent, dan `profile_frames` |
| `http_objects/` | Modul 3 (Extract) | Modul 4, 5, Lapisan 5b | Objek HTTP/HTTPS terekspor berekstensi netral `.bin.quarantine` (dukungan `quarantine_encoding: "xor-0x5a"` / `NFPQ` untuk PE/ELF), metadata `index.json`, dan SHA-256 mentah |
| `packets.sqlite` | Modul 3 (Extract) | Modul 4, Lapisan 5b | Indeks paket 12 kolom (`frame_number`, `ts_utc`, 5-tuple, `proto`, `tcp_stream`, `zeek_uid`, `src_mac`, `nbns_name`, `kerberos_client`) |
| `alerts.json` | Modul 4 (Detect) | Modul 5, Lapisan 5b | Daftar alert deterministik berisi jenis, skor, alasan, kandidat ATT&CK, `zeek_uid`, dan `frame_number` |
| `agent_trace.jsonl` | Lapisan 5b (Agent) | Modul 2, Audit | Jejak lengkap setiap panggilan tool, argumen, ringkasan hasil, statistik inferensi Ollama, dan stempel UTC |
| `agent_findings.json` | Lapisan 5b (Verifier) | Modul 5 (Report) | Narasi kill-chain ATT&CK dengan sitasi terverifikasi serta diagnostik `mismatch` klaim dikarantina |
| `timeline.html`, `report.pdf` | Modul 5 (Report) | Analis | Dasbor linimasa UTC luring dengan filter Wireshark siap salin dan laporan PDF forensik 11 bagian |

Panduan teknis per modul tersedia di [Panduan Modul 1 & 3 (Collect & Extract)](./docs/m1-m3-collect-extract.md) dan [Panduan Lapisan 5b (Triase & Citation Verifier)](./docs/l5b-triage-agent.md).

## Perangkat dan Lingkungan Pengembangan

- Python 3.11+ sebagai bahasa orkestrasi, ekstraksi fallback & karantina XOR `NFPQ`, detektor aturan, verifikator sitasi, web server lokal + WebSocket PTY bridge, dan pembuat laporan (`Jinja2`, `ReportLab`, `sqlite3`, `hashlib`).
- Zeek (`9.0.2` di image worker/workbench Azure) dalam mode luring dengan keluaran JSON (`LogAscii::use_json=T`) untuk ekstraksi log protokol (native / Docker / WSL, dengan fallback pure-Python streaming pada host Windows).
- `tshark` (`4.4.19` di image worker/workbench Azure) dan `capinfos` dari paket Wireshark untuk validasi metadata capture, dekripsi TLS melalui `tls.keylog_file`, ekspor objek HTTP, dan pembangunan indeks `packets.sqlite`.
- Ollama lokal (`qwen2.5:7b` atau `qwen2.5:1.5b`) sebagai backend bawaan `--ai-mode local` agar metadata bukti tidak keluar dari perangkat analis; mode `api` dinonaktifkan dan beralih otomatis ke `off`.
- Konektor opsional Azure Blob Storage & ARM (`azure-storage-blob` + `azure-identity`) dengan persistent DPAPI token cache untuk `stnfpkel3ev1212` dan kontrol ACI `wb-*`.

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
    azure_client.py         # Konektor Azure Blob & ARM (DPAPI auto-connect, WORM, ACI start/stop/exec) & STIX 2.1 verifier
    collect/                # Modul 1: magic, streaming PCAP/pcapng, DSB, salinan kerja, manifest.json
    protect/                # Modul 2: SHA-256, chained custody.jsonl, verify
    extract/                # Modul 3: multi-engine (Zeek/tshark, Docker, WSL, pure-Python fallback + XOR NFPQ quarantine)
    detect/                 # Modul 4: 6 detektor aturan (termasuk http_c2 & filter AD SRV) -> alerts.json
    report/                 # Modul 5: timeline.html luring & report.pdf forensik 11 bagian (NIST SP 800-86 / RFC 3227)
      fonts/                #   static TrueType Google Sans & Google Sans Code (SIL OFL-1.1, offline)
    agent/                  # Lapisan 5b: 5 tool read-only, ReAct loop, Citation Verifier & diagnostik mismatch
    web/                    # Web Studio (Bottom Live Terminal 3 tab, Azure PTY wb-arya, pop-up AI draggable)
  schemas/                  # Skema JSON kontrak antarmodul (agent_findings.schema.json)
  tests/
    unit/                   # Uji unit tiap modul termasuk test_extract.py & test_web.py (144 tes)
    integration/            # Uji integrasi tim dan E2E pipeline pada PCAP nyata (8 tes)
    eval/                   # Generator PCAP sintetis & evaluasi TP/FP/FN/F1 answer_key.yaml (2 tes)
  scripts/
    build_final_report_pdf.py # Skrip pembangkit Laporan Akhir Proyek (25 halaman, format akademik ITS)
    export_static_site.py     # Ekspor bundel pratinjau statis GitHub Pages tersanitasi (dist-pages/)
    make_sample_pcap.py       # Rekaman sintetis (DHCP, NBNS, Kerberos, DNS, HTTP, HTTPS + key log/DSB) untuk uji
    demo_agent.py             # Pembangkit artefak sintetis 5b tanpa PCAP atau layanan eksternal
    build_proposal_pdf.py     # Skrip pembangkit PDF rencana proyek akhir
  docs/
    Laporan Akhir Proyek Network Forensics Pipeline Kelompok 3.pdf  # Laporan Akhir Proyek (25 halaman)
    Rencana Proyek Akhir Network Forensics Pipeline.pdf             # Dokumen perencanaan awal
    m1-m3-collect-extract.md  # Panduan Modul 1 (Collect) dan Modul 3 (Extract)
    l5b-triage-agent.md       # Panduan Lapisan 5b (Triase dan Citation Verifier)
    benchmarks/             # Data hasil pengujian terverifikasi 12 dataset PCAP publik (JSON)
    assets/                 # Lambang dan logo resmi ITS (lambang-its.png, logo-its.png, logo-its-banner.png)
      logos/                #   12 logo merek resmi luring (Azure, Wireshark, Zeek, Ollama, Qwen, Python, SQLite, Docker, GH Actions, MITRE ATT&CK, STIX, ITS)
    screenshots/            # 9 tangkapan layar Web Studio (Live Terminal, Azure PTY wb-arya, AI Pop-up) & laporan PDF
    adr/                    # Architecture Decision Records
```

## Tim Penyusun (Kelompok 3)

| No. | Nama Lengkap | NRP | Kontribusi & Domain Modul | Peran Telaah Silang |
|---|---|---|---|---|
| 1 | Mochammad Atha Tajuddin | `5027241093` | Spesifikasi & worker Modul 1 (Collect) dan Modul 3 (Extract), Azure Infra Terraform (`infra/`), Container Apps Job `job-nfp` (`worker/`), Workbench ACI `wb-*`, dan CI/CD GitHub Actions (`.github/`) | Menelaah Modul 4 (Detect & Evaluasi Ground Truth) |
| 2 | Oscaryavat Viryavan | `5027241053` | Modul 4 (Detect: `src/nfp/detect/`), konfigurasi deteksi & watchlist JA4 (`rules/`), serta harness Evaluasi Ground Truth (`tests/eval/`) | Menelaah Lapisan 5b (Forensic Triage Agent) |
| 3 | Nisrina Atiqah Dwiputri Ridzki | `5027231075` | Modul 2 (Protect: `src/nfp/protect/`), fondasi Modul 5 (Report: `src/nfp/report/`), dan Shared CLI awal (`src/nfp/cli.py`) | Menelaah Modul 1 & 3 (Collect & Extract) |
| 4 | Arya Bisma Putra Refman | `5027241036` | Lapisan 5b (Forensic Triage Agent, Deterministic Citation Verifier & Diagnostik Mismatch: `src/nfp/agent/`), Integrasi Pipeline Terpadu (`src/nfp/pipeline.py`, implementasi lokal `src/nfp/collect/` & `src/nfp/extract/` + karantina XOR `NFPQ`), Konektor Azure Blob/ARM/ACI PTY & Verifikator STIX (`src/nfp/azure_client.py`), Web Studio (`src/nfp/web/`), Desain Laporan PDF Forensik & Laporan Akhir Proyek (`src/nfp/report/pdf.py`, `scripts/build_final_report_pdf.py`), serta Pengujian 12 Dataset PCAP Publik | Menelaah Modul 2 & 5 (Protect & Report) |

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

Workbench adalah terminal on-demand di Azure, satu per anggota (`wb-<nama>`). Isinya identik dengan worker (`zeek 9.0.2`, `TShark 4.4.19`). Pakai workbench untuk **menyiapkan, menguji, dan memasang rule** (`wb rules`), **membuktikan** hasil pipeline (`wb verify`), **mereproduksi** kasus (`wb replay`), dan **memantau** eksekusi (`wb status`, `wb logs`). Keputusan desainnya ada di [ADR-0004](docs/adr/0004-workbench-on-demand-aci.md).

1. Start lewat Web Studio (tab **`Azure Workbench`** -> tombol **`Start / Connect wb-arya`**), Portal (`rg-nfp-app` -> `wb-<nama>` -> **Start**), `az container start -g rg-nfp-app -n wb-<nama>`, atau GitHub *Actions* -> **workbench** -> *Run workflow*.
2. Masuk lewat Web Studio Bottom Live Terminal (WebSocket PTY `/bin/bash`), Portal -> *Containers* -> *Connect* -> **`/bin/bash`**, atau `az container exec -g rg-nfp-app -n wb-<nama> --exec-command /bin/bash`.
3. Ketik `wb` untuk daftar perintah.
4. Klik **`Stop wb-arya ($0)`** di Web Studio saat selesai agar billing berhenti seketika; workbench juga berhenti sendiri setelah 20 menit tanpa aktivitas terminal/CPU (maks 4 jam) dan merekam sesi bash ke `cases/_workbench/<nama>/audit/` dengan hash chain.

Panduan lengkap tersedia di [worker/workbench/README.md](worker/workbench/README.md).

## Keamanan Data Uji

Arsip rekaman dari Malware-Traffic-Analysis.net dan sampel malware nDPI dapat berisi malware aktif. Seluruh ekstraksi dan pengujian dilakukan di lingkungan terisolasi tanpa akses jaringan keluar; berkas terekspor disimpan dengan ekstensi netral `.bin.quarantine` tanpa izin eksekusi, biner PE/ELF dikarantina otomatis dengan format defang `NFPQ` XOR `0x5A` sambil menjaga SHA-256 mentah asli, dan tidak ada objek hasil ekspor yang pernah dijalankan.
