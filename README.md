# Network Forensics Pipeline

Pipeline forensik jaringan luring untuk mengolah rekaman lalu lintas paket `.pcap` dan `.pcapng` (beserta TLS key log bila tersedia) menjadi linimasa serangan UTC, profil host terdampak, dan laporan investigasi yang tertaut hingga nomor paket. Proyek ini dikerjakan oleh Kelompok 3 sebagai Proyek Akhir (Proyek 5) mata kuliah Digital Forensics (ET234712), Program Studi Sarjana Teknologi Informasi, FTEIC, Institut Teknologi Sepuluh Nopember.

Dokumen perencanaan lengkap tersedia pada [Rencana Proyek Akhir Network Forensics Pipeline.pdf](./docs/Rencana%20Proyek%20Akhir%20Network%20Forensics%20Pipeline.pdf).

## Arsitektur Sistem

Arsitektur terbagi dua lapis: **arsitektur logis** (modul forensik di bawah) dan **deployment Azure** yang sudah terpasang (lihat [Deployment Azure](#deployment-azure)). Gambar [rancangan target awal](./docs/azure-architecture.png) masih memuat portal Container Apps dan VM uji. Keduanya belum dibangun. Alasan di balik setiap keputusan arsitektur dicatat di [Architecture Decision Records](./docs/adr/README.md).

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

## Deployment Azure

Pemrosesan di cloud bersifat **event-driven**: unggah PCAP ke blob `evidence` otomatis memicu analisis. Bila tidak ada kasus, worker turun ke nol replika, sehingga kredit tidak terpakai. Perubahan kode dan rule dari tim masuk ke Azure hanya lewat pull request yang sudah di-approve.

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

Semua resource berada di `var.location` (Indonesia Central), **kecuali** environment dan job Container Apps yang memakai `var.compute_location` (East Asia). Pembuatan environment baru di Indonesia Central ditolak Azure dengan `ManagedEnvironmentCapacityError` karena kapasitas region penuh. Bukti tetap disimpan di Indonesia Central. Worker hanya memprosesnya dari East Asia.

| Resource Group | Nama | Fungsi |
|---|---|---|
| `rg-nfp-evidence` | Storage account (`var.storage_account_name`) | Container `evidence` (bukti asli, immutability 20 hari, tidak bisa dihapus/diubah), `cases` (hasil), queue `nfp-jobs` |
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

Bukti di `evidence` tetap tidak bisa diubah atau dihapus oleh siapa pun selama masa immutability.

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

terraform output github_actions_settings   # nilai untuk Settings → Secrets and variables → Actions
```

File rahasia (`terraform.tfvars`, `backend.hcl`, `*.tfplan`, `*.tfstate`, `.env*`) sudah tercantum di `.gitignore`.

Setelah apply pertama, ada tiga pengaturan di GitHub:
1. **Secrets** `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` dan **variable** `NFP_STORAGE_ACCOUNT`, diisi dari output di atas.
2. Package GHCR `nfp` → *Manage Actions access* → tambahkan repo ini dengan role **Write**. Package tetap **private**. Package `nfp-workbench` dibuat otomatis oleh workflow `workbench`; pastikan visibilitasnya juga **private**.
3. Branch protection `main`: wajib pull request, 1 approval, dan *Require review from Code Owners*.

### Biaya

- Job hanya ditagih selama eksekusi berjalan. Saat tidak ada kasus, biaya compute nol.
- Setiap subscription juga mendapat jatah gratis Container Apps per bulan (180.000 vCPU-detik dan 360.000 GiB-detik).
- Biaya tetap yang kecil: blob storage, Log Analytics, dan Event Grid (per operasi).
- Workbench (ACI) **tidak** mendapat jatah gratis: ±US$0,06 per jam selama Running (1 vCPU / 4 GiB, perkiraan harga Linux; cek kalkulator Azure untuk Indonesia Central), maksimum ±US$0,25 per sesi karena batas 4 jam. Saat Stopped, biayanya nol.
- Transfer data antar-region: worker di East Asia mengunduh PCAP dari Indonesia Central, sehingga ada biaya *bandwidth* per GB. Untuk PCAP berukuran puluhan MB, biayanya sangat kecil.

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

Seluruh modul inti (Modul 1 sampai 5), Lapisan 5b, konektor Azure opsional, dan antarmuka Web Studio lokal terintegrasi melalui satu CLI bersama `python -m nfp`:

- `src/nfp/collect/` (Modul 1): validasi magic `.pcap`/`.pcapng`, deteksi Decryption Secrets Block (`0x0000000A`), validasi `--keylog` opsional, pembacaan metadata streaming, salinan kerja setelah hash bukti awal dicatat, dan `manifest.json`.
- `src/nfp/protect/` (Modul 2): hash SHA-256 streaming, `custody.jsonl` berantai (`prev_hash`, `entry_hash`), proteksi penutupan dengan pemeriksaan ulang bukti (`evidence_rechecked`), dan verifikasi mandiri `nfp verify`.
- `src/nfp/extract/` (Modul 3): ekstraktor multi-engine (`auto|native|docker|wsl|python`) menggunakan Zeek JSON + `tshark` (termasuk dekripsi TLS key log) atau fallback pure-Python streaming (`python-fallback`) untuk menghasilkan `zeek/*.log`, `hosts.json`, `http_objects/index.json` (`*.bin.quarantine`), dan `packets.sqlite`.
- `src/nfp/detect/` (Modul 4): empat detektor aturan deterministik (Beacon C2, DNS tunneling, eksfiltrasi data, unduhan berkas eksekusi dan anomali TLS/JA4) dengan ambang eksternal di `rules/detectors.json` dan `rules/ja4_watchlist.json`.
- `src/nfp/agent/` (Lapisan 5b): 5 tool read-only dengan batas maksimum 8 panggilan, Deterministic Citation Verifier, korelasi kronologis MITRE ATT&CK, verifikasi handoff `verify_handoff()`, dukungan Ollama lokal (`qwen2.5:7b` / `qwen2.5:1.5b`, timeout dapat diatur melalui `NFP_OLLAMA_TIMEOUT`, model melalui `NFP_OLLAMA_MODEL`), serta fallback otomatis ke `--ai-mode off`.
- `src/nfp/report/` (Modul 5): dasbor `timeline.html` luring (`default-src 'none'`) dan `report.pdf` dengan validasi handoff Lapisan 5b serta atribusi metode aktual (`local` vs `off`).
- `src/nfp/azure_client.py` dan `src/nfp/web/`: konektor opsional Azure Blob Storage (`stnfpkel3ev1212`, container `evidence` dan `cases`), verifikator Proof-Carrying STIX 2.1, serta Web Studio lokal (`python -m nfp web`).

Selama belum ada paket instalasi, set `PYTHONPATH=src` sebelum menjalankan `python -m nfp`.

### Ringkasan Perintah CLI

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

# 6. Buka antarmuka Web Studio lokal (default http://127.0.0.1:8765)
python -m nfp web --cases-dir cases --storage-account stnfpkel3ev1212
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

Mode `local` menghubungi Ollama di loopback (`127.0.0.1:11434`, default mencoba `qwen2.5:7b` lalu `qwen2.5:1.5b` saat 404 atau timeout) dan kembali otomatis ke aturan luring (`off`) bila Ollama tidak aktif. Mode `api` selalu beralih ke `off` karena API eksternal dinonaktifkan.

Untuk membangkitkan ulang PDF proposal dari sumber Python ReportLab (memerlukan Python 3.11+, paket `reportlab`, serta font lokal Poppins dan Consolas pada Windows):

```bash
python scripts/build_proposal_pdf.py
```

## Perangkat dan Lingkungan Pengembangan

Pengembangan utama dan pengujian dijalankan secara lokal di laptop anggota menggunakan Docker (atau WSL2 pada Windows) dengan versi perangkat yang dibekukan:

- Python 3.11+ sebagai bahasa orkestrasi, detektor aturan, verifikator sitasi, dan pembuat laporan (`Jinja2`, `ReportLab`, `sqlite3`, `hashlib`).
- Zeek dalam mode luring dengan keluaran JSON (`LogAscii::use_json=T`) untuk ekstraksi log protokol.
- `tshark` dan `capinfos` dari paket Wireshark untuk validasi metadata capture, dekripsi TLS melalui `tls.keylog_file`, ekspor objek HTTP, dan pembangunan indeks `packets.sqlite`.
- Ollama lokal (misalnya `qwen2.5:7b` atau `qwen2.5:1.5b`) sebagai backend bawaan `--ai-mode local` agar metadata bukti tidak keluar dari perangkat analis; mode `api` dinonaktifkan dan beralih otomatis ke `off`.
- Konektor opsional Azure Blob Storage (`azure-storage-blob` + `azure-identity`) untuk menelusuri dan memverifikasi kasus pada storage account `stnfpkel3ev1212` (menggunakan `az login` di laptop atau Managed Identity di cloud), dengan degradasi luring yang jujur saat tidak terautentikasi.

Mesin virtual gratis Azure for Students (B1s, B2pts v2, B2ats v2) hanya memiliki RAM 1 GiB, sehingga tidak cukup untuk ekstraksi Zeek atas rekaman puluhan megabita maupun inferensi Ollama lokal. VM Azure hanya digunakan untuk uji cadangan ringan dan selalu dihentikan lewat portal Azure (Stop/Deallocate) agar kuota kredit tidak terus berkurang.

## Struktur Repositori

Struktur berikut mencakup seluruh modul pipeline yang telah terintegrasi beserta konfigurasi aturan, worker cloud, dan pengujian:

```text
network-forensics-fp-kelompok3-fordig/
  .github/
    workflows/rules.yml    # PR: validasi rules/  | merge main: upload ke blob cases/_config/
    workflows/worker.yml   # PR: build + smoke test | merge main: push GHCR + update job-nfp
    workflows/workbench.yml # PR: build + uji siklus hidup | merge main: push GHCR | manual: start workbench
    scripts/validate_rules.py
    CODEOWNERS             # rules/ worker/ infra/ .github/ wajib approve Atha
  infra/                   # Terraform Azure: storage, Event Grid, queue, job, identity, akses (Atha)
  rules/                   # Konfigurasi deteksi JSON yang ter-deploy otomatis ke cases/_config/ (Oscaryavat)
    detectors.json         #   ambang detektor, allowlist, port dikecualikan, filter eksternal
    ja4_watchlist.json     #   watchlist JA4 non-browser C2 [{ja4, label}]
  worker/                  # Image worker Debian slim: Dockerfile, nfp.py, requirements.txt (Atha)
    workbench/             #   image workbench: helper wb, watchdog idle/TTL, perekam sesi (Atha)
  src/nfp/
    cli.py                 # Orkestrator CLI: nfp run, detect, verify, report, triage, ask, web
    pipeline.py            # Orkestrator pipeline end-to-end (Collect -> Protect -> Extract -> Detect -> 5b -> Report)
    azure_client.py        # Konektor Azure Blob Storage & verifikator Proof-Carrying STIX 2.1
    collect/               # Modul 1: magic, streaming PCAP/pcapng, DSB, salinan kerja, manifest.json
    protect/               # Modul 2: SHA-256, chained custody.jsonl, verify
    extract/               # Modul 3: multi-engine (Zeek/tshark, Docker, WSL, pure-Python fallback)
    detect/                # Modul 4: 4 detektor aturan -> alerts.json
    report/                # Modul 5: timeline.html luring & report.pdf
    agent/                 # Lapisan 5b: 5 tool read-only, ReAct loop, Citation Verifier
    web/                   # Antarmuka Web Studio lokal (nfp web)
  schemas/                 # Skema JSON kontrak antarmodul & fixture uji
  tests/
    unit/                  # Uji unit tiap modul
    integration/           # Uji integrasi tim dan E2E pipeline pada PCAP nyata
    eval/                  # Generator PCAP sintetis & evaluasi TP/FP/FN/F1 answer_key.yaml
  scripts/
    demo_agent.py          # Pembangkit artefak sintetis 5b tanpa PCAP atau layanan eksternal
    build_proposal_pdf.py  # Skrip pembangkit PDF rencana proyek akhir
  docs/                    # Ringkasan teknis satu halaman per domain modul, diagram arsitektur
    adr/                   # Architecture Decision Records (keputusan desain + alasannya)
```

## Tim Penyusun (Kelompok 3)

Beban implementasi dan pengujian dibagi merata (~25% per anggota) ke dalam empat domain yang ortogonal dengan skema telaah silang melingkar melalui pull request:

| No. | Nama Lengkap | NRP | Domain Modul (~25% Beban) | Peran Telaah Silang |
|---|---|---|---|---|
| 1 | Mochammad Atha Tajuddin | `5027241093` | Modul 1 (Collect) & Modul 3 (Extract): `src/nfp/collect/`, `src/nfp/extract/`, `worker/`, `infra/`, `.github/` | Menelaah Modul 4 (Detect & Evaluasi Ground Truth) |
| 2 | Oscaryavat Viryavan | `5027241053` | Modul 4 (Detect) & Evaluasi Ground Truth: `src/nfp/detect/`, `rules/`, `tests/eval/` | Menelaah Lapisan 5b (Forensic Triage Agent) |
| 3 | Nisrina Atiqah Dwiputri Ridzki | `5027231075` | Modul 2 (Protect), Modul 5 (Report) & CLI: `src/nfp/protect/`, `src/nfp/report/`, `src/nfp/cli.py` | Menelaah Modul 1 & 3 (Collect & Extract) |
| 4 | Arya Bisma Putra Refman | `5027241036` | Lapisan 5b (Forensic Triage Agent & Citation Verifier): `src/nfp/agent/`, `nfp ask` | Menelaah Modul 2 & 5 (Protect & Report) |

Alokasi di atas merupakan pembagian awal Kelompok 3 pada tahap perencanaan dan dapat disesuaikan berdasarkan kesepakatan tim sebelum pembekuan implementasi.

## Alur Kerja Tim

Semua perubahan masuk lewat **pull request**. Tidak ada yang push langsung ke `main`, dan tidak ada yang mengubah Azure secara manual. Jejak PR (siapa mengubah apa, siapa yang menyetujui, kapan ter-deploy) menjadi bagian dari traceability proyek.

### Langkah umum

```bash
git switch main && git pull
git switch -c feat/m4-detect-ja4-rule      # nama branch: feat/<modul>-<ringkas>
# ... edit file di folder domain masing-masing ...
git add <file> && git commit -m "detect: tambah watchlist JA4 Cobalt Strike"
git push -u origin feat/m4-detect-ja4-rule
# buka Pull Request ke main di GitHub, lalu minta review sesuai tabel telaah silang di atas
```

Anggota perlu ditambahkan sebagai *collaborator* (Write) agar bisa membuat branch di repo ini.

### Di folder mana saya bekerja, dan apa yang terjadi setelah merge?

| Folder | Pemilik | Isi | Saat PR dibuka | Setelah PR di-approve & merge |
|---|---|---|---|---|
| `rules/` | Oscaryavat | Rule deteksi JSON (`ja4_watchlist.json`, ambang & allowlist menyusul). Format: [rules/README.md](./rules/README.md) | Format divalidasi otomatis | Ter-upload ke `cases/_config/` dan langsung dipakai kasus berikutnya, tanpa build ulang (approve: Atha). Rule juga bisa dipasang langsung dari workbench (`wb rules push`); yang terakhir menang |
| `worker/` | Atha | `Dockerfile`, `nfp.py`, `requirements.txt` | Image di-build + smoke test (Zeek/JA4, tshark, Python) | Image `sha-<commit>` di-push ke GHCR dan `job-nfp` otomatis memakai image baru (approve: Atha) |
| `infra/` | Atha | Terraform | Tidak ada workflow | Dijalankan manual oleh Atha (`terraform plan` / `apply`) |
| `src/nfp/<modul>/` | Sesuai tabel tim | Kode modul 1–5 & Lapisan 5b | Review rekan sesuai telaah silang | Belum ter-deploy otomatis; diintegrasikan ke image worker pada tahap integrasi |

### Menguji lokal sebelum PR

Image worker identik dengan yang berjalan di Azure. Package-nya **private**: minta Atha menambahkan akun GitHub-mu di *Package settings → Manage access*, lalu login dengan PAT classic (`read:packages`):

```bash
echo "$GHCR_PAT" | docker login ghcr.io -u <username-github> --password-stdin

# jalankan analisis pada pcap lokal, memakai rule dari repo
docker run --rm -v "$PWD":/data ghcr.io/atoktajuddin/nfp:<tag> \
  run /data/sample.pcap --case demo --out /data/out \
  --watchlist /data/rules/ja4_watchlist.json --no-tsa

# masuk ke shell image (setara docker exec -it)
docker run --rm -it -v "$PWD":/data --entrypoint bash ghcr.io/atoktajuddin/nfp:<tag>

# validasi rules sebelum PR
python3 .github/scripts/validate_rules.py rules
```

### Menguji di cloud dan memantau pipeline

Pengujian di cloud hanya untuk validasi akhir. Setiap berkas di `evidence` **tidak bisa dihapus selama 20 hari**.

```bash
# unggah bukti, otomatis memicu job dalam ±1-2 menit
az storage blob upload --auth-mode login --account-name <storage> -c evidence \
  -f sample.pcap -n <case-id>/sample.pcap

# status eksekusi & log
az containerapp job execution list -n job-nfp -g rg-nfp-app -o table
az containerapp job logs show -n job-nfp -g rg-nfp-app --container nfp --execution <nama-eksekusi> --follow

# hasil
az storage blob list --auth-mode login --account-name <storage> -c cases --prefix <case-id>/ -o table
```

Semua langkah di atas juga bisa dijalankan dari workbench dengan perintah yang lebih pendek (`wb submit`, `wb status`, `wb logs`, `wb cases`). Lihat [Workbench](#workbench).

Pesan yang gagal lebih dari 3 kali dipindahkan ke `cases/_failed/`. Riwayat dan log setiap eksekusi juga bisa dilihat di Azure Portal: `rg-nfp-app` → `job-nfp` → *Execution history*.

### Workbench

Workbench adalah terminal on-demand di Azure, satu per anggota (`wb-<nama>`). Isinya identik dengan worker. Pakai workbench untuk **menyiapkan, menguji, dan memasang rule** (`wb rules`), **membuktikan** hasil pipeline (`wb verify`), **mereproduksi** kasus (`wb replay`), dan **memantau** eksekusi (`wb status`, `wb logs`). Workbench juga dipakai saat demo. Keputusan desainnya ada di [ADR-0004](docs/adr/0004-workbench-on-demand-aci.md).

1. Start lewat Portal (`rg-nfp-app` → `wb-<nama>` → **Start**), `az container start -g rg-nfp-app -n wb-<nama>`, atau GitHub *Actions* → **workbench** → *Run workflow*.
2. Masuk lewat Portal → *Containers* → *Connect* → **`/bin/bash`**, atau `az container exec -g rg-nfp-app -n wb-<nama> --exec-command /bin/bash`.
3. Ketik `wb` untuk daftar perintah.
4. Tidak perlu dimatikan. Workbench berhenti sendiri setelah 20 menit tanpa aktivitas terminal/CPU, walaupun terminal masih terbuka (maks 4 jam). Workbench tetap Stopped sampai di-Start manual lagi. Setiap sesi bash direkam ke `cases/_workbench/<nama>/audit/` (hash chain), dan folder `/work` disimpan lalu dipulihkan di Start berikutnya.

Workbench tidak bisa menghapus apa pun di storage dan tidak bisa mengubah hasil resmi kasus. Rule aktif bisa dipasang dari workbench (`wb rules push`, tercatat di `_config/_history/` + rekaman sesi) maupun lewat PR ke `rules/`; yang terakhir menang ([ADR-0006](docs/adr/0006-workbench-boleh-mengubah-rule-aktif.md)). Kode tetap diubah lewat PR. Panduan lengkap ada di [worker/workbench/README.md](worker/workbench/README.md).

## Jadwal Pelaksanaan dan Keamanan Data Uji

Pengembangan mengikuti linimasa sepuluh hari menuju evaluasi akhir:

1. Hari 1-2: finalisasi arsitektur, inisialisasi repositori, pengunduhan minimal lima latihan dari Malware-Traffic-Analysis.net beserta penyusunan `answer_key.yaml`, pembangunan `Dockerfile`, dan pembekuan skema JSON/SQLite serta fixture contoh.
2. Hari 3-7: pembangunan paralel pada cabang per domain (`feat/m1-m3-collect-extract`, `feat/m4-detect-eval`, `feat/m2-m5-protect-report`, `feat/l5b-triage-agent`), pengujian unit, penyusunan catatan satu halaman per domain, dan telaah silang pull request.
3. Checkpoint Week 15: pemeriksaan bukti eksekusi setiap modul pada data latihan.
4. Hari 8-10: integrasi end-to-end menjadi satu perintah CLI, pengujian matriks sepuluh kasus (termasuk uji sabotase, tanpa key log, holdout, Citation Verifier, dan fallback luring `--ai-mode off`), penyetelan ambang, penulisan laporan akhir, tag rilis `v1.0`, dan gladi bersih demonstrasi.
5. Week 16: demonstrasi langsung pada berkas bukti publik baru serta pemaparan rancangan dan kode oleh tiap anggota Kelompok 3.

Arsip rekaman dari Malware-Traffic-Analysis.net dibagikan dalam ZIP berpassword dan objek HTTP yang diekspor dapat berisi malware aktif. Seluruh ekstraksi dan pengujian dilakukan di dalam mesin virtual atau kontainer terisolasi tanpa akses jaringan keluar, berkas terekspor disimpan dengan ekstensi netral `.bin.quarantine` tanpa izin eksekusi, dan tidak ada objek hasil ekspor yang pernah dijalankan.
