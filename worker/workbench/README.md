# Workbench nfp

Workbench adalah terminal on-demand di Azure untuk **menguji rule**, **membuktikan** dan **mereproduksi** hasil pipeline, serta **memantau** eksekusi. Keputusan desainnya ada di [ADR-0004](../../docs/adr/0004-workbench-on-demand-aci.md) dan [ADR-0005](../../docs/adr/0005-workbench-custom-role-tanpa-delete.md).

- **Satu per anggota:** `wb-atha`, `wb-nisrina`, `wb-oscar`, `wb-arya` (Azure Container Instances, `rg-nfp-app`, Indonesia Central, 1 vCPU / 4 GiB).
- **Isinya identik dengan worker `job-nfp`:** Zeek + JA4, tshark, dan `nfp.py` versi `main`. Ditambah helper **`wb`** dan `nano`, `vim`, `less`, `jq`.
- **Mati otomatis** setelah **20 menit tanpa aktivitas**, atau setelah **4 jam**. Sesudahnya statusnya *Stopped*, compute tidak ditagih, dan workbench **tidak menyala sendiri**: Start lagi secara manual saat dibutuhkan.
- **Setiap sesi bash direkam** untuk jejak audit. Folder `/work` disimpan saat berhenti dan dipulihkan saat Start berikutnya.

## Daftar isi

1. [Batas peran: apa yang bisa dan tidak bisa](#1-batas-peran-apa-yang-bisa-dan-tidak-bisa)
2. [Menyalakan, masuk, dan berhenti](#2-menyalakan-masuk-dan-berhenti)
3. [Alur kerja](#3-alur-kerja)
   - [A. Membuat dan menguji rule](#a-membuat-dan-menguji-rule)
   - [B. Menguji pipeline end-to-end dengan PCAP](#b-menguji-pipeline-end-to-end-dengan-pcap)
   - [C. Membuktikan hasil kasus (verify & replay)](#c-membuktikan-hasil-kasus-verify--replay)
4. [Referensi perintah `wb`](#4-referensi-perintah-wb)
5. [Folder `/work`, state, dan jejak audit](#5-folder-work-state-dan-jejak-audit)
6. [Pemecahan masalah](#6-pemecahan-masalah)
7. [Pengembangan: uji lokal tanpa Azure](#7-pengembangan-uji-lokal-tanpa-azure)

## 1. Batas peran: apa yang bisa dan tidak bisa

| Bisa dari workbench | Tidak bisa dari workbench (lewat jalur lain) |
|---|---|
| Mengambil rule aktif, mengedit draft, memvalidasi, dan **mengetes** rule pada PCAP (`wb rules`) | **Memasang rule ke pipeline.** Wajib lewat PR ke `rules/`: di-approve code owner, lalu di-deploy workflow `rules` |
| Upload PCAP bukti ke `evidence/` (`wb submit`), yang memicu pipeline | Menghapus atau menimpa bukti (immutability 20 hari + role tanpa delete) |
| Membaca semua hasil kasus, log eksekusi, dan isi antrean | Mengubah hasil resmi `cases/<kasus>/`, `_config/`, `_index/` |
| Menjalankan `nfp.py` secara lokal pada PCAP apa pun | Mengubah kode worker atau image. Lewat PR ke `worker/` |
| Menyimpan pekerjaan di `/work` (otomatis tersimpan) | Menghapus apa pun di storage, termasuk rekaman audit |

Kenapa rule tidak bisa langsung dipasang dari workbench? Setiap rule yang aktif harus bisa ditelusuri: siapa yang mengubah, siapa yang menyetujui, dan kapan ter-deploy. Jejak itu dicatat oleh PR beserta metadata `git_commit`/`git_actor` di blob. Karena itu, workbench menjadi tempat **menyiapkan dan membuktikan** rule, sedangkan PR menjadi tempat **memasangnya**.

## 2. Menyalakan, masuk, dan berhenti

### Menyalakan (pilih salah satu)

| Cara | Langkah |
|---|---|
| Azure Portal | `rg-nfp-app` → `wb-<nama>` → **Start**. Tunggu status *Running* (±1 menit) |
| Azure CLI | `az container start -g rg-nfp-app -n wb-<nama>` |
| GitHub | *Actions* → **workbench** → *Run workflow* → pilih nama di `start` |

### Masuk ke terminal

- **Portal:** `wb-<nama>` → *Containers* → tab *Connect* → pilih **`/bin/bash`** → *Connect*.
- **CLI:** `az container exec -g rg-nfp-app -n wb-<nama> --exec-command /bin/bash`

> - Pilih **`/bin/bash`**, jangan `/bin/sh`: hanya bash yang direkam.
> - Masuk hanya ke workbench milikmu sendiri. Ini kebijakan tim, dan semua sesi tercatat atas nama workbench.

Saat masuk, muncul banner berisi nama anggota dan image. Prompt-nya `[wb:<nama>] ~ #` (`~` = `/work`). Ketik `wb` untuk daftar perintah, dan `wb <perintah> -h` untuk detail opsi.

### Berhenti

Workbench tidak perlu dimatikan manual.

- **Aktif** = ada ketikan atau output di terminal, **atau** ada proses yang memakai CPU. Contohnya `zeek` pada PCAP besar yang tidak mengeluarkan output tetap dihitung aktif.
- **Idle** = 20 menit tanpa keduanya, **termasuk terminal yang dibiarkan terbuka tapi diam**.
- **5 menit sebelum berhenti** muncul peringatan di terminal. Tekan Enter kalau masih dipakai.
- **Batas keras 4 jam** sejak Start. Peringatan muncul 10 menit sebelumnya.
- Selesai lebih awal? Jalankan **`wb stop`**. Rekaman dan `/work` disimpan dulu, lalu workbench *Stopped*. Ini lebih aman daripada tombol **Stop** di Portal, yang menghentikan container dari luar sehingga penyimpanan tidak dijamin sempat berjalan.

Setelah berhenti, statusnya *Stopped* dan tetap begitu sampai di-Start lagi.

## 3. Alur kerja

### A. Membuat dan menguji rule

Untuk anggota yang mengurus `rules/` (saat ini `ja4_watchlist.json`).

```bash
# 1. Ambil rule yang sedang aktif di pipeline ke /work/rules/
wb rules pull
#   /work/rules/ja4_watchlist.json  <- _config/ja4_watchlist.json  (commit ae047a7, oleh AtokTajuddin)

# 2. Cari kandidat JA4 dari PCAP: tes dengan rule saat ini, lalu lihat tabel "JA4 yang terlihat"
wb rules test --case demo-01          # PCAP bukti milik kasus yang sudah ada di pipeline
wb rules test --pcap /work/uji.pcap   # atau PCAP lokal di /work (tidak di-upload ke mana pun)

# 3. Edit draft
nano /work/rules/ja4_watchlist.json   # atau vim

# 4. Validasi: aturannya sama persis dengan CI di PR
wb rules check

# 5. Tes draft: nfp.py dijalankan dengan rule AKTIF dan DRAFT pada PCAP yang sama
wb rules test --case demo-01

# 6. Ringkasan perubahan untuk deskripsi PR
wb rules diff
```

Contoh output `wb rules test`:

```text
DETEKSI dengan rule DRAFT (dibandingkan rule aktif):
  status  detector         ja4                                    koneksi  label / SNI
  BARU    ja4_watchlist    t13d3014h1_1d37bd780c83_5ae85263eb3b         5  uji: klien python urllib

JA4 yang terlihat di PCAP (1 unik, maks 20 teratas):
  di draft ja4                                    koneksi  SNI
  ya       t13d3014h1_1d37bd780c83_5ae85263eb3b         5  example.com, github.com, www.cloudflare.com
  INFO 1 JA4 di draft tidak muncul di PCAP ini (bukan error, hanya tidak teruji di sini)

RINGKASAN: 1 deteksi baru, 0 hilang, 0 sama.
```

| Status | Arti |
|---|---|
| `BARU` | Terdeteksi dengan draft, tidak dengan rule aktif. Ini efek dari rule baru |
| `HILANG` | Terdeteksi dengan rule aktif, tidak lagi dengan draft. Ada entri yang dihapus atau diubah. Pastikan memang disengaja |
| `SAMA` | Terdeteksi dengan keduanya |

Deteksi `tls_missing_sni` tidak bergantung pada watchlist, jadi selalu `SAMA`.

**7. Pasang lewat PR.** Setelah hasil tes sesuai, salin isi `/work/rules/ja4_watchlist.json` (`cat` lalu salin dari terminal) dan ajukan lewat GitHub. Tidak perlu clone atau git:

1. Buka repo di GitHub → folder `rules/` → `ja4_watchlist.json` → ikon pensil (*Edit this file*).
2. Tempel isi draft, lalu klik *Commit changes…* → pilih **Create a new branch … and start a pull request**.
3. Di deskripsi PR, tempel output `wb rules diff` dan ringkasan `wb rules test` (kasus/PCAP apa yang dipakai). Ini menjadi bukti uji rule.
4. Workflow `rules` memvalidasi PR, lalu code owner me-review dan approve.
5. Setelah merge, rule ter-deploy ke `cases/_config/` dalam ±1 menit. Kasus berikutnya langsung memakainya. Cek dengan `wb rules diff`: hasilnya harus `sama dengan versi aktif`.

> `wb rules test` **tidak** mengunggah apa pun dan tidak membuat eksekusi `job-nfp`. Semua berjalan di dalam workbench, tanpa stempel waktu TSA.

### B. Menguji pipeline end-to-end dengan PCAP

```bash
# 1. Siapkan PCAP di /work (mis. hasil tangkapan, atau unduh dari sumber dataset publik)
ls -lh /work/*.pcap

# 2. Unggah sebagai bukti. Nama case = folder di evidence/ dan cases/
wb submit /work/sample.pcap --case demo-01
#   muncul konfirmasi + SHA-256; bukti TIDAK BISA dihapus selama 20 hari

# 3. Pantau: pesan antrean diambil job dalam ±1-2 menit
wb status
#   antrean nfp-jobs: ±0 pesan menunggu
#   mulai                        status      selesai                      nama
#   2026-12-16T03:10:05+00:00    Succeeded   2026-12-16T03:11:40+00:00    job-nfp-k2x9a

# 4. Log eksekusi (masuk Log Analytics dengan jeda ±5 menit)
wb logs job-nfp-k2x9a

# 5. Lihat hasil
wb cases                 # daftar kasus
wb cases demo-01         # file di cases/demo-01/<sha256>/
```

Nama `--case` disederhanakan dengan aturan yang sama seperti pipeline: karakter selain huruf, angka, `-`, dan `_` diganti `-`. Contohnya `Kasus 02!` menjadi `Kasus-02`.

### C. Membuktikan hasil kasus (verify & replay)

```bash
wb verify demo-01
#   OK   SHA-256 bukti cocok dengan bundle: a3f4324c7aa374f3…
#   OK   SHA-256 bundle cocok dengan run.json
#   OK   token RFC 3161 valid untuk bundle ini (waktu TSA: Dec 15 14:40:26 2026 GMT)
#   HASIL: LULUS

wb replay demo-01
#   OK   observations.json identik (5 koneksi)
#   OK   indicator        1 objek identik
#   ...
#   HASIL: DETERMINISTIK (identik)
```

- **`verify`** memeriksa secara independen bahwa bukti, bundle STIX, dan token stempel waktu cocok satu sama lain. Satu byte berubah di mana pun → `GAGAL`.
- **`replay`** menjalankan ulang analisis pada PCAP yang sama dan membandingkannya dengan hasil resmi. Field waktu dan versi alat diabaikan.
  - Kalau indicator/sighting berbeda, biasanya karena watchlist di `_config/` sudah berubah sejak run resmi.

Keduanya juga bisa dijalankan pada folder hasil lokal:

```bash
wb verify --dir /work/hasil --pcap /work/sample.pcap
```

## 4. Referensi perintah `wb`

| Perintah | Fungsi | Opsi penting |
|---|---|---|
| `wb whoami` | Anggota, image + commit, batas idle/TTL, identity | |
| `wb rules pull` | Salin rule aktif `cases/_config/*.json` ke `/work/rules/`. Draft yang berbeda tidak ditimpa | `--dir`, `--force` |
| `wb rules check` | Validasi draft dengan validator CI (`.github/scripts/validate_rules.py`) | `--dir` |
| `wb rules diff` | Bandingkan draft dengan rule aktif (entri tambah/hapus/ubah label) | `--dir` |
| `wb rules test` | Jalankan `nfp.py` dengan rule aktif dan draft pada PCAP yang sama. Tampilkan deteksi BARU/HILANG/SAMA dan JA4 yang terlihat | `--case <id>` atau `--pcap <file>`, `--sha`, `--dir` |
| `wb submit <pcap> --case <id>` | Upload ke `evidence/<id>/<nama file>`. Memicu pipeline | `-y` (tanpa konfirmasi) |
| `wb status` | Isi antrean `nfp-jobs` + eksekusi `job-nfp` terbaru | `-n 20` |
| `wb logs <eksekusi>` | Log console satu eksekusi dari Log Analytics | `--hours 72` |
| `wb cases [<id>]` | Daftar kasus, atau daftar file satu kasus | `--sha` |
| `wb verify <id>` | Verifikasi independen hash + RFC 3161. Memakai `python -m nfp verify` (Modul 2) bila tersedia | `--sha`, `--dir` + `--pcap` |
| `wb replay <id>` | Uji determinisme terhadap hasil resmi | `--sha`, `--watchlist`, `--dir` + `--pcap` |
| `wb stop` | Berhenti sekarang dengan rapi: audit + `/work` disimpan, lalu *Stopped* | `-y` |
| `wb state list \| save \| restore [<nama>]` | Kelola snapshot `/work`. `restore` tanpa nama = snapshot terbaru | |
| `wb audit list \| verify` | Daftar sesi terekam / cek keutuhan hash chain + SHA-256 setiap file | `--member <nama>` |

`--sha` hanya diperlukan kalau satu kasus berisi lebih dari satu PCAP. Tanpa `--sha`, `wb` memakai yang terakhir (urutan SHA) dan memberi tahu.

Kode keluar (*exit code*): `0` sukses/lulus, `1` gagal/ada perbedaan, `2` salah pemakaian. Ini berguna untuk skrip.

## 5. Folder `/work`, state, dan jejak audit

- `/work` adalah folder kerja sekaligus `HOME`. Simpan semua pekerjaan di sini: draft rule (`/work/rules/`), PCAP uji, catatan.
- Saat workbench berhenti, isi `/work` disimpan ke `cases/_workbench/<nama>/state/<waktu>.tar.gz`. Snapshot terbaru dipulihkan otomatis saat Start.
  - Snapshot lama: `wb state list` lalu `wb state restore <nama>`.
  - Simpan manual kapan saja: `wb state save`.
- **Tidak ikut disimpan** (kredensial): `.ssh`, `.git-credentials`, `.config/gh`, `.azure`, `.docker`, `.netrc`, `.env*`, `*.pem`, `*.key`, `.bash_history`.
- File di luar `/work` (mis. `/tmp`) **hilang** saat workbench berhenti.

Setiap sesi bash diunggah ke `cases/_workbench/<nama>/audit/`:

```text
audit/<waktu>-<pid>/session.log     # semua yang tampil di terminal
audit/<waktu>-<pid>/timing.log      # untuk diputar ulang
audit/<waktu>-<pid>/bash_history    # perintah + cap waktu
audit/<waktu>-<pid>/manifest.json   # anggota, waktu, image, commit, SHA-256 setiap file
audit/chain.jsonl                   # satu baris per sesi, terhubung lewat prev_hash
```

Untuk memutar ulang sesi saat demo, unduh `session.log` + `timing.log`, lalu jalankan `scriptreplay -t timing.log session.log`.

Rekaman **tidak immutable**, tetapi perubahan sekecil apa pun terdeteksi oleh `wb audit verify` (`HASIL: TIDAK UTUH`).

## 6. Pemecahan masalah

| Gejala | Penyebab / solusi |
|---|---|
| Start gagal `ContainerGroupQuotaReached` | Kuota ACI 6 vCPU per region penuh. Tunggu workbench lain berhenti |
| Connect: *container is not running* | Workbench sudah berhenti (idle/4 jam). Start lagi |
| Terminal tertutup sendiri | Idle 20 menit atau batas 4 jam. Pekerjaan di `/work` sudah tersimpan, Start lagi |
| `wb logs`: *belum ada log job di Log Analytics* | Tabel log baru terbentuk setelah eksekusi pertama, dan log masuk dengan jeda ±5 menit |
| `wb cases <id>`: *belum ada hasil* | Pipeline belum selesai (`wb status`), atau ID kasus salah. Cek `wb cases` |
| `wb submit`: *sudah ada* | Bukti tidak bisa ditimpa. Ganti nama file atau `--case` |
| `wb rules pull`: *tidak ditimpa* | Ada draft berbeda di `/work/rules/`. Pakai `--force` kalau memang mau dibuang |
| `AuthorizationPermissionMismatch` | Aksi di luar hak workbench (lihat [bagian 1](#1-batas-peran-apa-yang-bisa-dan-tidak-bisa)) |

## 7. Pengembangan: uji lokal tanpa Azure

Variabel `WB_OFFLINE_DIR` mengganti blob storage dengan folder lokal, berlayout sama: `<dir>/cases/...` dan `<dir>/evidence/...`.

```bash
# dari root repo; base image private: docker login ghcr.io dulu
docker build --build-context rules-validator=.github/scripts \
  --build-arg BASE_IMAGE=ghcr.io/atoktajuddin/nfp:main -t nfp-workbench:dev worker/workbench

docker run -d --name wbt -e WB_OFFLINE_DIR=/store -e WB_MEMBER=dev -e WB_IDLE_MIN=1 \
  -v "$PWD/wbstore:/store" nfp-workbench:dev
docker exec -it wbt bash        # sesi terekam; diamkan 1 menit
docker logs wbt                 # watchdog: audit + state ke ./wbstore/cases/_workbench/dev/
```

| File | Fungsi |
|---|---|
| `Dockerfile` | `FROM` image worker (`nfp:main`) + venv `/opt/wb/venv` + nano/vim/less/jq + validator rules dari CI |
| `wb.py` | Helper `wb` |
| `watchdog.py` | PID 1: restore state, deteksi idle (I/O terminal + CPU) dan TTL, unggah audit + state, lalu exit |
| `wbcommon.py` | Penyimpanan (blob / folder lokal), hash chain, aturan pengecualian kredensial |
| `bash.bashrc.wb` | Ditambahkan ke `/etc/bash.bashrc`: membungkus setiap bash interaktif dengan `script` |
