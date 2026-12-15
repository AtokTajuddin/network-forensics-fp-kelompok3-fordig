# Workbench nfp

Terminal on-demand untuk **membuktikan, mereproduksi, dan memantau** hasil pipeline. Workbench mati otomatis saat tidak dipakai. Keputusan desainnya ada di [ADR-0004](../../docs/adr/0004-workbench-on-demand-aci.md) dan [ADR-0005](../../docs/adr/0005-workbench-custom-role-tanpa-delete.md).

- Setiap anggota punya satu container group ACI: `wb-atha`, `wb-nisrina`, `wb-oscar`, `wb-arya` (di `rg-nfp-app`, Indonesia Central).
- Isinya identik dengan worker `job-nfp` (Zeek + JA4, tshark, `nfp.py`), ditambah helper `wb`.
- **Mati otomatis** setelah 20 menit tanpa aktivitas, atau setelah 4 jam. Status menjadi *Stopped* dan compute tidak ditagih. Workbench **tidak menyala sendiri**: Start lagi secara manual saat dibutuhkan.
  - *Aktivitas* berarti ketikan atau output di terminal, **atau** proses yang memakai CPU. Misalnya `zeek` yang memproses PCAP besar tanpa output tetap dihitung aktif.
  - Terminal yang **dibiarkan terbuka tapi diam tetap dianggap idle**.
  - 5 menit sebelum berhenti muncul peringatan di terminal. Tekan Enter kalau masih dipakai.
- **Setiap sesi bash direkam** untuk jejak audit. Folder `/work` disimpan dan dipulihkan di Start berikutnya.

## Menyalakan dan masuk

Pilih salah satu cara untuk menyalakan:

1. **Azure Portal** → `rg-nfp-app` → `wb-<nama>` → **Start**. Tunggu status *Running* (±1 menit).
2. **CLI**: `az container start -g rg-nfp-app -n wb-<nama>`
3. **GitHub** → *Actions* → **workbench** → *Run workflow* → pilih nama di `start`.

Lalu masuk ke terminal:

- **Portal** → `wb-<nama>` → *Containers* → *Connect* → pilih **`/bin/bash`**.
- **CLI**: `az container exec -g rg-nfp-app -n wb-<nama> --exec-command /bin/bash`

> Pilih **`/bin/bash`**, jangan `/bin/sh`: hanya bash yang direkam.
> Masuk hanya ke workbench milikmu sendiri. Ini kebijakan tim, dan semua sesi tercatat atas nama workbench.

## Perintah `wb`

| Perintah | Fungsi |
|---|---|
| `wb whoami` | Anggota, image + commit, batas idle/TTL |
| `wb submit <pcap> --case <id>` | Upload ke `evidence/<id>/`. Pipeline terpicu otomatis. **Bukti tidak bisa dihapus selama 20 hari.** |
| `wb status [-n 10]` | Isi antrean `nfp-jobs` + eksekusi `job-nfp` terbaru |
| `wb logs <nama-eksekusi>` | Log console satu eksekusi dari Log Analytics. Log masuk dengan jeda ±5 menit. |
| `wb cases [<id>]` | Daftar kasus, atau daftar file satu kasus |
| `wb verify <id> [--sha <sha256>]` | Verifikasi independen: SHA-256 PCAP ↔ bundle, bundle ↔ `run.json`, token RFC 3161 (`openssl ts -verify`). Jika Modul 2 sudah ada, juga memanggil `python -m nfp verify`. |
| `wb replay <id>` | Jalankan ulang `nfp.py` pada PCAP yang sama dengan watchlist `_config` saat ini, lalu bandingkan dengan hasil resmi. Field waktu & versi alat diabaikan. |
| `wb state list \| save \| restore [<nama>]` | Snapshot folder `/work` |
| `wb audit list \| verify [--member <nama>]` | Daftar sesi terekam / cek keutuhan hash chain + SHA-256 setiap file |

`verify` dan `replay` juga bisa dijalankan pada folder lokal: `wb verify --dir <hasil> --pcap <file>`.

Contoh alur demo:

```bash
wb submit /work/sample.pcap --case demo-01   # unggah bukti
wb status                                    # tunggu eksekusi Succeeded
wb cases demo-01                             # artefak di cases/demo-01/<sha256>/
wb verify demo-01                            # HASIL: LULUS
wb replay demo-01                            # HASIL: DETERMINISTIK (identik)
```

## Jejak audit dan state

Saat workbench berhenti (idle, batas waktu, atau tombol Stop), watchdog mengunggah ke `cases/_workbench/<nama>/`:

```text
audit/<waktu>-<pid>/session.log     # semua yang tampil di terminal
audit/<waktu>-<pid>/timing.log      # untuk diputar ulang: scriptreplay -t timing.log session.log
audit/<waktu>-<pid>/bash_history    # perintah + cap waktu
audit/<waktu>-<pid>/manifest.json   # anggota, waktu, image, commit, SHA-256 setiap file
audit/chain.jsonl                   # satu baris per sesi, terhubung lewat prev_hash
state/<waktu>.tar.gz                # isi /work
```

- Snapshot tidak menyertakan kredensial: `.ssh`, `.git-credentials`, `.config/gh`, `.azure`, `.docker`, `.netrc`, `.env*`, `*.pem`, `*.key`.
- Workbench **tidak bisa menghapus** apa pun di storage, dan **tidak bisa mengubah** hasil resmi `cases/<kasus>/`, `_config/`, maupun `_index/`.
- Rekaman audit **tidak immutable**. Perubahan pada rekaman akan terdeteksi oleh `wb audit verify`.

## Uji lokal tanpa Azure

`WB_OFFLINE_DIR` mengganti blob storage dengan folder lokal:

```bash
docker build --build-arg BASE_IMAGE=ghcr.io/atoktajuddin/nfp:main -t nfp-workbench:dev worker/workbench
docker run -d --name wbt -e WB_OFFLINE_DIR=/store -e WB_MEMBER=dev -e WB_IDLE_MIN=1 \
  -v "$PWD/wbstore:/store" nfp-workbench:dev
docker exec -it wbt bash        # sesi terekam; keluar, lalu tunggu 1 menit
docker logs wbt                 # watchdog: audit + state diunggah ke ./wbstore/cases/_workbench/dev/
```

## Isi folder

| File | Fungsi |
|---|---|
| `Dockerfile` | `FROM` image worker (`nfp:main`) + venv `/opt/wb/venv` terpisah |
| `wb.py` | Helper `wb` |
| `watchdog.py` | PID 1: restore state, deteksi idle (I/O terminal + CPU) dan TTL, unggah audit + state, lalu exit |
| `wbcommon.py` | Penyimpanan (blob / folder lokal), hash chain, aturan pengecualian rahasia |
| `bash.bashrc.wb` | Ditambahkan ke `/etc/bash.bashrc`: membungkus setiap bash interaktif dengan `script` |
