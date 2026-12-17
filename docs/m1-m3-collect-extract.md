# Modul 1 (Collect) & Modul 3 (Extract)

Penanggung jawab: Mochammad Atha Tajuddin (5027241093). Penelaah: Nisrina.
Kode: [`src/nfp/collect/`](../src/nfp/collect/), [`src/nfp/extract/`](../src/nfp/extract/).
Uji: [`tests/unit/test_collect.py`](../tests/unit/test_collect.py), [`tests/unit/test_extract.py`](../tests/unit/test_extract.py), [`tests/integration/test_collect_extract.py`](../tests/integration/test_collect_extract.py).

Dokumen ini berisi:

1. ringkasan cara kerja modul,
2. perintah CLI,
3. panduan menguji semua hasil kerja Atha: Modul 1 & 3, matriks uji, rule deteksi, worker, dan workbench.

## 1. Ringkasan

```text
bukti.pcap(ng) [+ sslkeys.log]
   │  nfp collect     (Modul 1)
   ▼
<kasus>/custody.jsonl     hash awal bukti & key log (Modul 2), lalu semua artefak
<kasus>/work/             salinan kerja, read-only, hash = hash bukti
<kasus>/manifest.json     format, jumlah paket, rentang UTC, jam lokal, status key log
   │  nfp extract     (Modul 3)
   ▼
<kasus>/zeek/*.log        JSON, ts = detik epoch UTC (conn, dns, http, ssl, files + dhcp, kerberos, ...)
<kasus>/packets.sqlite    satu baris per frame + zeek_uid
<kasus>/http_objects/     <sha256>.bin.quarantine (0444) + index.json
<kasus>/hosts.json        IP, MAC, hostname, username, User-Agent, peran, frame sumber
<kasus>/extract_summary.json   versi alat, konsistensi, sesi TLS terdekripsi/tidak, peringatan
```

### Modul 1 (Collect)

Bukti dibaca sekali dalam mode baca saja. Formatnya dikenali dari magic number, bukan ekstensi:

- pcap: little/big endian, mikrodetik/nanodetik
- pcapng: termasuk Decryption Secrets Block (DSB)

Struktur yang rusak ditolak dengan pesan yang menyebut offset kerusakan. Contohnya:

- header salah
- paket terpotong
- panjang blok pcapng tidak cocok
- berkas ZIP/gzip

Setelah validasi lulus, kasus baru dibuat dengan urutan berikut:

1. Hash SHA-256 bukti (dan key log) dicatat ke `custody.jsonl` lewat Modul 2.
2. Salinan kerja ditulis ke `work/` (mode 0444). Hash-nya dicocokkan dengan hash awal.
3. Ringkasan dicek silang dengan `capinfos` bila tersedia.
4. `manifest.json` ditulis.

Key log divalidasi (format NSS). Yang dicatat hanya jumlah baris per label, rahasianya tidak.

Isi `manifest.json` (field wajib kontrak dicetak tebal):

| Field | Isi |
|---|---|
| **`file_name`**, **`size_bytes`**, **`format`** | Nama asli, ukuran, `pcap`/`pcapng` |
| **`packet_count`**, **`first_packet_utc`**, **`last_packet_utc`** | Dari parser internal, dicek silang `capinfos` |
| **`keylog_status`** | `tidak ada` / `eksternal` / `tertanam (DSB)` / `eksternal + tertanam (DSB)` |
| `sha256`, `working_copy`, `source_path` | Hash bukti, lokasi salinan kerja, jalur bukti asli |
| `local_clock` | Selisih jam sistem terhadap UTC saat akuisisi (RFC 3227), mis. `+07:00 WIB` |
| `keylog`, `dsb`, `capture`, `capinfos`, `warnings` | Detail key log (tanpa rahasia), DSB, struktur berkas, hasil cek silang, peringatan |

### Modul 3 (Extract)

Extract hanya membaca salinan kerja. Sebelum mulai, hash salinan kerja dicek terhadap manifest. Langkahnya:

1. **Zeek** dijalankan dengan opsi berikut:
   - `-D` (uid deterministik) dan `-C`.
   - Script `hash-all-files` (sha256 di `files.log`) dan `mac-logging`, ditambah JA4 bila tersedia.
   - `ts` memakai bawaan Zeek: detik epoch UTC (angka). Detect (Modul 4) menghitung interval beacon dari angka ini, jadi jangan diganti ke ISO 8601 tanpa menyesuaikan Detect.
   - `site/local.zeek` **tidak** dimuat, karena berisi lookup DNS ke internet.
2. **tshark satu lintasan** membangun `packets.sqlite`, tabel `packets`:
   - Kolom kontrak: `frame_number`, `ts_utc`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `proto`.
   - Kolom tambahan: `ts_epoch`, `length`, `src_mac`, `tcp_stream`, `zeek_uid`, `protocols`, `app_proto`, `decrypted`, `nbns_name`, `kerberos_client`, `dhcp_hostname`, `dns_query`, `http_method`, `http_host`, `http_uri`, `http_user_agent`, `tls_sni`.
   - Tabel `meta` mencatat hash pcap dan versi alat.
   - `proto` memakai nama Zeek (`tcp`/`udp`/`icmp`). Untuk ICMP, `src_port` berisi type dan `dst_port` berisi code.
   - `zeek_uid` adalah koneksi Zeek dengan 5-tuple sama dan waktu mulai terakhir ≤ waktu paket. Semua paket dalam satu `tcp_stream` mengikuti uid paket pertamanya.
3. **Objek HTTP**: `tshark --export-objects http`, ditambah lintasan `http.file_data` untuk metadata per frame.
   - Objek disimpan sebagai `<sha256>.bin.quarantine` dengan mode 0444. Objek tidak pernah dibuka selain untuk di-hash.
   - `index.json` berisi field berikut: `frame_number`, `uri`, `filename`, `content_type`, `mime_type` (hasil sniff Zeek bila ada), `size_bytes`, `sha256`, `zeek_uid`, `decrypted`.
4. **hosts.json**, dibangun hanya untuk host LAN (10/8, 172.16/12, 192.168/16, link-local, fc00::/7):
   - **Nama host**: dari NBNS (registrasi/jawaban milik pengirim). Kalau tidak ada, dari DHCP, lalu dari akun mesin Kerberos (`NAMA$`).
   - **Username**: cname dari Kerberos AS-REQ.
   - **Peran**: gateway, server DNS/DHCP, domain controller, atau klien.
   - **`profile_frames`**: menyimpan frame sumber MAC/hostname/username, supaya Lapisan 5b bisa memverifikasi ulang ke `packets.sqlite`.
5. **extract_summary.json** memuat beberapa hal:
   - Konsistensi koneksi TCP Zeek dengan `tcp.stream` tshark, serta jumlah frame dengan manifest.
   - Daftar sesi TLS beserta status `decrypted`. Kalau tidak ada key log, sesi tetap tercatat lewat metadata `ssl.log` (U-04).

Key log eksternal dipakai lewat `-o tls.keylog_file:` Key log tertanam (DSB) dibaca tshark otomatis. Semua keluaran dicatat ke `custody.jsonl` dengan `module=extract` dan versi alatnya.

## 2. Perintah CLI

| Perintah | Fungsi |
|---|---|
| `nfp collect --pcap <bukti> [--keylog <sslkeys.log>] --case <dir-baru>` | Modul 1. Gagal → exit 2, direktori kasus tidak dibuat |
| `nfp extract --case <dir> [--close]` | Modul 3. `--close` menutup `custody.jsonl` dan mencetak hash akhir. Pakai hanya saat menguji modul ini tanpa Detect/Report. Di pipeline lengkap, penutupan dilakukan setelah Report |
| `nfp verify --case <dir> [--head <hash>] [--evidence-dir <dir>]` | Modul 2 (Nisrina): cek rantai log, bukti asli, dan semua artefak |
| `python scripts/make_sample_pcap.py --out <file> [--tls] [--dsb]` | Rekaman sintetis untuk uji. Tidak ada muatan berbahaya |

Selama belum ada paket instalasi, set `PYTHONPATH=src`. Opsi `--zeek`, `--tshark`, dan `--capinfos` menunjuk lokasi alat kalau alatnya tidak ada di `PATH`.

## 3. Menjalankan dengan Docker (disarankan)

`nfp collect` hanya butuh Python 3.11+. `capinfos` opsional. `nfp extract` butuh **Zeek dan tshark**. Cara paling mudah adalah memakai image worker, yang sudah berisi Zeek 9, plugin JA4, tshark, capinfos, dan Python. Kode diambil langsung dari repo lewat mount, jadi image tidak perlu di-build ulang.

Image-nya private. Minta Atha menambahkan akun GitHub-mu, lalu login sekali:

```bash
echo "$GHCR_PAT" | docker login ghcr.io -u <username-github> --password-stdin
```

**Bash (Linux/macOS/WSL)**, dijalankan dari akar repo:

```bash
IMG=ghcr.io/atoktajuddin/nfp:main
mkdir -p sampel        # *.pcap, *.pcapng, *.keylog sudah di-ignore git
nfpd() {
  docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONPATH=/repo/src \
    -v "$PWD":/repo:ro -v "$PWD/sampel":/data --workdir /data \
    --entrypoint python3 "$IMG" "$@"
}
nfpd -m nfp --help
```

**PowerShell (Windows, Docker Desktop):**

```powershell
$IMG = "ghcr.io/atoktajuddin/nfp:main"
New-Item -ItemType Directory -Force sampel | Out-Null
function nfpd {
  docker run --rm --network none -e HOME=/tmp -e PYTHONPATH=/repo/src `
    -v "${PWD}:/repo:ro" -v "${PWD}\sampel:/data" --workdir /data `
    --entrypoint python3 $IMG @args
}
nfpd -m nfp --help
```

Catatan:

- `--network none` mencegah akses jaringan keluar. Ini wajib untuk rekaman Malware-Traffic-Analysis.
- `--user` (khusus Linux) membuat berkas hasil menjadi milikmu, bukan root.
- Di dalam container, bukti ada di `/data/...` dan jalur itulah yang tercatat di `custody.jsonl`. Untuk `nfp verify` dari luar container, tambahkan `--evidence-dir sampel`.

## 4. Coba cepat (±1 menit)

```bash
# 1. Buat rekaman sintetis: lalu lintas dasar + satu sesi HTTPS sungguhan + key log-nya
nfpd /repo/scripts/make_sample_pcap.py --out /data/https.pcap --tls
#    -> /data/https.pcap (36 paket) dan /data/https.keylog

# 2. Modul 1
nfpd -m nfp collect --pcap /data/https.pcap --keylog /data/https.keylog --case /data/kasus-01

# 3. Modul 3 (tutup log karena Detect/Report belum dijalankan)
nfpd -m nfp extract --case /data/kasus-01 --close

# 4. Verifikasi mandiri (Modul 2). Ganti <hash> dengan hash akhir dari langkah 3
nfpd -m nfp verify --case /data/kasus-01 --head <hash>
```

Keluaran yang diharapkan:

```text
Bukti        : https.pcap (pcap, 9007 byte)
Paket        : 36
TLS key log  : eksternal
capinfos     : cocok
...
Frame        : 36 (IP 35, ber-zeek_uid 35, terdekripsi 2)
Konsistensi  : koneksi TCP Zeek 3 vs tcp.stream 3 -> cocok
Sesi TLS     : 2 (terdekripsi 1), key log: eksternal
Objek HTTP   : 2 entri, 2 berkas unik (terdekripsi 1)
Host         : 2
...
STATUS       : LULUS
```

Ukuran berkas dan hash berbeda setiap kali, karena sertifikat dan kunci TLS dibuat baru. Jumlah paket, sesi, dan objek tetap sama.

### Memeriksa isi artefak

```bash
cd sampel/kasus-01
jq . manifest.json
jq '.[] | {ip, mac, hostname, hostname_source, username, role, user_agents}' hosts.json
jq '.[] | {filename, uri, mime_type, sha256, decrypted, zeek_uid}' http_objects/index.json
jq '{consistency, tls_sessions, warnings}' extract_summary.json
jq -c '{ts, uid, "id.orig_h", "id.resp_h", "id.resp_p", proto, service}' zeek/conn.log
sqlite3 -header packets.sqlite \
  "SELECT frame_number, ts_utc, src_ip, dst_ip, dst_port, proto, zeek_uid, app_proto, decrypted
   FROM packets LIMIT 40;"
tail -n 3 custody.jsonl | jq -c '{action, module, path, tool}'
```

Tanpa `jq`/`sqlite3` di host, jalankan dari container: `nfpd -c "import json; print(json.load(open('/data/kasus-01/hosts.json')))"`.

Untuk sampel sintetis, nilai yang benar:

- Host `10.0.0.23`: MAC `00:11:22:33:44:55`, hostname `DESKTOP-NFP01` (sumber `nbns`), username `alice`, peran `klien Windows`.
- Host `10.0.0.1`: peran `gateway, server DNS, server DHCP`.
- Objek `payload.bin`: `mime_type` `application/x-dosexec`, tidak terdekripsi.
- Objek `rahasia.txt`: `text/plain`, `decrypted: true`.
- Sesi TLS `aman.contoh.test`: `decrypted: false`, karena hanya berisi ClientHello tanpa key log.

## 5. Matriks uji dan perintahnya

Semua perintah memakai fungsi `nfpd` dari bagian 3.

| Kode | Yang diuji | Perintah | Lulus bila |
|---|---|---|---|
| U-01 | Bukti asli tidak berubah | `sha256sum sampel/https.pcap` sebelum & sesudah, lalu `nfp verify` | Hash sama, `STATUS : LULUS` |
| U-02 | Sabotase terdeteksi | Lihat [5.1](#51-u-02-sabotase) | `STATUS : GAGAL` dan menunjuk berkasnya |
| U-03 | Dekripsi TLS (key log & DSB) | Bagian 4, lalu [5.2](#52-u-03-dsb-tertanam) | Sesi `rahasia.contoh.test` `decrypted: true`, `rahasia.txt` ada di `http_objects/` |
| U-04 | Tanpa key log | [5.3](#53-u-04-tanpa-key-log) | Selesai tanpa galat, `ssl.log` berisi SNI, semua sesi `decrypted: false` |
| U-05 | Format & berkas rusak | [5.4](#54-u-05-format-dan-berkas-rusak) | pcap/pcapng terbaca tanpa opsi tambahan, berkas rusak ditolak dengan pesan jelas |
| U-08 | Kinerja ±20 MB | [5.5](#55-u-08-kinerja) | Collect + Extract jauh di bawah 5 menit |
| U-07 | Holdout oleh non-penulis | Anggota lain menjalankan bagian 4 pada pcap baru | Selesai tanpa intervensi |

### 5.1 U-02 sabotase

```bash
nfpd -m nfp collect --pcap /data/https.pcap --case /data/sabotase
nfpd -m nfp extract --case /data/sabotase --close
chmod u+w sampel/sabotase/hosts.json
sed -i 's/DESKTOP-NFP01/DESKTOP-PALSU/' sampel/sabotase/hosts.json
nfpd -m nfp verify --case /data/sabotase
# STATUS : GAGAL  ->  [X] artefak berubah: hosts.json
```

Coba juga dengan mengubah satu byte salinan kerja di `work/`, atau satu baris `custody.jsonl`.

### 5.2 U-03 DSB tertanam

```bash
nfpd /repo/scripts/make_sample_pcap.py --out /data/dsb.pcapng --dsb
nfpd -m nfp collect --pcap /data/dsb.pcapng --case /data/kasus-dsb      # tanpa --keylog
nfpd -m nfp extract --case /data/kasus-dsb --close
# TLS key log : tertanam (DSB); Sesi TLS : 2 (terdekripsi 1)
```

Untuk data asli, sampel resmi Wireshark yang memuat DSB (mis. `tls12-dsb.pcapng`) bisa dipakai dengan cara yang sama.

### 5.3 U-04 tanpa key log

```bash
nfpd -m nfp collect --pcap /data/https.pcap --case /data/kasus-tanpa-keylog
nfpd -m nfp extract --case /data/kasus-tanpa-keylog --close
# [!] 2 sesi TLS tanpa key log: hanya metadata ssl.log (SNI, sertifikat) yang tersedia
jq -c '{server_name, version, ja4}' sampel/kasus-tanpa-keylog/zeek/ssl.log
```

### 5.4 U-05 format dan berkas rusak

```bash
nfpd /repo/scripts/make_sample_pcap.py --out /data/format.pcapng
nfpd -m nfp collect --pcap /data/format.pcapng --case /data/kasus-pcapng      # format pcapng
head -c 2000 sampel/https.pcap > sampel/terpotong.pcap
nfpd -m nfp collect --pcap /data/terpotong.pcap --case /data/x
# Collect gagal: bukti ditolak: data paket ke-N terpotong di offset ... (berkas tidak utuh)
echo "bukan pcap" > sampel/palsu.pcap
nfpd -m nfp collect --pcap /data/palsu.pcap --case /data/x
# Collect gagal: bukti ditolak: bukan berkas pcap/pcapng: magic number 62756b61
```

Pada kedua kasus gagal, direktori `sampel/x` tidak dibuat.

### 5.5 U-08 kinerja

```bash
time nfpd -m nfp collect --pcap /data/<rekaman-20MB>.pcap --case /data/kinerja
time nfpd -m nfp extract --case /data/kinerja --close
```

Catat waktu keduanya. `extract_summary.json` juga menyimpan `duration_seconds`.

### 5.6 Rekaman Malware-Traffic-Analysis (data latihan)

1. Ekstrak ZIP berpassword di VM/kontainer terisolasi.
2. Taruh pcap di `sampel/`.
3. Jalankan bagian 4 (tanpa `--keylog`).

Selalu pakai `--network none`. Objek hasil ekspor hanya ada sebagai `*.bin.quarantine` tanpa izin eksekusi. **Jangan pernah membuka atau menjalankannya.** Untuk mencocokkan dengan kunci jawaban:

```bash
jq '.[] | select(.role | test("klien")) | {ip, mac, hostname, username}' sampel/<kasus>/hosts.json
jq -r '.[] | [.sha256, .filename, .mime_type, .uri] | @tsv' sampel/<kasus>/http_objects/index.json
jq -r 'select(.query) | .query' sampel/<kasus>/zeek/dns.log | sort -u
```

## 6. Menjalankan test suite

```bash
# Unit test (tanpa Zeek). tshark/capinfos dipakai bila ada, kalau tidak sebagian di-skip.
PYTHONPATH=src python -m unittest discover -s tests/unit -v

# Hanya Modul 1 & 3
PYTHONPATH=src python -m unittest discover -s tests/unit -p "test_collect.py" -v
PYTHONPATH=src python -m unittest discover -s tests/unit -p "test_extract.py" -v

# Integrasi penuh dengan Zeek + tshark (di image worker):
# U-01, U-03 (key log & DSB), U-04, uid deterministik, serah terima ke Detect dan Lapisan 5b
docker run --rm --network none --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONPATH=/repo/src \
  -v "$PWD":/repo:ro --workdir /repo --entrypoint python3 ghcr.io/atoktajuddin/nfp:main \
  -m unittest discover -s tests/integration -p "test_collect_extract.py" -v
```

Di PowerShell, ganti awalannya dengan `$env:PYTHONPATH="src";`. Untuk `docker run`, hapus `--user`.

Di image worker, `test_report` gagal impor karena `jinja2` tidak terpasang. Itu memang di luar image worker; jalankan unit test Report di host.

## 7. Menguji rule deteksi (`rules/`)

Rule saat ini adalah `rules/ja4_watchlist.json`, berisi daftar `{"ja4", "label"}` yang dipakai worker cloud (`worker/nfp.py`). Ada tiga cara menguji, dari yang paling cepat.

**a. Validasi format** (sama dengan CI `rules.yml`):

```bash
python3 .github/scripts/validate_rules.py rules
```

**b. Uji rule pada pcap lokal dengan worker** (Zeek/JA4 sama dengan Azure). Contoh dengan sampel sintetis, yang JA4 ClientHello-nya tetap:

```bash
mkdir -p sampel/rules
cat > sampel/rules/ja4_watchlist.json <<'EOF'
[{"ja4": "t12d020200_08dfa304a768_032c60bb0d32", "label": "uji-clienthello-sintetis"}]
EOF
python3 .github/scripts/validate_rules.py sampel/rules
docker run --rm --network none --user "$(id -u):$(id -g)" -v "$PWD/sampel":/data ghcr.io/atoktajuddin/nfp:main \
  run /data/https.pcap --case demo --out /data/out-rule --watchlist /data/rules/ja4_watchlist.json --no-tsa
# "indicators": 1, "sightings": 1   (tanpa entri watchlist: 0 dan 0)
jq '.objects[] | select(.type=="indicator") | .name' sampel/out-rule/case-demo.stix.json
```

Untuk mencari JA4 di rekaman lain, jalankan `nfp extract` lalu `jq -r 'select(.ja4) | [.ja4, .server_name] | @tsv' <kasus>/zeek/ssl.log`.

**c. Uji di workbench**, yang membandingkan rule aktif dengan draft pada pcap sungguhan:

```bash
wb rules pull
nano /work/rules/ja4_watchlist.json
wb rules check && wb rules test --pcap /work/sampel.pcap   # atau --case <id>; hasil BARU / HILANG / SAMA
wb rules diff && wb rules push                       # validasi wajib + konfirmasi y/N
```

Detailnya ada di [worker/workbench/README.md](../worker/workbench/README.md).

**d. Uji end-to-end di Azure** (validasi akhir). Bukti di `evidence` tidak bisa dihapus selama 20 hari, jadi pakai sampel sintetis:

```bash
az storage blob upload --auth-mode login --account-name <storage> -c evidence \
  -f sampel/https.pcap -n uji-rule-01/https.pcap      # atau di workbench: wb submit https.pcap --case uji-rule-01
wb status && wb cases uji-rule-01 && wb verify uji-rule-01
```

## 8. Pemecahan masalah

| Gejala | Penyebab / solusi |
|---|---|
| `Zeek tidak ditemukan (zeek)` | Jalankan `nfp extract` di image worker (bagian 3), atau beri `--zeek /jalur/zeek` |
| `direktori kasus sudah berisi berkas` | Collect selalu membuat kasus baru. Pakai nama direktori lain |
| `artefak Extract sudah ada` | Extract tidak menimpa hasil lama. Ulangi dari `nfp collect` ke kasus baru |
| `salinan kerja hilang atau berubah` | Isi `work/` berubah setelah Collect. Kasus tidak sah lagi, ulangi dari awal |
| `capinfos : BERBEDA` / peringatan jumlah paket | Laporkan ke Atha beserta pcap-nya. Parser internal dan capinfos tidak sepakat |
| `[!] N paket IP tidak terpetakan ke koneksi Zeek` | Wajar untuk paket yang diabaikan Zeek, mis. fragmen dan protokol non-TCP/UDP/ICMP |
| `nfp verify` GAGAL `bukti tidak ditemukan` di host | Jalur di log adalah jalur container (`/data/...`). Tambahkan `--evidence-dir sampel` |
| Berkas di `sampel/` milik root | Jalankan Docker dengan `--user "$(id -u):$(id -g)"` |

## 9. Batasan yang diketahui

- Image worker belum memuat `src/nfp`. Sementara ini kode di-mount dari repo. Integrasi ke image (`worker/Dockerfile`) dan perintah `nfp run` menyusul di tahap integrasi.
- Kolom `target_classes` (indikator pencurian data untuk Lapisan 5b) belum diisi.
- HTTP/2 yang terdekripsi tercatat di `packets.sqlite` (`decrypted`, User-Agent, authority). Ekspor objeknya baru mencakup HTTP/1.x.
- `zeek_uid` untuk ICMP dicocokkan per pasangan IP tanpa type/code.
