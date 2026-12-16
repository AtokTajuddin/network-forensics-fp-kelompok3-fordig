# Lapisan 5b · Triase dan verifikasi sitasi

Setelah Detect, Lapisan 5b menghubungkan alert dengan koneksi Zeek dan paket yang mendukungnya. Report dapat menampilkan hasil terverifikasi dalam urutan UTC. Status `verified` menunjukkan kecocokan sitasi dengan artefak. Analis tetap perlu menilai kesimpulan detektor.

## Menjalankan triase

Dari akar repositori, gunakan Python 3.11 atau lebih baru. Mode luring hanya memerlukan pustaka standar. [Generator kasus sintetis](../scripts/demo_agent.py) menulis artefak ke direktori baru di `cases/`.

```powershell
$env:PYTHONPATH = "src"
$caseDir = python scripts/demo_agent.py
python -m nfp triage --case $caseDir --ai-mode off
python -m nfp ask --case $caseDir --ai-mode off --query "frame 7"
```

Pada kasus sintetis, tiga sitasi cocok dan satu ditolak. Frame 7 terkait dengan koneksi DNS pada A-02. A-04 mengutip frame yang sama untuk UID HTTP yang berbeda. Verifikator menolak A-04 walaupun UID dan frame tersebut sama-sama ada di kasus.

- `triage` menyusun linimasa dan menautkan temuan sebelumnya dari IP sumber yang sama.
- `ask` membatasi hasil sesuai pertanyaan. Pencarian luring mendukung kategori, urutan pertama, ID alert, IP, hostname, domain, UID, frame, dan SHA-256. Gunakan satu nilai per jenis filter.
- Secara default, kedua perintah membuat direktori sesi di samping direktori kasus. Gunakan `--out` untuk menentukan lokasi lain di luar kasus. Hasil sesi lama tidak ditimpa.

## Sumber data dan batas akses

[CaseTools](../src/nfp/agent/tools.py) menyediakan lima operasi baca. [Pembaca artefak](../src/nfp/agent/evidence.py) membuka SQLite dalam mode hanya-baca. Agen tidak membuka PCAP, TLS key log, atau isi biner karantina.

| Operasi | Sumber dan kolom |
|---|---|
| `query_alerts` | `alerts.json` berupa daftar dengan `alert_id`, `type`, `src`, `dst`, `start_utc`, `end_utc`, `zeek_uid`, dan `frame_number`. UID dan frame dapat berupa nilai tunggal atau daftar. |
| `get_host_profile` | `hosts.json` berisi daftar host dengan `ip` dan atribut opsional `hostname`, `mac`, `role`, `user_agents`. |
| `query_zeek` | JSON Lines di `zeek/{conn,dns,http,ssl,files}.log`. Filter berdasarkan UID, IP, domain, atau waktu. |
| `lookup_packets` | Tabel `packets` di `packets.sqlite` berisi `frame_number` atau `"frame.number"`, `ts_utc`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, dan protokol transport `proto`. Kolom opsional `zeek_uid`, `tcp_stream` atau `"tcp.stream"`. |
| `get_http_object_meta` | `http_objects/index.json` atau `http_objects/metadata.json` berisi daftar metadata objek. Hubungkan hash dengan koneksi lewat `zeek_uid`. |

Mode `local` menghubungi [Ollama](https://docs.ollama.com/api/chat) di `127.0.0.1:11434`. Agen mencoba `qwen2.5:7b` terlebih dahulu. Hanya jika server mengembalikan HTTP 404, agen mencoba `qwen2.5:1.5b`. Agen tidak mengunduh model. Jika server gagal, waktu tunggu habis, atau format aksi ditolak, sesi beralih ke pencarian luring. Mode `off` langsung memakai aturan. Mode `api` juga beralih ke `off` karena API eksternal dinonaktifkan.

Saat menjalankan `ask`, model dapat meminta operasi baca atau mengusulkan sitasi. Jika pertanyaan menyebut satu nomor frame, agen menyaring alert sebelum membagi halaman. Untuk `triage` dengan lebih dari empat alert, model memilih indeks baris dari ringkasan berisi tipe, tingkat keparahan, skor dan nomor paket pertama. Verifikator kemudian mencari pasangan UID dan paket yang sesuai dari sumber lengkap untuk setiap baris pilihan. Jika pemilihan satu halaman gagal, agen membuang pilihan parsial dan memakai aturan luring sesuai sisa batas panggilan.

Batas delapan panggilan per sesi mencakup pencarian awal. Setiap panggilan mengembalikan maksimal 100 baris dan model menerima hingga 20 baris per observasi. Periksa `truncated` untuk mengetahui apakah sesi mencakup seluruh alert dalam lingkup pencarian. Model dapat memilih hanya sebagian dari baris yang dilihatnya.

## Verifikasi dan audit

[Verifikator](../src/nfp/agent/verifier.py) menerima `alert_id`, `zeek_uid`, satu `frame_number` positif, serta referensi opsional `ip`, `domain`, dan `sha256`. Teks bebas dan atribut tambahan ditolak. Satu frame pendukung per alert harus cocok dengan UID unik di `conn.log`, IP dan port di kedua arah, protokol, serta waktu. Untuk ACK penutup di luar [durasi Zeek](https://docs.zeek.org/en/current/scripts/base/protocols/conn/main.zeek.html), awal stream TCP harus cocok dengan awal koneksi. Domain dan SHA-256 harus terkait dengan UID yang sama.

- `agent_findings.json` mengikuti [skema hasil](../schemas/agent_findings.schema.json). Setiap klaim yang ditolak memuat `verified: false` beserta alasan. Report hanya menampilkan klaim dengan `verified: true`.
- `agent_trace.jsonl` mencatat waktu UTC, tool, argumen, status dan jumlah hasil. Cocokkan SHA-256 berkas ini dengan `trace_sha256` di temuan dan catatan custody jika tersedia.
- Pada peristiwa `finish`, `inference` memuat nama model, SHA-256 isi respons dan statistik yang dikirim Ollama. `eval_count` menghitung token keluaran dan `total_duration` memakai nanodetik. `rows` mencatat pilihan per halaman untuk triase massal. Sesi yang sempat menerima respons masih bisa gagal kemudian. Periksa `mode` akhir untuk membedakannya dari sesi luring.

## Integrasi Protect dan Report

Untuk CLI bersama, gunakan entry point yang sudah menjalankan `nfp.cli.main`. Daftarkan subperintah 5b di fungsi `main` setelah membuat subparser dan sebelum `parse_args`.

```python
from nfp.agent.cli import register_commands

register_commands(sub)
```

Setelah Detect dan sebelum Report, gunakan objek `CustodyLog` aktif yang sama dengan orkestrator.

```python
from nfp.agent import run_triage

result = run_triage(case_dir, case_dir, ai_mode="local", custody=log)
```

Jika Modul 2 sudah tersedia, `nfp triage --case <folder> --register` dapat mendaftarkan kedua artefak pada kasus terbuka. Tutup kasus setelah Report dan simpan hash akhir secara terpisah. `ask` tetap menulis di luar kasus, termasuk setelah penutupan.

## Pengujian

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests/unit -p test_agent.py -v
```

Unit test memakai respons model simulasi. Untuk menguji pemetaan paket, siapkan [quickstart.pcap dari Zeek](https://docs.zeek.org/en/current/quickstart.html) di `cases/quickstart.pcap`. Jalankan di Bash dengan Zeek dan TShark di PATH serta direktori keluaran baru.

```bash
export PYTHONPATH=src
mkdir -p cases/quick-logs
(cd cases/quick-logs && zeek -D -C -r ../quickstart.pcap LogAscii::use_json=T)
python tests/integration/check_agent_pcap.py --pcap cases/quickstart.pcap \
  --zeek-logs cases/quick-logs --out cases/quick-check
```

Uji ini memeriksa dua koneksi yang mencakup 20 paket, filter permintaan HTTP di frame 4 dan 14, serta SHA-256 rekaman sebelum dan sesudah pemrosesan. Dua observasi HTTP menggantikan keluaran Modul 4 sehingga uji ini belum mengukur akurasi detektor.

### Uji integrasi dengan Ollama aktif

Setelah uji PCAP di atas, jalankan [Ollama](https://docs.ollama.com/windows). Unduh satu model saat persiapan jika belum tersedia. Inferensi berikutnya cukup memakai server lokal.

```powershell
ollama pull qwen2.5:1.5b
$env:PYTHONPATH = "src"
python tests/integration/check_agent_ollama.py --case cases/quick-check/case --frame 14
```

Untuk menguji triase penuh, hilangkan `--frame 14`. Gunakan kasus regresi yang memang diharapkan menghasilkan sitasi sama dengan aturan luring. Setiap uji menyimpan dua sesi baru di luar kasus. Uji gagal jika terjadi fallback, jumlah token atau durasi tidak tersedia, hash trace tidak cocok, cakupan terpotong, atau temuan berbeda dari acuan. Kecocokan sitasi tidak mengukur akurasi deteksi serangan.
