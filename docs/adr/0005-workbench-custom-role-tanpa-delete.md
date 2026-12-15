# ADR-0005: Custom role tulis-tanpa-hapus, state `.tar.gz`, ukuran 1 vCPU, dan definisi idle workbench

- **Status:** Diusulkan (mengubah sebagian [ADR-0004](./0004-workbench-on-demand-aci.md))
- **Tanggal:** 2026-12-15
- **Pengambil keputusan:** Atha (pemegang infra)

## Konteks

Saat mengimplementasikan ADR-0004, dua detail ternyata tidak bisa dijalankan seperti yang tertulis.

1. **ABAC tidak membatasi hapus container.**
   - ADR-0004 memberi identity workbench role *Storage Blob Data Contributor* + kondisi ABAC (tanpa delete di `evidence`, hanya `_workbench/` di `cases`).
   - Role itu membawa *action* `blobServices/containers/delete`. Kondisi ABAC hanya berlaku untuk *data action* blob, bukan untuk *action*.
   - Akibatnya identity workbench tetap bisa **menghapus seluruh container `cases`**, yang tidak dilindungi immutability.
2. **Kuota ACI.**
   - Kuota `StandardCores` ACI subscription ini 6 core per region, sama di semua region yang diizinkan policy (dicek 2026-12-15).
   - Dengan 2 vCPU (ADR-0004), workbench ke-4 gagal dibuat: `ContainerGroupQuotaReached`, Limit 6, Usage 6.
3. **Definisi idle.**
   - ADR-0004 mendefinisikan idle sebagai "tidak ada sesi shell aktif".
   - Akibatnya terminal Portal yang dibiarkan terbuka tapi diam membuat workbench terus menyala sampai batas 4 jam.
4. **Format state.**
   - `.tar.zst` butuh library tambahan, karena modul `zstd` baru masuk stdlib di Python 3.14, sedangkan image worker memakai Python 3.13.

## Keputusan

- Kami membuat custom role **`NFP Blob Writer tanpa delete (<storage>)`**.
  - Scope dan assignable scope: storage account proyek.
  - Isi: *action* `containers/read`; *data action* `blobs/read`, `blobs/write`, `blobs/add/action`.
  - **Tidak ada delete**, baik untuk blob maupun container.
- Role ini menggantikan *Storage Blob Data Contributor* di dua baris tabel hak akses ADR-0004:

  | Aksi | Role | Scope |
  |---|---|---|
  | Upload bukti | `NFP Blob Writer tanpa delete` | `evidence` |
  | Tulis audit, state, scratch | `NFP Blob Writer tanpa delete` + ABAC `_workbench/` (write/add) | `cases` |

  Baris lain di ADR-0004 tetap berlaku.
- Ukuran workbench **1 vCPU / 4 GiB**, menggantikan 2 vCPU di ADR-0004. Empat workbench memakai 4 dari 6 core, sehingga semuanya bisa menyala bersamaan. Lokasi tetap Indonesia Central. Ukuran diatur lewat variabel `workbench_cpu` / `workbench_memory_gb`.
- **Idle** = tidak ada input/output terminal **dan** tidak ada proses yang memakai CPU (≥0,5 detik CPU per interval poll 30 detik), selama 20 menit.
  - Terminal terbuka yang diam **dihitung idle**. Perintah panjang tanpa output (mis. `zeek` pada PCAP besar) **dihitung aktif**.
  - Peringatan muncul di terminal 5 menit sebelum berhenti. Pesan watchdog sendiri tidak dihitung sebagai aktivitas.
  - Setelah berhenti, workbench tetap Stopped sampai di-Start manual (restart policy `Never`).
- Snapshot state memakai **`.tar.gz`** (stdlib `tarfile`). Restore memakai filter `data`, yang menolak path absolut, `../`, dan device file.
- **Restore otomatis** snapshot terbaru saat Start. Snapshot yang lebih lama dipulihkan manual dengan `wb state list` / `wb state restore <nama>`.

## Alternatif yang dipertimbangkan

| Alternatif | Alasan ditolak |
|---|---|
| Tetap *Storage Blob Data Contributor* + ABAC | Hapus container `cases` tetap mungkin (lihat Konteks) |
| Role *Reader* + SAS token untuk menulis | Ada rahasia yang harus disimpan dan dirotasi. Jejak siapa yang menulis menjadi kabur |
| Tetap 2 vCPU, maksimal 3 workbench menyala bersamaan | Start anggota ke-4 gagal selama 3 lainnya menyala |
| Pindah ke East Asia / bagi 2 region | Kuota sama di semua region; memecah lokasi menambah kerumitan dan transfer antar-region |
| Paket `zstandard` untuk `.tar.zst` | Dependensi tambahan, sedangkan ukuran `/work` kecil |

## Konsekuensi

- **Positif:**
  - Workbench tidak bisa menghapus apa pun di storage, termasuk rekaman audit lama.
  - Rekaman audit masih bisa **ditimpa**, tetapi akan terdeteksi oleh `wb audit verify` (hash chain).
- **Negatif / risiko:**
  - Ada satu custom role yang harus dikelola. Nama role unik per tenant, sehingga nama storage account disertakan.
  - Membuat role butuh hak `roleDefinitions/write` (Owner subscription).
- **Tindak lanjut:**
  - Uji penerimaan: hapus blob di `evidence` dan di `cases/_workbench/` dari workbench harus **ditolak** (403).
  - Setelah lulus, ubah status menjadi Diterima dan status ADR-0004 menjadi "Diterima, sebagian diubah oleh ADR-0005".
