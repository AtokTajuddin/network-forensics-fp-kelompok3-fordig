# ADR-0005: Custom role tulis-tanpa-hapus untuk workbench, state `.tar.gz`

- **Status:** Diusulkan (mengubah sebagian [ADR-0004](./0004-workbench-on-demand-aci.md))
- **Tanggal:** 2026-12-15
- **Pengambil keputusan:** Atha (pemegang infra)

## Konteks

Saat mengimplementasikan ADR-0004, dua detail ternyata tidak bisa dijalankan seperti yang tertulis.

1. **ABAC tidak membatasi hapus container.**
   - ADR-0004 memberi identity workbench role *Storage Blob Data Contributor* + kondisi ABAC (tanpa delete di `evidence`, hanya `_workbench/` di `cases`).
   - Role itu membawa *action* `blobServices/containers/delete`. Kondisi ABAC hanya berlaku untuk *data action* blob, bukan untuk *action*.
   - Akibatnya identity workbench tetap bisa **menghapus seluruh container `cases`**, yang tidak dilindungi immutability.
2. **Format state.**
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
- Snapshot state memakai **`.tar.gz`** (stdlib `tarfile`). Restore memakai filter `data`, yang menolak path absolut, `../`, dan device file.
- **Restore otomatis** snapshot terbaru saat Start. Snapshot yang lebih lama dipulihkan manual dengan `wb state list` / `wb state restore <nama>`.

## Alternatif yang dipertimbangkan

| Alternatif | Alasan ditolak |
|---|---|
| Tetap *Storage Blob Data Contributor* + ABAC | Hapus container `cases` tetap mungkin (lihat Konteks) |
| Role *Reader* + SAS token untuk menulis | Ada rahasia yang harus disimpan dan dirotasi. Jejak siapa yang menulis menjadi kabur |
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
