# ADR-0006: Workbench boleh mengubah rule aktif (`wb rules push`)

- **Status:** Diterima (mengubah sebagian [ADR-0004](./0004-workbench-on-demand-aci.md) dan [ADR-0005](./0005-workbench-custom-role-tanpa-delete.md))
- **Tanggal:** 2026-12-15
- **Pengambil keputusan:** Atha, atas permintaan tim

## Konteks

ADR-0004 menetapkan bahwa rule deteksi hanya diubah lewat PR ke `rules/`. Workbench boleh mengetes rule tetapi tidak boleh memasangnya.

Dalam praktik, anggota menyiapkan dan menguji rule di workbench (`wb rules pull/check/test`), lalu harus berpindah ke GitHub untuk memasangnya. Tim menilai jejak audit workbench sudah cukup untuk menelusuri perubahan dari workbench:

- rekaman setiap sesi bash dengan hash chain;
- snapshot `/work`;
- arsip dan metadata setiap push.

## Keputusan

- Workbench boleh memasang rule langsung ke `cases/_config/` dengan **`wb rules push`**.
- **Syarat push:**
  - draft lulus validator yang sama dengan CI (`.github/scripts/validate_rules.py`);
  - diff dibandingkan rule aktif ditampilkan;
  - konfirmasi `y/N`.
  - Tes pada PCAP (`wb rules test`) dianjurkan, tetapi tidak dipaksa.
- **Jejak setiap push:**
  - salinan ke `cases/_config/_history/wb-<waktu>-<anggota>/<file>`, ditulis sebelum versi aktif;
  - metadata blob: `source=workbench`, `wb_member`, `wb_session` (ID rekaman sesi), `wb_commit`, `pushed_at`, `sha256`, `previous_sha256`;
  - sesi terminal yang menjalankan push ikut terekam di `cases/_workbench/<anggota>/audit/`.
- **Dua jalur, yang terakhir menang.** Jalur PR ke `rules/` + workflow `rules` tetap berjalan. Push dari workbench dan merge PR sama-sama menimpa `_config/`. Kedua jalur menyimpan arsip di `_config/_history/`.
- **Hak akses:** kondisi ABAC role `NFP Blob Writer tanpa delete` di container `cases` diperluas dari `_workbench/` menjadi `_workbench/` **atau** `_config/`. Rule tetap **tidak bisa dihapus** dari workbench.

## Alternatif yang dipertimbangkan

| Alternatif | Alasan ditolak |
|---|---|
| Rule hanya lewat PR (ADR-0004) | Alur bolak-balik workbench ↔ GitHub dinilai merepotkan untuk iterasi rule |
| Dua jalur + penjaga: workflow `rules` menolak menimpa rule yang berasal dari workbench | Lebih rumit; tim memilih kesederhanaan |
| Workbench satu-satunya jalur (PR hanya validasi) | Folder `rules/` di repo kehilangan fungsi sebagai sumber yang di-review |

## Konsekuensi

- **Positif:**
  - Iterasi rule cepat: edit, tes, dan pasang dari satu tempat.
  - Setiap push punya arsip, metadata, dan rekaman sesi.
- **Negatif / risiko:**
  - Perubahan dari workbench **tidak melewati review code owner**.
  - Isi `rules/` di repo bisa berbeda dari rule aktif. Merge PR rules berikutnya **menimpa** perubahan dari workbench tanpa peringatan; versi workbench tetap ada di `_config/_history/`.
    - Mitigasi berupa kebiasaan tim: setelah push dari workbench, samakan `rules/` lewat PR.
  - Keempat workbench memakai satu identity. Atribusi anggota (`wb_member`) berasal dari konfigurasi container, bukan dari login pribadi, dan anggota dengan hak Contributor di `rg-nfp-app` secara teknis bisa mengubahnya. Jejak di sisi Azure (Activity Log, log storage) tetap independen.
  - Jejak audit dan arsip bersifat *tamper-evident*, bukan *tamper-proof*. Identity workbench bisa menimpa (tidak menghapus) `_config/_history/` dan rekamannya sendiri.
- **Tindak lanjut:**
  - Apply `infra/workbench.tf` (kondisi ABAC baru).
  - Uji penerimaan: `wb rules push` dari workbench berhasil; menulis ke `cases/<kasus>/` atau `_index/` tetap ditolak (403); menghapus `_config/*` ditolak (403).
