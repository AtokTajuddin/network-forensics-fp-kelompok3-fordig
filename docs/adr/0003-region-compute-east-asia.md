# ADR-0003: Compute Container Apps di East Asia, data tetap di Indonesia Central

- **Status:** Diterima
- **Tanggal:** 2026-12-13
- **Pengambil keputusan:** Atha (pemegang infra)

## Konteks

Seluruh resource awalnya ditempatkan di **Indonesia Central**. Pembuatan environment Container Apps di sana gagal berturut-turut:

1. Environment yang dibuat tanpa mode otomatis menjadi *Express*, dan Express tidak mendukung Jobs (`ExpressEnvironmentResourceNotSupported`).
2. Migrasi in-place ke mode WorkloadProfiles gagal dua kali karena *internal server error*.
3. Membuat environment baru bentrok dengan kuota Students, yaitu **maksimal 1 environment per region**. Penyebabnya, environment lama masih dalam proses dihapus.
4. Setelah environment lama terhapus, Azure menolak dengan `ManagedEnvironmentCapacityError`: kapasitas Container Apps di Indonesia Central penuh untuk environment baru.

Policy subscription hanya mengizinkan lima region: `indonesiacentral`, `koreacentral`, `indiasouthcentral`, `eastasia`, `malaysiawest`. Dari kelimanya, yang mendukung Container Apps adalah Indonesia Central, Malaysia West, East Asia, dan Korea Central.

## Keputusan

- Environment `cae-nfp-wp` dan job `job-nfp` ditempatkan di **East Asia**, lewat variabel `compute_location`.
- Storage (`evidence`, `cases`, queue), Event Grid, identity, dan Log Analytics **tetap di Indonesia Central**.

## Alternatif yang dipertimbangkan

| Alternatif | Alasan ditolak |
|---|---|
| Menunggu kapasitas Indonesia Central | Tidak ada kepastian waktu; menghambat jadwal integrasi |
| Malaysia West | Paling dekat, tapi region baru dengan risiko kapasitas yang sama |
| Korea Central | Region matang, tapi paling jauh |
| Primary Indonesia + backup East Asia (2 environment) | Dua job membaca queue yang sama (setiap pesan membangunkan keduanya), CI harus meng-update 2 job, role menjadi dobel. Terlalu rumit untuk proyek 10 hari |

## Konsekuensi

- **Positif:** pipeline bisa berjalan tanpa menunggu kapasitas pulih. Bukti tetap **tersimpan** di Indonesia Central.
- **Negatif / risiko:**
  - Bukti **diproses** di luar Indonesia (Hong Kong). Ini dicatat sebagai batasan lingkungan uji di laporan.
  - Ada biaya transfer antar-region per GB, yang sangat kecil untuk PCAP berukuran puluhan MB.
  - Start job sedikit lebih lambat karena unduhan lintas region.
- **Tindak lanjut:**
  - Kalau kapasitas Indonesia Central pulih, environment bisa dipindah kembali dengan mengganti `compute_location`. Langkahnya replace (hapus, lalu buat), dilakukan saat queue kosong.
  - Kuota 1 environment per region membuat setiap penggantian environment harus dua tahap.
