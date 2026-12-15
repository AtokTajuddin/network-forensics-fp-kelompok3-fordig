# ADR-0001: Pipeline event-driven: Blob + Event Grid + Container Apps Jobs

- **Status:** Diterima
- **Tanggal:** 2026-12-12
- **Pengambil keputusan:** Kelompok 3 (Atha sebagai pemegang infra)

## Konteks

Pipeline harus mengolah PCAP menjadi artefak forensik (log Zeek, fingerprint JA4, indeks paket, laporan) tanpa operator yang terus berjaga. Proyek memakai kredit Azure for Students yang terbatas, sehingga compute tidak boleh menyala terus. Bukti asli harus dijaga integritasnya (RFC 3227): tidak boleh diubah maupun dihapus selama penyidikan.

Kebutuhan sumber daya diukur dari uji lokal: PCAP 211 MB selesai sekitar 5 detik, dengan puncak memori Python sekitar 274 MB dan Zeek/tshark sekitar 310 MB. 2 vCPU / 4 GiB sudah cukup.

## Keputusan

1. **Bukti** disimpan di Azure Blob container `evidence` dengan **immutability policy** (WORM, 20 hari). Hasil disimpan di container `cases`.
2. Event `BlobCreated` di `evidence/` diteruskan **Event Grid** ke **Storage Queue** `nfp-jobs`.
3. **Container Apps Job** `job-nfp` dipicu KEDA (`azure-queue`, polling 60 detik):
   - satu pesan = satu eksekusi, `min_executions = 0` (scale-to-zero), maks 2 paralel, timeout 30 menit;
   - worker berupa image **Debian slim** berisi Zeek + plugin JA4, tshark, dan Python, disimpan di **GHCR private**;
   - pesan yang gagal lebih dari 3 kali disimpan ke `cases/_failed/`.
4. Worker mengakses storage memakai **User-Assigned Managed Identity** `id-nfp-job`, dengan hak minimum: baca `evidence`, tulis `cases`, proses queue.

## Alternatif yang dipertimbangkan

| Alternatif | Alasan ditolak |
|---|---|
| VM Debian yang selalu menyala, diakses SSH | Biaya berjalan terus. VM gratis Students (1 GiB RAM) tidak cukup untuk Zeek. Proses manual sulit direproduksi |
| Container App (service) dengan `min_replicas = 1` | Biaya idle terus berjalan, padahal pemrosesan bersifat batch |
| Azure Functions | Batas waktu eksekusi dan ukuran paket tidak cocok untuk Zeek/tshark |
| Polling blob langsung dari worker | Worker harus terus menyala. Event Grid + queue memberi retry dan jejak gratis |

## Konsekuensi

- **Positif:** biaya compute nol saat tidak ada kasus, karena Container Apps hanya menagih selama eksekusi berjalan. Selain itu, setiap kasus diproses oleh image yang sama dan versinya tercatat (`NFP_GIT_COMMIT`), sehingga hasilnya bisa direproduksi.
- **Negatif / risiko:**
  - Ada *cold start* sekitar 1–2 menit per kasus.
  - Container job hanya hidup beberapa menit dan tidak bisa di-`exec`. Pemeriksaan interaktif ditangani terpisah di [ADR-0004](./0004-workbench-on-demand-aci.md).
  - PCAP uji di `evidence` tidak bisa dihapus selama 20 hari, jadi pengembangan sebaiknya diuji lokal dulu.
- **Tindak lanjut:** environment Container Apps baru otomatis dibuat sebagai *Express* (tanpa dukungan Jobs). Karena itu environment dibuat lewat `azapi_resource` dengan `environmentMode = WorkloadProfiles`. Lokasinya dibahas di [ADR-0003](./0003-region-compute-east-asia.md).
