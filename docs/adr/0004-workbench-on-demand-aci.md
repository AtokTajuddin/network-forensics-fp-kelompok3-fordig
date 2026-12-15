# ADR-0004: Workbench on-demand berbasis Azure Container Instances

- **Status:** Diterima; implementasi di branch `feat/workbench`, menunggu apply & uji penerimaan. Sebagian diubah oleh [ADR-0005](./0005-workbench-custom-role-tanpa-delete.md) (diusulkan) dan [ADR-0006](./0006-workbench-boleh-mengubah-rule-aktif.md) (rule boleh dipasang dari workbench)
- **Tanggal:** 2026-12-15
- **Pengambil keputusan:** Atha (pemegang infra), disepakati tim

## Konteks

Pipeline otomatis ([ADR-0001](./0001-pipeline-event-driven-container-apps-jobs.md)) menghasilkan artefak per kasus, tetapi container job hanya hidup beberapa menit dan tidak bisa dimasuki. Tim membutuhkan tempat untuk:

1. **membuktikan** hasil pipeline secara independen: hitung ulang hash, cek rantai custody, verifikasi stempel waktu RFC 3161;
2. **mereproduksi** kasus dengan image yang sama, untuk membuktikan pipeline deterministik;
3. **memantau** eksekusi job dan menyelidiki kasus yang gagal;
4. **mendemonstrasikan** proses langkah demi langkah, dengan **jejak audit** siapa menjalankan apa.

Tempat ini tidak boleh menguras kredit saat tidak dipakai. Selain itu, tenant ITS melarang App Registration, sehingga login web Easy Auth Microsoft tidak bisa dipakai.

## Keputusan

### Platform

- **Azure Container Instances (ACI)**, **satu container group per anggota**: `wb-atha`, `wb-nisrina`, `wb-oscar`, `wb-arya`.
- Lokasi di **Indonesia Central** (satu region dengan data), dengan ukuran 2 vCPU / 4 GiB.
- Restart policy `Never`, **tanpa IP publik**.
- Container group dibuat sekali dan **tidak dihapus**. Saat tidak dipakai statusnya **Stopped**, dan ACI tidak menagih compute dalam status itu.

### Menyalakan dan mematikan

- **Start** bisa dari tiga jalan: tombol *Start* di Azure Portal, `az container start`, atau workflow GitHub `workbench.yml` (`workflow_dispatch`).
- **Masuk** lewat *Connect* di Azure Portal (terminal di browser) atau `az container exec`. Autentikasi memakai akun ITS + RBAC.
- **Stop otomatis** oleh *watchdog* di dalam container (PID 1):
  - tidak ada sesi shell aktif selama **20 menit**, atau
  - umur container mencapai **4 jam**.

  Setelah salah satu kondisi terpenuhi, watchdog menyimpan audit dan state, lalu container exit, sehingga statusnya menjadi Stopped.

### Isi workbench

Image `nfp-workbench` dibangun di atas image worker (Zeek + JA4, tshark, Python), ditambah helper **`wb`** (Python + SDK Azure):

| Perintah | Fungsi |
|---|---|
| `wb submit <pcap> --case <id>` | Upload ke `evidence/<id>/`, lalu pipeline berjalan otomatis |
| `wb status` | Daftar eksekusi `job-nfp` + isi queue |
| `wb logs <eksekusi>` | Log eksekusi dari Log Analytics |
| `wb verify <case>` | Memanggil `python -m nfp verify` (Modul 2). Sebelum modul siap, sementara memakai SHA-256 + `openssl ts -verify` |
| `wb replay <case>` | Jalankan ulang analisis pada PCAP yang sama, lalu bandingkan dengan hasil resmi |

Logika forensik tetap milik modul tim. `wb` hanya penghubung.

### Hak akses identity `id-nfp-workbench`

| Aksi | Role | Scope |
|---|---|---|
| Upload bukti | Storage Blob Data Contributor + ABAC **tanpa delete** | `evidence` |
| Baca hasil | Storage Blob Data Reader | `cases` |
| Tulis audit, state, scratch | Storage Blob Data Contributor + ABAC `_workbench/` | `cases` |
| Lihat antrean | Storage Queue Data Reader | `nfp-jobs` |
| Lihat, start, stop job | Container Apps Jobs Operator | `job-nfp` |
| Baca log eksekusi | Log Analytics Reader | `log-nfp` |

Hasil resmi di `cases/<kasus>/` **tidak bisa diedit**. Kode dan rule tetap diubah lewat PR ([ADR-0002](./0002-deploy-github-actions-oidc-managed-identity.md)).

### Jejak audit dan state

- Setiap shell bash direkam otomatis dengan `script --timing`, dan riwayat perintah diberi cap waktu (`HISTTIMEFORMAT`).
- Saat watchdog menghentikan workbench, file berikut di-upload ke `cases/_workbench/<anggota>/audit/<waktu>/`:
  - rekaman, timing, dan riwayat;
  - `manifest.json` berisi anggota, waktu mulai dan selesai, image + commit, dan SHA-256 setiap file.
- Satu baris ditambahkan ke `cases/_workbench/<anggota>/audit/chain.jsonl` dengan `prev_hash`, memakai pola yang sama seperti `custody.jsonl` Modul 2.
- **State:** folder `/work` disimpan sebagai snapshot ke `cases/_workbench/<anggota>/state/<waktu>.tar.zst`, dan ditawarkan restore saat Start berikutnya. `~/.git-credentials`, `~/.ssh`, `~/.config/gh`, dan `.env*` **dikecualikan**.

## Alternatif yang dipertimbangkan

| Alternatif | Alasan ditolak |
|---|---|
| Container App + terminal web (ttyd), scale-to-zero | Butuh login web, sedangkan Easy Auth Microsoft diblokir tenant. URL publik mudah dibangunkan bot. Tab yang lupa ditutup menahan container tetap menyala |
| VM dengan jadwal auto-shutdown | Hanya mati sesuai jam, tidak mendeteksi idle. Disk tetap ditagih |
| ACI dibuat & dihapus per sesi (hanya lewat GitHub) | Tidak bisa dinyalakan dari Portal. Butuh cron pembersih |
| `az` CLI penuh, tanpa helper | Image bertambah ±0,7–1 GB. Perintah panjang dan tidak seragam saat demo |
| Satu workbench bersama | Shell dan token tercampur. Audit tidak jelas per orang |
| Log audit immutable (WORM) | Ditolak tim demi fleksibilitas; lihat konsekuensi |

## Konsekuensi

- **Positif:**
  - Biaya compute nol saat Stopped.
  - Isi workbench identik dengan worker, sehingga hasil uji di workbench relevan dengan pipeline.
  - Akses tanpa endpoint publik.
  - Sesi bisa diputar ulang (`scriptreplay`) saat demo.
- **Negatif / risiko:**
  - Log audit **tidak immutable**. Hash chain hanya membuat perubahan **terdeteksi** (*tamper-evident*), tidak mencegahnya (*tamper-proof*).
  - Perekaman bersifat *best-effort*. Shell selain bash (mis. `/bin/sh`) tidak terekam. Jejak di sisi Azure (Activity Log, log storage, log eksekusi job) tetap ada secara independen.
  - Keempat workbench memakai satu identity, dan RBAC anggota berlaku di level resource group. Secara teknis, seorang anggota bisa masuk ke workbench anggota lain. Pemisahan per anggota adalah **kebijakan tim**.
  - Kapasitas ACI di Indonesia Central belum teruji. Kalau penuh, workbench dipindah ke East Asia.
- **Tindak lanjut (implementasi):**
  1. `infra/workbench.tf`: identity, 6 role assignment, 4 container group, role untuk `id-nfp-github` agar bisa start ACI.
  2. `worker/workbench/`: Dockerfile turunan, `wb`, watchdog, bashrc perekam.
  3. `.github/workflows/workbench.yml`: build image `nfp-workbench` + `workflow_dispatch` start.
  4. README: bagian Workbench.
  5. Uji penerimaan: start dari Portal; tulis ke `evidence` berhasil tapi hapus ditolak; edit `cases/<kasus>` ditolak; idle 20 menit menghasilkan status Stopped + audit + state; restore saat start berikutnya.
