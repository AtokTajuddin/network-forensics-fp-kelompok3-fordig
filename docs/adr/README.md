# Architecture Decision Records (ADR)

Catatan keputusan arsitektur Network Forensics Pipeline. Setiap ADR mencatat **konteks**, **keputusan**, **alternatif yang ditolak**, dan **konsekuensinya**, sehingga alasan di balik desain tetap bisa ditelusuri.

| No. | Judul | Status | Tanggal |
|---|---|---|---|
| [0001](./0001-pipeline-event-driven-container-apps-jobs.md) | Pipeline event-driven: Blob + Event Grid + Container Apps Jobs | Diterima | 2026-12-12 |
| [0002](./0002-deploy-github-actions-oidc-managed-identity.md) | Deploy otomatis lewat GitHub Actions dengan OIDC + Managed Identity | Diterima | 2026-12-12 |
| [0003](./0003-region-compute-east-asia.md) | Compute Container Apps di East Asia, data tetap di Indonesia Central | Diterima | 2026-12-13 |
| [0004](./0004-workbench-on-demand-aci.md) | Workbench on-demand berbasis Azure Container Instances | Diterima, menunggu uji penerimaan; sebagian diubah oleh 0005, 0006 | 2026-12-15 |
| [0005](./0005-workbench-custom-role-tanpa-delete.md) | Custom role tulis-tanpa-hapus, state `.tar.gz`, ukuran 1 vCPU, definisi idle workbench | Diusulkan | 2026-12-15 |
| [0006](./0006-workbench-boleh-mengubah-rule-aktif.md) | Workbench boleh mengubah rule aktif (`wb rules push`) | Diterima | 2026-12-15 |

## Aturan

- Nomor berurutan, tidak pernah dipakai ulang.
- ADR yang sudah **Diterima** tidak diedit isinya. Kalau keputusan berubah, tulis ADR baru dengan status `Menggantikan 000X`, lalu ubah status ADR lama menjadi `Digantikan oleh 000Y`.
- Tambah ADR lewat pull request, sama seperti perubahan kode. Salin [template.md](./template.md).
