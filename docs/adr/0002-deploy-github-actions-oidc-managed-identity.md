# ADR-0002: Deploy otomatis lewat GitHub Actions dengan OIDC + Managed Identity

- **Status:** Diterima
- **Tanggal:** 2026-12-12
- **Pengambil keputusan:** Atha (pemegang infra), disepakati tim

## Konteks

Empat anggota mengembangkan modul dan rule secara paralel. Perubahan harus sampai ke Azure tanpa langkah manual, tetapi **hanya setelah direview**, dan prosesnya harus meninggalkan jejak: siapa mengubah apa, siapa menyetujui, dan kapan ter-deploy.

Repo GitHub bersifat **public**, sehingga kredensial Azure tidak boleh disimpan dalam bentuk yang bisa bocor. Tenant ITS **melarang mahasiswa membuat App Registration** (`allowedToCreateApps = false`), padahal itu cara login GitHub ke Azure yang paling umum.

## Keputusan

1. Semua perubahan masuk lewat **pull request** ke `main`. `CODEOWNERS` mewajibkan approve dari pemegang infra untuk `rules/`, `worker/`, `infra/`, dan `.github/`.
2. Dua workflow:
   - `rules.yml`: PR memvalidasi format rule. Setelah merge, `rules/*.json` di-upload ke `cases/_config/`, beserta arsip `_config/_history/<commit>/` dan metadata commit, actor, dan SHA-256.
   - `worker.yml`: PR menjalankan build + smoke test image. Setelah merge, image `sha-<commit>` di-push ke GHCR (private), lalu `job-nfp` di-update ke image itu.
3. Login Azure memakai **OIDC + User-Assigned Managed Identity** `id-nfp-github` dengan *federated credential*:
   - subject hanya branch `main`, dalam format ber-ID: `repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:refs/heads/main`;
   - tidak ada password atau secret Azure di GitHub. Secret repo hanya berisi pengenal: client, tenant, dan subscription ID.
4. Hak identity CI dibuat minimum:
   - tulis blob **hanya** di `cases/_config/` (kondisi ABAC);
   - Contributor hanya pada `job-nfp` dan environment-nya;
   - Managed Identity Operator pada `id-nfp-job`.
5. Terraform mengabaikan perubahan image job (`ignore_changes`), karena image dikelola oleh CI.

## Alternatif yang dipertimbangkan

| Alternatif | Alasan ditolak |
|---|---|
| App Registration + OIDC | Diblokir kebijakan tenant ITS |
| Client secret / connection string di GitHub Secrets | Kredensial berumur panjang di repo public; kalau bocor, akses penuh |
| Deploy manual oleh satu orang | Tidak ada jejak otomatis, dan menjadi titik macet |
| PR approve + approval Environment kedua | Dua kali approve dinilai berlebihan untuk tim 4 orang |

## Konsekuensi

- **Positif:**
  - Jejak lengkap: dari PR, review, run Actions (dengan *job summary* berisi SHA-256 dan commit), sampai metadata blob dan tag image.
  - Workflow dari PR tidak bisa login ke Azure, karena subject-nya bukan `main`.
- **Negatif / risiko:**
  - Format subject OIDC GitHub pernah berubah: kini menyertakan ID numerik owner dan repo. Kalau formatnya berubah lagi, login gagal dengan `AADSTS700213`.
  - Anggota masih punya Contributor di `rg-nfp-app`, sehingga gerbang PR adalah **kebijakan tim**, bukan batas teknis.
- **Tindak lanjut:** pertimbangkan menurunkan hak anggota di `rg-nfp-app` ke role pemantau (mis. *Container Apps Jobs Operator*).
