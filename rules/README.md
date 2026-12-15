# rules/

Konfigurasi deteksi yang dibaca worker dari blob `cases/_config/`. Setiap file `*.json` di
folder ini di-upload otomatis oleh workflow `.github/workflows/rules.yml` setelah PR
di-approve dan di-merge ke `main`. Kasus yang diproses setelahnya langsung memakai rule
baru, tanpa build ulang image.

Rule aktif juga bisa dipasang langsung dari workbench dengan `wb rules push`
([ADR-0006](../docs/adr/0006-workbench-boleh-mengubah-rule-aktif.md)). **Yang terakhir menang:**
merge PR di sini menimpa rule yang di-push dari workbench. Jadi setelah push dari workbench,
samakan isi folder ini lewat PR.

## Alur

1. Buat branch, lalu edit file di `rules/`.
2. Buka PR ke `main`. Workflow `rules` memvalidasi format (wajib hijau).
3. Code owner (lihat `.github/CODEOWNERS`) me-review dan approve.
4. Merge. Workflow `rules` meng-upload ke:
   - `cases/_config/<file>`: versi aktif yang dibaca worker.
   - `cases/_config/_history/<commit>/<file>`: arsip per commit untuk audit.

   Kedua blob diberi metadata `git_commit`, `git_actor`, dan `workflow_run`.

## Menyiapkan, menguji, dan memasang rule dari workbench

Di workbench, rule bisa diuji pada PCAP sungguhan memakai Zeek/JA4 dan `nfp.py` yang sama dengan pipeline. Validatornya juga sama dengan CI.

```bash
wb rules pull                      # rule aktif -> /work/rules/
nano /work/rules/ja4_watchlist.json
wb rules check                     # validasi (sama dengan workflow rules)
wb rules test --case <kasus>       # deteksi BARU / HILANG / SAMA vs rule aktif
wb rules diff                      # ringkasan perubahan
wb rules push                      # pasang ke cases/_config/ (validasi + konfirmasi)
```

Panduan lengkap, termasuk cara menyamakan folder ini lewat editor web GitHub, ada di [worker/workbench/README.md](../worker/workbench/README.md#a-membuat-dan-menguji-rule).

## `ja4_watchlist.json`

Daftar fingerprint JA4 yang dianggap mencurigakan. Dipakai detector `ja4_watchlist`.

```json
[
  { "ja4": "t13d1516h2_8daaf6152771_02713d6af862", "label": "contoh: tool C2 X" }
]
```

| Field | Wajib | Keterangan |
|---|---|---|
| `ja4` | ya | Format JA4 lengkap `a_b_c`, huruf kecil, unik dalam file |
| `label` | ya | Alasan atau sumber (mis. nama malware, URL laporan threat intel) |
