# Fase 2 — Spesifikasi Teknis: Layer 1 (AST Parser, 18 Static Rules, & Parallel Worker Pool)

**Status:** Siap Eksekusi  
**Target Modul:** `.gitattributes`, `internal/parser/`, `internal/rules/`, `internal/engine/`, `cmd/cloudguard/scan.go`, `testdata/`  
**Prasyarat:** Fase 1 selesai (`commit d3d6a94`), `docs/PRD.md`, `docs/PHASE_1_SPEC.md`

---

## 1. Tujuan Fase 2

Fase 2 membangun **otak statis (Layer 1)** dari CloudGuard: mesin pemindaian lokal yang 100% offline, deterministik, cepat (paralel), dan akurat hingga nomor baris menggunakan **AST Parser**—bukan Regex mentah. Di akhir fase ini, `./bin/cloudguard.exe scan ./testdata/vulnerable --no-ai` sudah benar-benar berfungsi penuh dan mendeteksi seluruh 18 aturan keamanan & biaya.

---

## 2. Bedah Detail Setiap Komponen

### 2.1. Repo Hygiene & Line Endings (`.gitattributes`)
* Buat `.gitattributes` di root repositori berisi `* text=auto eol=lf` agar Windows tidak mengubah LF menjadi CRLF pada `Makefile`, script CI, maupun file `testdata/`.

### 2.2. Comment-Line Pre-Scanner & Normalisasi (`internal/parser/ignore.go`)
Karena `moby/buildkit` (Dockerfile) dan `hcl/v2/hclsyntax` (Terraform) memisahkan komentar dari AST node, deteksi `# cloudguard:ignore` **tidak boleh** bergantung pada AST parser masing-masing.
* **Normalisasi:** Seluruh konten file mentah (`[]byte`) wajib dinormalisasi `\r\n` $\rightarrow$ `\n` sebelum diproses agar nomor baris dan `CodeSnippet` identik di Windows maupun Linux.
* **Sintaks Ignore yang Didukung:**
  * `# cloudguard:ignore CG-DKR-001` (satu rule)
  * `# cloudguard:ignore CG-DKR-001, CG-DKR-002` (banyak rule dipisah koma)
  * `# cloudguard:ignore ALL` (abaikan semua rule pada baris terkait)
  * Untuk Terraform (`.tf`), dukung juga prefix komentar `// cloudguard:ignore ...` selain `#`.
* **Aturan Pencocokan Baris:** Temuan pada baris `L` dianggap diabaikan (*suppressed*) jika komentar ignore muncul pada **baris `L` (inline)** ATAU tepat **baris `L-1` (1 baris di atasnya)**.

### 2.3. Tiga AST Parser (`internal/parser/`)
1. **Dockerfile Parser (`dockerfile.go`):**
   * Gunakan `github.com/moby/buildkit/frontend/dockerfile/parser`.
   * Ekstrak daftar *stage* (mendukung *multi-stage build* `FROM ... AS ...`). Aturan seperti `CG-DKR-002` (non-root `USER`) dan `CG-DKR-006` (`HEALTHCHECK`) **hanya dievaluasi pada stage akhir** (final runtime stage), bukan pada builder stage.
2. **Docker Compose Parser (`compose.go`):**
   * Gunakan `yaml.Node` dari `gopkg.in/yaml.v3` (bukan `map[string]any` biasa) agar setiap service, key, dan value memiliki `node.Line` yang persis.
   * Dukung format `ports` baik string pendek (`"5432:5432"`, `"0.0.0.0:5432:5432"`) maupun format long-syntax (`target`, `published`, `host_ip`), serta `environment` baik bentuk *list* (`- DB_PASS=123`) maupun *mapping* (`DB_PASS: "123"`).
3. **Terraform Parser (`terraform.go`):**
   * Gunakan `github.com/hashicorp/hcl/v2/hclsyntax`.
   * Ekstrak blok `resource`, `provider`, dan atribut beserta `Range().Start.Line` dan `Range().End.Line`.

### 2.4. Spesifikasi 18 Aturan Statis (`internal/rules/`)
Setiap rule mengimplementasikan interface seragam (misal `Rule` / `Evaluator`) dan terdaftar dalam `Registry` yang otomatis menghormati `config.DisabledRules`.

* **Dockerfile (`internal/rules/dockerfile_rules.go`):**
  * `CG-DKR-001` (`MEDIUM`, `security`): `FROM` memakai tag `:latest` atau tanpa tag (kecuali `FROM scratch` atau merujuk nama stage sebelumnya pada multi-stage build).
  * `CG-DKR-002` (`HIGH`, `security`): Stage akhir tidak memiliki instruksi `USER` non-root (atau `USER root` / `USER 0`).
  * `CG-DKR-003` (`CRITICAL`, `security`): `ENV` atau `ARG` dengan nama kunci sensitif (`PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, `PRIVATE_KEY`, `AWS_SECRET`) yang diberi nilai literal non-kosong (bukan kosong seperti `ARG API_KEY`).
  * `CG-DKR-004` (`LOW`, `security`): Instruksi `ADD` untuk path lokal (bukan URL `http://`/`https://` dan bukan arsip `.tar`/`.tar.gz`/`.tgz`).
  * `CG-DKR-005` (`MEDIUM`, `cost`): `RUN` menjalankan `apt-get install` tanpa pembersihan cache (`rm -rf /var/lib/apt/lists/*`) dalam perintah `RUN` yang sama.
  * `CG-DKR-006` (`LOW`, `security`): Stage akhir tidak memiliki instruksi `HEALTHCHECK`.

* **Docker Compose (`internal/rules/compose_rules.go`):**
  * `CG-CMP-001` (`CRITICAL`, `security`): Service memiliki `privileged: true`.
  * `CG-CMP-002` (`CRITICAL`, `security`): Port database (`5432`, `3306`, `27017`, `6379`) terekspos tanpa bind eksplisit ke `127.0.0.1` / `localhost` (misal `"5432:5432"` atau `"0.0.0.0:5432:5432"`).
  * `CG-CMP-003` (`HIGH`, `security`): Key sensitif (`PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`) di `environment` berisi nilai literal mentah (bukan referensi env `${VAR}` atau `$VAR`).
  * `CG-CMP-004` (`MEDIUM`, `cost`): Service tidak memiliki `mem_limit` maupun `deploy.resources.limits.memory`.
  * `CG-CMP-005` (`CRITICAL`, `security`): Volume me-mount `/var/run/docker.sock`.
  * `CG-CMP-006` (`MEDIUM`, `security`): `image` memakai tag `:latest` atau tanpa tag eksplisit.

* **Terraform (`internal/rules/terraform_rules.go`):**
  * `CG-TF-001` (`CRITICAL`, `security`): `aws_security_group`, `aws_security_group_rule`, atau `google_compute_firewall` membuka CIDR `0.0.0.0/0` (atau `::/0`) pada port sensitif (`22`, `3389`, `5432`, `3306`) atau rentang port yang mencakup port tersebut (misal `0`–`65535`).
  * `CG-TF-002` (`CRITICAL`, `security`): S3 Bucket (`acl = "public-read"` / `"public-read-write"`) atau GCS Bucket (`allUsers` / `allAuthenticatedUsers`) terbuka ke publik.
  * `CG-TF-003` (`HIGH`, `security`): Resource storage/DB (`aws_ebs_volume`, `aws_db_instance`, `aws_rds_cluster`) memiliki `encrypted = false` atau `storage_encrypted = false` (atau tidak mengaktifkan enkripsi pada resource yang default-nya tidak terenkripsi).
  * `CG-TF-004` (`MEDIUM`, `cost`): Instance (`aws_instance`, `google_compute_instance`, `aws_db_instance`) dengan tipe besar (`xlarge`, `2xlarge`, `4xlarge`, `n2-standard-16`, `n2-standard-32`, dll.) pada resource yang nama/tag-nya mengandung `dev` atau `staging`.
  * `CG-TF-005` (`LOW`, `cost`): Volume `aws_ebs_volume` atau `root_block_device` memakai `volume_type = "gp2"` atau `size`/`volume_size > 500`.
  * `CG-TF-006` (`CRITICAL`, `security`): Atribut kredensial (`access_key`, `secret_key`, `password`, `token`) diberi string literal mentah (bukan variabel `var.*` atau referensi resource).

### 2.5. Parallel Scanning Engine (`internal/engine/`)
* **File Discovery & `ignore_paths`:**
  * Telusuri direktori secara rekursif (`filepath.WalkDir`).
  * Deteksi target file berdasarkan nama/ekstensi: `Dockerfile`, `*.Dockerfile`, `docker-compose.yml`, `docker-compose.yaml`, `compose.yml`, `compose.yaml`, dan `*.tf`.
  * Dukung pencocokan `ignore_paths` untuk nama direktori (`.git`, `node_modules`, `.terraform`, `vendor`) **dan** pola glob `**` (normalisasi path dengan `filepath.ToSlash` agar pola glob bekerja identik di Windows dan Linux).
* **Worker Pool (`golang.org/x/sync/errgroup`):**
  * Batasi konkurensi dengan `g.SetLimit(concurrency)` dan teruskan `context.Context`.
  * Lindungi agregasi `[]models.Finding` dengan `sync.Mutex` (atau kumpulkan via channel) agar 100% bebas *data race*.
  * **Deterministic Ordering:** Urutkan hasil akhir `Findings` secara deterministik berdasarkan `FilePath` (ascending), `StartLine` (ascending), lalu `RuleID` (ascending) agar output konsisten di setiap eksekusi paralel.
* **Koneksi CLI (`cmd/cloudguard/scan.go`):**
  * Hubungkan `cloudguard scan [path] --no-ai` ke engine Layer 1 dan cetak ringkasan temuan sementara ke `stdout` (format reporter penuh akan dibangun di Fase 4).
  * **Keputusan `--no-ai` + `--fix`:** Untuk v1.0, `Patch` auto-fix disediakan secara eksklusif oleh Layer 2 AI. Jika pengguna menjalankan `--no-ai` bersamaan dengan `--fix` atau `--fix-yes`, CLI wajib menolaknya dengan `ExitCodeError (2)` dan pesan yang jelas.

---

## 3. Analisis Worst-Case Scenario & Penanganannya

| No | Skenario Worst-Case | Dampak Jika Tidak Ditangani | Penanganan Wajib di Kode |
| :--- | :--- | :--- | :--- |
| 1 | **File IaC rusak secara sintaks** (misal `main.tf` kurung kurawal kurang, atau `docker-compose.yml` indentasi salah) | Seluruh proses scan satu repositori langsung *crash* / berhenti di tengah jalan. | Parser mengembalikan error terstruktur per-file; engine mencatat peringatan/error file tersebut tanpa menjatuhkan pemindaian file lain yang valid (atau mengembalikan error terkontrol sesuai konteks). |
| 2 | **File binary atau file super besar** yang kebetulan bernama `Dockerfile` / `.tf` | Konsumsi RAM membengkak (OOM) atau parser *hang*. | Terapkan batas ukuran file (misal maks `5 MB` per file IaC) sebelum dibaca ke memori; lewati dengan peringatan jika melebihi batas. |
| 3 | **Multi-stage Dockerfile** (`FROM golang:1.23 AS builder` lalu `FROM gcr.io/distroless/static:nonroot`) | False positive pada `CG-DKR-001` (mengira `FROM builder` tanpa tag) atau `CG-DKR-002` (mengira tidak ada `USER` di builder). | Lacak nama semua alias stage (`AS <name>`); kecualikan `scratch` & alias stage dari `CG-DKR-001`, dan evaluasi `CG-DKR-002`/`CG-DKR-006` hanya pada stage terakhir. |
| 4 | **Symlink melingkar (symlink loop)** di direktori proyek | `WalkDir` masuk infinite loop. | `filepath.WalkDir` bawaan Go tidak mengikuti symlink direktori secara default; pastikan symlink direktori dilewati aman. |
| 5 | **Urutan output acak karena goroutine paralel** | Snapshot test gagal acak dan output sulit dibaca manusia. | Selalu lakukan `slices.SortFunc` pada `Findings` berdasarkan `(FilePath, StartLine, RuleID)` setelah `g.Wait()`. |
| 6 | **Windows path separator (`\`) vs glob `ignore_paths` (`/`)** | `examples/**/*.tf` gagal cocok di Windows. | Selalu konversi path relatif dengan `filepath.ToSlash()` sebelum dicocokkan dengan matcher `ignore_paths`. |

---

## 4. Matriks Pengujian & Definition of Done (DoD)

### Testdata Wajib (`testdata/`)
* `testdata/vulnerable/Dockerfile`, `testdata/vulnerable/docker-compose.yml`, `testdata/vulnerable/main.tf` — wajib memicu **seluruh 18 aturan** (`CG-DKR-001..006`, `CG-CMP-001..006`, `CG-TF-001..006`).
* `testdata/secure/Dockerfile`, `testdata/secure/docker-compose.yml`, `testdata/secure/main.tf` — wajib menghasilkan **0 temuan** (termasuk uji multi-stage Dockerfile yang aman).

### Unit Tests Wajib
* `internal/parser/*_test.go`: Uji parsing valid, file syntax error, normalisasi CRLF, dan `# cloudguard:ignore` (inline, baris di atas, multi-rule, `ALL`).
* `internal/rules/*_test.go`: Uji seluruh 18 aturan positif pada `testdata/vulnerable/`, 0 temuan pada `testdata/secure/`, dan uji `disabled_rules`.
* `internal/engine/*_test.go`: Uji pemindaian direktori rekursif, `ignore_paths` (termasuk glob `**`), urutan deterministik hasil paralel, dan batas ukuran file.

### Checklist Definition of Done (DoD)
- [ ] `.gitattributes` terpasang (`* text=auto eol=lf`).
- [ ] `go vet ./...` dan `gofmt -l .` menghasilkan 0 warning / 0 file unformatted.
- [ ] `go build -o bin/cloudguard.exe ./cmd/cloudguard` sukses tanpa error.
- [ ] `go test -v ./...` lulus 100% di seluruh package (dan `go test -race ./...` jika `gcc` tersedia).
- [ ] `./bin/cloudguard.exe scan ./testdata/vulnerable --no-ai` mendeteksi seluruh **18 pelanggaran** lengkap dengan nama file dan nomor baris akurat.
- [ ] `./bin/cloudguard.exe scan ./testdata/secure --no-ai` menghasilkan **0 pelanggaran**.
- [ ] `./bin/cloudguard.exe scan ./testdata/vulnerable --no-ai --fix` ditolak bersih dengan `ExitCodeError (2)`.
- [ ] Seluruh perubahan di-commit bersih dengan Conventional Commit:
  `feat(engine): add AST parsers, 18 static security/cost rules, and parallel worker pool`