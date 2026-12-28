# Fase 5 — Spesifikasi Teknis: Containerization, Reusable GitHub Action, & CI/CD Workflows

**Status:** Siap Eksekusi  
**Target Modul:** `cmd/cloudguard/scan.go` (minor polish), `Dockerfile`, `.dockerignore`, `action.yml`, `.github/workflows/ci.yml`, `.github/workflows/pr-audit-demo.yml`  
**Prasyarat:** Fase 4 selesai (`commit 4ecfebd`), `docs/PRD.md`, `docs/PHASE_4_SPEC.md`

---

## 1. Tujuan Fase 5

Fase 5 mengubah CloudGuard dari aplikasi CLI lokal menjadi **produk *cloud-native* siap produksi** yang bisa dijalankan di mana saja (Docker Container < 20 MB, Reusable GitHub Action, dan CI/CD pipeline otomatis). Di fase ini pula standar **Zero Data Race (`go test -race ./...`)** resmi dikunci di runner Linux CI.

---

## 2. Bedah Detail Setiap Komponen

### 2.1. Minor Polish CLI (`cmd/cloudguard/scan.go`)
* **Pemisahan `stdout` vs `stderr` saat `--fix` + format mesin:**
  * Jika `--fix` atau `--fix-yes` aktif bersamaan dengan `--format` selain `table` (`json`, `markdown`, `sarif`) dan `--output == ""`, arahkan seluruh output prompt & diff dari `fixer` ke `cmd.ErrOrStderr()` agar `stdout` tetap 100% murni JSON/SARIF yang valid untuk di-pipe ke tool lain (misal `jq`).
  * Tambahkan unit test di `cmd/cloudguard/cli_test.go` untuk memverifikasi perilaku ini.

### 2.2. Production Multi-Stage Dockerfile & `.dockerignore`
* **`.dockerignore`:** Abaikan `.git/`, `bin/`, `testdata/` (opsional, tidak perlu masuk image produksi), `docs/`, `*.exe`, dan `.env` agar *build context* Docker kecil dan cepat.
* **`Dockerfile`:**
  * **Builder Stage:** Gunakan image Go yang kompatibel dengan `go.mod` (`golang:1.26-alpine` atau `golang:1.26.8-alpine` — **jangan** hardcode `1.23`). Kompilasi statis dengan `CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w ..." -o /out/cloudguard ./cmd/cloudguard`.
  * **Final Stage:** Gunakan `gcr.io/distroless/static-debian12:nonroot` (berjalan sebagai user non-root `65532`, tanpa shell, ukuran image akhir **< 20 MB**).
  * **Dogfooding (Self-Audit):** Letakkan komentar `# cloudguard:ignore CG-DKR-006 -- one-shot CLI binary container` tepat 1 baris di atas `FROM gcr.io/distroless/static-debian12:nonroot` (karena distroless one-shot CLI tidak memiliki daemon/shell untuk `HEALTHCHECK`).
  * **Target:** `./bin/cloudguard.exe scan ./Dockerfile --no-ai` wajib menghasilkan **0 temuan** dan **Health Score 100/100**.
  * `ENTRYPOINT ["/cloudguard"]` dan `WORKDIR /work`.

### 2.3. Reusable GitHub Action (`action.yml`)
Buat **Composite GitHub Action** di root repositori agar pengguna lain cukup menulis 5 baris YAML di repo mereka:
```yaml
- uses: rajendra912/cloudguard@v1
  with:
    path: "."
    fail-on: "HIGH"
    gemini-api-key: ${{ secrets.GEMINI_API_KEY }}
    comment-pr: "true"
    upload-sarif: "true"
```
* **Inputs:**
  * `path` (default: `.`)
  * `fail-on` (default: `HIGH`)
  * `format` (default: `table`)
  * `no-ai` (default: `false`)
  * `ai-provider` (default: `""`)
  * `gemini-api-key` (default: `""`)
  * `openai-api-key` (default: `""` — untuk BYOK OpenRouter/OpenAI/Groq)
  * `comment-pr` (default: `false`)
  * `upload-sarif` (default: `false`)
* **Outputs:** `exit-code`, `sarif-file`, `markdown-file`.
* **Mekanisme Penyelamatan Exit Code (KRITIS):**
  * Jalankan `cloudguard scan` dengan `set +e`, tangkap `SCAN_EXIT_CODE=$?`, lalu `set -e`.
  * Jika `comment-pr == 'true'` (dan event adalah `pull_request`), jalankan **Smart PR Commenter** (pakai `actions/github-script@v7` dengan penanda tersembunyi `<!-- cloudguard-pr-comment -->` agar meng-update komentar lama, bukan spam komentar baru).
  * Jika `upload-sarif == 'true'`, unggah file SARIF ke `github/codeql-action/upload-sarif@v3`.
  * Di step paling akhir, kembalikan `exit $SCAN_EXIT_CODE` agar status check PR tetap merah jika ada pelanggaran $\ge$ `fail-on`.

### 2.4. CI Workflow Utama (`.github/workflows/ci.yml`)
Berjalan otomatis pada setiap `push` ke `main` dan setiap `pull_request`:
* Gunakan `actions/setup-go@v5` dengan **`go-version-file: go.mod`** (bukan versi hardcoded).
* **Job 1 — Test & Race Detector (`ubuntu-latest`):**
  * Jalankan `CGO_ENABLED=1 go test -race -v -coverprofile=coverage.out ./...`.
  * Jalankan `go vet ./...` dan cek `gofmt -l .` (gagal jika ada file belum terformat).
* **Job 2 — Lint (`ubuntu-latest`):**
  * Jalankan `golangci/golangci-lint-action@v6` (atau versi terbaru yang mendukung Go 1.26).
* **Job 3 — Build & Dogfooding (`ubuntu-latest`):**
  * Build binary dan jalankan `./cloudguard scan ./Dockerfile --no-ai --fail-on LOW` (wajib lulus 0 temuan).
  * Jalankan `docker build -t cloudguard:ci .` dan uji jalankan container terhadap `testdata/secure` (exit 0) dan `testdata/vulnerable` (exit 1).

### 2.5. Demo PR Audit Workflow (`.github/workflows/pr-audit-demo.yml`)
* Contoh workflow nyata yang menggunakan `./` (local `action.yml`) saat ada Pull Request yang menyentuh file `Dockerfile`, `docker-compose*.yml`, atau `*.tf`.
* Menampilkan izin minimal (*least privilege*) pada `permissions:` (`contents: read`, `pull-requests: write`, `security-events: write`).

---

## 3. Analisis Worst-Case Scenario & Penanganannya

| No | Skenario Worst-Case | Dampak Jika Tidak Ditangani | Penanganan Wajib di Kode |
| :--- | :--- | :--- | :--- |
| 1 | **Versi Go di CI / Dockerfile tidak cocok dengan `go.mod` (`1.26.8`)** | Build CI langsung gagal di menit pertama. | Gunakan `go-version-file: go.mod` di semua workflow CI dan `golang:1.26-alpine` di builder stage `Dockerfile`. |
| 2 | **`cloudguard scan` mengembalikan exit code `1` sebelum upload SARIF / komentar PR** | GitHub Actions langsung berhenti; komentar PR dan alert *Code Scanning* tidak pernah muncul. | Simpan `SCAN_EXIT_CODE=$?` dengan `set +e`, jalankan step komentar PR & upload SARIF, baru lakukan `exit $SCAN_EXIT_CODE` di akhir. |
| 3 | **Spam komentar PR setiap kali developer melakukan `git push` baru** | Kolom diskusi PR penuh 10 komentar duplikat dari CloudGuard. | Gunakan marker HTML tersembunyi `<!-- cloudguard-pr-comment -->`; cari komentar lama milik bot dan lakukan `issues.updateComment`, bukan selalu `createComment`. |
| 4 | **PR berasal dari fork eksternal (`pull_request` read-only token)** | Step `comment-pr` atau `upload-sarif` gagal dengan `403 Resource not accessible by integration`. | Tangani error permission secara ramah (warning, bukan crash) atau dokumentasikan `permissions` minimal di workflow. |
| 5 | **Docker daemon belum menyala di laptop Windows lokal saat DoD** | Verifikasi `docker build` terblokir di lokal. | Cek ketersediaan `docker info` terlebih dahulu; jika Docker aktif, wajib jalankan `docker build` + `docker run`; jika mati, catat secara eksplisit di tabel DoD dan pastikan validasi sintaks Dockerfile lolos. |

---

## 4. Matriks Pengujian & Definition of Done (DoD)

### Checklist Definition of Done (DoD)
- [ ] Minor polish `stderr` untuk `--fix` + format mesin di `cmd/cloudguard/scan.go` selesai dan teruji di `cli_test.go`.
- [ ] `go vet ./...`, `gofmt -l .`, `go build -o bin/cloudguard.exe ./cmd/cloudguard`, dan `go test -v ./...` lulus 100%.
- [ ] **Dogfooding Check:** `./bin/cloudguard.exe scan ./Dockerfile --no-ai --fail-on LOW` menghasilkan **0 temuan**, **Health Score 100/100**, dan exit code `0`.
- [ ] (Jika Docker Engine aktif di lokal) `docker build -t cloudguard:local .` sukses (ukuran image < 25 MB) dan `docker run --rm -v "${PWD}/testdata:/work" cloudguard:local scan /work/vulnerable --no-ai` mendeteksi 18 temuan.
- [ ] Seluruh file YAML (`action.yml`, `.github/workflows/ci.yml`, `.github/workflows/pr-audit-demo.yml`) valid secara sintaks (verifikasi parse via YAML parser).
- [ ] Seluruh perubahan di-commit bersih dengan Conventional Commit:
  `ci(docker,actions): add distroless Dockerfile, reusable GitHub Action, and CI workflows`