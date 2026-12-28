# Fase 6 (Final) — Spesifikasi Teknis: Automated Release v1.0.0 & Dokumentasi Portofolio

**Status:** Siap Eksekusi (Fase Final)  
**Target Modul:** `.goreleaser.yaml`, `.github/workflows/release.yml`, `LICENSE`, `CONTRIBUTING.md`, `README.md`, `cmd/cloudguard/cli_test.go` (validasi YAML rilis)  
**Prasyarat:** Fase 5 selesai (`commit 0ae79cd`), `docs/PRD.md`, `docs/PHASE_5_SPEC.md`

---

## 1. Tujuan Fase 6

Fase 6 membungkus seluruh kerja keras dari Fase 1 hingga Fase 5 menjadi **rilis *open-source* v1.0.0 siap pakai** lintas sistem operasi (Linux, macOS, Windows) sekaligus menghadirkan **`README.md` kelas industri** yang langsung memukau rekruter maupun *engineer* lain saat membuka repositori `github.com/rajendra912/cloudguard`.

---

## 2. Bedah Detail Setiap Komponen

### 2.1. Cross-Platform Release Config (`.goreleaser.yaml`)
* **Wajib GoReleaser v2:** Awali file dengan `version: 2` agar kompatibel dengan `goreleaser/goreleaser-action@v6`.
* **Build Matrix:**
  * `main: ./cmd/cloudguard`
  * `binary: cloudguard`
  * `env: [CGO_ENABLED=0]`
  * `flags: [-trimpath]`
  * `ldflags`: Wajib sama persis dengan variabel di `cmd/cloudguard/version.go`:
    `-s -w -X main.version={{.Version}} -X main.commit={{.ShortCommit}} -X main.buildDate={{.Date}}`
  * `goos`: `linux`, `darwin`, `windows`
  * `goarch`: `amd64`, `arm64`
* **Archives & Checksums:**
  * Format `tar.gz` untuk Linux & macOS, dan override `zip` untuk Windows.
  * Sertakan `README.md` dan `LICENSE` di dalam setiap arsip rilis.
  * Hasilkan `checksums.txt` (SHA256) secara otomatis.
* **Changelog Otomatis:** Kelompokkan commit berdasarkan *Conventional Commits* (`feat:` -> Features, `fix:` -> Bug Fixes, `ci:`/`docs:` -> lainnya).

### 2.2. Release Workflow (`.github/workflows/release.yml`)
* **Trigger:** `on: push: tags: ["v*"]`
* **Permissions Minimal:** `contents: write`
* **Step Wajib:**
  1. `actions/checkout@v4` dengan **`fetch-depth: 0`** (wajib agar GoReleaser bisa membaca riwayat Git untuk changelog).
  2. `actions/setup-go@v5` dengan **`go-version-file: go.mod`** (bukan versi hardcoded).
  3. Jalankan `CGO_ENABLED=1 go test -race ./...` sebelum merilis binary sebagai *safety gate* terakhir.
  4. Jalankan `goreleaser/goreleaser-action@v6` dengan `args: release --clean` dan `GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}`.

### 2.3. Open-Source Governance (`LICENSE` & `CONTRIBUTING.md`)
* **`LICENSE`:** MIT License (Copyright 2026 `rajendra912`).
* **`CONTRIBUTING.md`:** Panduan singkat dan jelas tentang:
  * Cara setup lingkungan lokal & menjalankan test (`go test -v ./...` / `go test -race ./...`).
  * Panduan langkah demi langkah menambah aturan statis baru di `internal/rules/` + menambah fixture di `testdata/`.
  * Konvensi *Conventional Commits* (`feat`, `fix`, `ci`, `docs`).

### 2.4. Dokumentasi Portofolio Kelas Industri (`README.md`)
Susun `README.md` untuk `github.com/rajendra912/cloudguard` dengan struktur yang rapi, jujur secara teknis, dan langsung bisa dipraktikkan dalam < 1 menit:
1. **Header & Badges:** CI Status (`ci.yml`), Go Version (`1.26+`), Latest Release, dan License (`MIT`).
2. **Ringkasan & Nilai Jual Utama:** Jelaskan arsitektur **Hybrid 2-Layer (Static AST Engine + BYOK Multi-LLM Orchestrator)**, privasi (*Double Secret Redaction*), *AST-Verified Auto-Fix*, dan ukuran container distroless yang akurat (**`< 25 MB` / ~23 MB**).
3. **Diagram Arsitektur (Mermaid):** Alur mulai dari Target IaC (`Dockerfile`, `docker-compose.yml`, `*.tf`) -> Layer 1 AST Parser & Parallel Worker Pool -> Layer 2 BYOK Orchestrator (`Gemini` / `OpenAI-Compat` / `Ollama` + Fallback Chain) -> Multi-Format Reporter (`Table`, `JSON`, `Markdown`, `SARIF`) & AST-Verified Auto-Fix.
4. **Demo Output Asli:** Tempelkan cuplikan output terminal **nyata** hasil menjalankan `./bin/cloudguard.exe scan ./testdata/vulnerable --no-ai` (bukan karangan).
5. **Panduan Instalasi & Quick Start:**
   * `go install github.com/rajendra912/cloudguard/cmd/cloudguard@latest`
   * Unduh binary dari GitHub Releases
   * Docker (`docker run --rm -v "$(pwd):/work" ...`)
   * GitHub Actions dalam 5 baris YAML (`uses: rajendra912/cloudguard@v1`).
6. **Panduan BYOK Multi-LLM (`.cloudguard.yaml`):**
   * Contoh konfigurasi Gemini Free Tier, OpenRouter/OpenAI/Groq, dan Ollama lokal (100% offline).
   * Sertakan tips menaikkan `ai.timeout_seconds: 90` untuk pengguna Ollama di CPU.
   * Dokumentasikan secara eksplisit aturan `# cloudguard:ignore`: pada `Dockerfile` wajib diletakkan **1 baris di atas instruksi**, sedangkan di Compose & Terraform mendukung inline maupun 1 baris di atas.
7. **Tabel Referensi 18 Aturan Bawaan:** Daftar lengkap `CG-DKR-001..006`, `CG-CMP-001..006`, dan `CG-TF-001..006` (Severity, Category, Deskripsi).
8. **Roadmap v1.1:** Cantumkan rencana pengembangan yang realistis, termasuk *single-pass multi-output* (`--sarif-out`, `--markdown-out`) di `action.yml` agar tidak mengulang panggilan AI saat `comment-pr` dan `upload-sarif` aktif bersamaan.

---

## 3. Analisis Worst-Case Scenario & Penanganannya

| No | Skenario Worst-Case | Dampak Jika Tidak Ditangani | Penanganan Wajib di Kode |
| :--- | :--- | :--- | :--- |
| 1 | **`.goreleaser.yaml` memakai sintaks v1 lama** | Workflow rilis `v1.0.0` langsung gagal di `goreleaser-action@v6`. | Awali `.goreleaser.yaml` dengan `version: 2` dan validasi sintaks YAML-nya di unit test. |
| 2 | **`release.yml` lupa `fetch-depth: 0` atau `contents: write`** | Changelog kosong atau upload GitHub Release gagal dengan `HTTP 403`. | Pasang `fetch-depth: 0` di `actions/checkout@v4` dan `permissions: { contents: write }`. |
| 3 | **Klaim ukuran Docker image di `README.md` meleset (`< 20 MB`)** | Mengurangi kredibilitas saat rekruter mencoba `docker images` dan melihat ~23 MB. | Cantumkan angka akurat `< 25 MB` (~23 MB distroless static image). |
| 4 | **User menaruh `# cloudguard:ignore` secara inline di `Dockerfile`** | Buildkit parser melempar syntax error. | Jelaskan secara eksplisit di `README.md` bahwa `Dockerfile` hanya mendukung komentar ignore 1 baris di atas instruksi. |
| 5 | **Placeholder `<USERNAME_GITHUB_KAMU>` tertinggal di `README.md`** | Link badge dan perintah `go install` menjadi rusak (404). | Gunakan `rajendra912/cloudguard` secara konsisten di seluruh badge, link, dan contoh perintah. |

---

## 4. Checklist Definition of Done (DoD)

- [ ] `.goreleaser.yaml` (v2) dan `.github/workflows/release.yml` dibuat dan tervalidasi sintaks YAML-nya di `cmd/cloudguard/cli_test.go`.
- [ ] `LICENSE` (MIT) dan `CONTRIBUTING.md` tersedia di root repositori.
- [ ] `README.md` lengkap, bebas placeholder kosong, memuat diagram Mermaid, output terminal asli, panduan BYOK, tabel 18 aturan, dan Roadmap v1.1.
- [ ] `go vet ./...`, `gofmt -l .`, `go build -o bin/cloudguard.exe ./cmd/cloudguard`, dan `go test -v ./...` lulus 100%.
- [ ] Seluruh perubahan di-commit bersih dengan Conventional Commit:
  `docs(release): add GoReleaser v2 config, MIT license, contributing guide, and production README`