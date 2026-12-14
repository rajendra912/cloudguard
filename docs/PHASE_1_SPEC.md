# Fase 1 — Spesifikasi Teknis: Fondasi Repositori, Kontrak Data, & Kerangka CLI

**Status:** Finalisasi & Kunci Fondasi  
**Target Modul:** `go.mod`, `Makefile`, `.gitignore`, `internal/models/`, `internal/config/`, `internal/rules/catalog.go`, `cmd/cloudguard/`  
**Prasyarat:** Go `1.23.0+`, Git, `docs/PRD.md`

---

## 1. Tujuan Fase 1

Fase 1 bertujuan membangun **tulang punggung aplikasi yang kokoh dan tidak mudah retak** sebelum logika AST Parser (Fase 2) dan Gemini AI (Fase 3) masuk. Di akhir fase ini, seluruh kontrak data (`struct`), sistem konfigurasi, katalog aturan, dan antarmuka CLI sudah terkunci dengan validasi ketat serta bebas *placeholder* palsu.

---

## 2. Bedah Detail Setiap Komponen

### 2.1. Fondasi Repositori & Build System (`go.mod`, `Makefile`, `.gitignore`)
* **Module Path:** `github.com/rajendra912/cloudguard` dengan minimum `go 1.23.0`.
* **Dependencies Fase 1:**
  * `github.com/spf13/cobra` — manajemen subcommand, flag parsing, dan auto-generated help.
  * `gopkg.in/yaml.v3` — parsing konfigurasi YAML dengan dukungan `KnownFields(true)`.
* **`Makefile` Lintas OS (Windows & Linux/macOS):**
  * Deteksi OS otomatis untuk menambahkan ekstensi `.exe` di Windows (`bin/cloudguard.exe` vs `bin/cloudguard`).
  * Injeksi metadata rilis lewat `-ldflags` (`version`, `commit`, `buildDate`).
  * Target wajib: `build`, `test`, `test-race`, `lint`, `clean`.
* **`.gitignore`:** Wajib mengabaikan `bin/`, `*.exe`, `coverage.out`, `.env`, `.cloudguard.local.yaml`, dan `PROMPTS.md` / `PROMPT_PHASE_*.md` agar catatan internal AI tidak pernah ikut ter-*push* ke GitHub publik.

---

### 2.2. Kontrak Data Inti (`internal/models/`)
Kontrak data ini adalah "bahasa bersama" antara Parser, Rule Engine, AI Analyzer, Reporter, dan Fixer.

* **`Severity` (`internal/models/severity.go`):**
  * Konstanta: `CRITICAL` (rank 4), `HIGH` (rank 3), `MEDIUM` (rank 2), `LOW` (rank 1).
  * Nilai khusus untuk kebijakan CI/CD: `NONE` (hanya valid untuk `fail_on`, bukan untuk `Finding.Severity`).
  * Helper wajib: `Rank()`, `IsValid()`, `ParseSeverity(s string)` (case-insensitive & trim spasi), `Compare()`, `AtLeast()`.
* **`ScanSummary` (`internal/models/models.go`):**
  * **Revisi Penting JSON:** Gunakan `DurationMs int64` (`json:"duration_ms"`) agar output `--format json` terbaca manusiawi dalam milidetik (bukan nanosecond mentah dari `time.Duration`).
  * Field lengkap: `TotalFilesScanned`, `TotalFindings`, `BySeverity`, `HealthScore` (0–100), `TotalEstimatedSavingUSD`, `DurationMs`, `AIEnabled`.
* **Exit Codes (`internal/models/models.go`):**
  * `ExitCodeOK = 0` — Scan selesai, tidak ada temuan yang melanggar batas `fail_on` (atau `fail_on: NONE`).
  * `ExitCodeViolation = 1` — Scan selesai, ditemukan pelanggaran $\ge$ `fail_on`.
  * `ExitCodeError = 2` — Terjadi kesalahan konfigurasi, flag tidak valid, path tidak ditemukan, atau error runtime.

---

### 2.3. Config Loader (`internal/config/config.go`)
* **Urutan Prioritas Konfigurasi (Precedence):**
  1. CLI Flags (prioritas tertinggi, misal `--fail-on CRITICAL`).
  2. File eksplisit via `--config <path>` (wajib error jika file tidak ada).
  3. File default `.cloudguard.yaml` di direktori kerja (jika tidak ada, otomatis fallback ke `Default()`).
* **Strict Parsing:** Wajib mengaktifkan `decoder.KnownFields(true)` pada `yaml.v3` agar typo seperti `fail_onn: HIGH` langsung ditolak dengan pesan error yang jelas, bukan diam-diam diabaikan.
* **Skema Default:**
  ```yaml
  disabled_rules: []
  ignore_paths:
    - ".git"
    - "node_modules"
    - ".terraform"
    - "vendor"
  fail_on: "HIGH" # Valid: CRITICAL, HIGH, MEDIUM, LOW, NONE
  ai:
    model: "gemini-2.5-flash"
    timeout_seconds: 30
  ```

---

### 2.4. Katalog 18 Aturan (`internal/rules/catalog.go`)
* Menyimpan metadata seluruh 18 aturan (`CG-DKR-001..006`, `CG-CMP-001..006`, `CG-TF-001..006`): `ID`, `Title`, `Target` (`dockerfile` / `compose` / `terraform`), `Severity`, `Category` (`security` / `cost`), dan `Description`.
* **Immutability:** Fungsi `AllRules()` wajib mengembalikan *copy slice* baru agar pemanggil tidak bisa memutasi daftar aturan global secara tidak sengaja.

---

### 2.5. Kerangka CLI (`cmd/cloudguard/`)
4 Subcommand wajib:
1. **`cloudguard scan [path]`** (default path: `.`)
   * Flags: `--format` (`table|json|markdown|sarif`), `--fail-on` (`CRITICAL|HIGH|MEDIUM|LOW|NONE`), `--no-ai`, `--fix`, `--fix-yes`, `--config`, `--output`, `--concurrency`.
   * Validasi penuh terhadap semua flag, config, dan eksistensi target path.
   * **Anti-Placeholder Palsu:** Selama scan engine belum terpasang di Fase 1, `scan` wajib mengembalikan `ExitCodeError (2)` dengan pesan jujur bahwa engine pemindaian akan aktif di Fase 2 (bukan mengembalikan exit code `0` palsu).
2. **`cloudguard init`**
   * Membuat `.cloudguard.yaml` menggunakan flag OS `O_CREATE|O_EXCL|O_WRONLY` agar tidak menimpa file yang sudah ada secara tidak sengaja.
   * Dukung flag `--force` jika pengguna memang sengaja ingin menimpa.
3. **`cloudguard rules`**
   * Menampilkan 18 aturan dalam tabel rapi (`text/tabwriter`).
   * Mendukung filter opsional: `--target`, `--category`, `--severity`.
4. **`cloudguard version`**
   * Menampilkan `version`, `commit`, `buildDate`, dan versi Go runtime.

---

## 3. Analisis Worst-Case Scenario & Penanganannya

| No | Skenario Worst-Case | Dampak Jika Tidak Ditangani | Penanganan Wajib di Kode |
| :--- | :--- | :--- | :--- |
| 1 | **Typo di `.cloudguard.yaml`** (misal `failon: HIGH` atau `timeout_seconds: -5`) | User mengira CI-nya ketat, padahal diam-diam pakai setting default. | Aktifkan `KnownFields(true)` di YAML decoder + validasi eksplisit (`timeout_seconds > 0`, `fail_on` harus valid, `disabled_rules` harus eksis di katalog atau beri warning jelas). Kembalikan `ExitCodeError (2)`. |
| 2 | **Menjalankan `cloudguard init` di repo yang sudah punya `.cloudguard.yaml`** | Konfigurasi kustom milik tim tertimpa dan hilang permanen. | Buka file dengan `os.O_CREATE\|os.O_EXCL\|os.O_WRONLY`. Jika file sudah ada dan `--force` tidak aktif, gagalkan dengan pesan ramah + saran pakai `--force`. |
| 3 | **Input `--fail-on` huruf kecil atau spasi** (misal `--fail-on " high "`) | Error tidak perlu yang bikin frustrasi pengguna CLI. | Normalisasi di `ParseSeverity` / `ParseFailOn` dengan `strings.ToUpper(strings.TrimSpace(input))`. |
| 4 | **Flag `--concurrency 0` atau negatif (`-2`)** | Deadlock atau panic saat membuat worker pool di Fase 2. | Validasi sejak di CLI Fase 1: `--concurrency` wajib $\ge 1$ (default `runtime.NumCPU()`). |
| 5 | **Kombinasi flag bertentangan** (misal `--fix` dan `--fix-yes` dipakai bersamaan, atau `--format` tidak dikenal) | Perilaku ambigu saat eksekusi otomatis di CI. | Validasi enum `--format` ketat (`table`, `json`, `markdown`, `sarif`). Jika `--fix-yes` aktif, otomatis mengaktifkan perilaku fix tanpa prompt interaktif. |
| 6 | **Environment Windows tanpa `gcc` (CGO disabled)** | `go test -race ./...` gagal dieksekusi di lokal Windows dan memblokir workflow. | Pisahkan target `test` (`go test -v ./...`) dan `test-race` (`go test -race -v ./...`) di `Makefile`. Di Windows tanpa `gcc`, verifikasi lokal memakai `go test -v ./...` dan `-race` wajib aktif di CI Linux (Fase 5). |
| 7 | **Mutasi global pada katalog rules** | Unit test saling mengganggu jika ada kode yang mengubah slice hasil `AllRules()`. | Selalu kembalikan salinan slice (`slices.Clone`) dari `AllRules()`. |

---

## 4. Matriks Pengujian & Definition of Done (DoD)

### Unit Tests Wajib
* `internal/models/models_test.go`: Uji ranking `Severity`, parsing case-insensitive, validasi `NONE` untuk `fail_on`, JSON marshaling `DurationMs`, dan `HasFindingsAtLeast`.
* `internal/config/config_test.go`: Uji load YAML valid, fallback default saat file tidak ada, strict error saat `--config` tidak ada, error saat YAML rusak/typo field (`KnownFields`), validasi `fail_on: NONE`, dan validasi `timeout_seconds <= 0`.
* `internal/rules/catalog_test.go`: Uji jumlah tepat 18 rules, tidak ada ID duplikat, semua severity & category valid, dan uji immutability slice.
* `cmd/cloudguard/cli_test.go`: Uji `init` (baru, sudah ada tanpa `--force`, dan dengan `--force`), `rules` (semua & filter), `version`, dan `scan` (validasi flag invalid, `--concurrency <= 0`, `--fail-on NONE`, dan path tidak ada).

### Checklist Definition of Done (DoD)
- [ ] `PRD.md` dipindahkan ke `docs/PRD.md` dan `ScanSummary.DurationMs` + `fail_on: NONE` sudah sinkron.
- [ ] `PROMPTS.md` dan `PROMPT_PHASE_*.md` masuk ke `.gitignore`.
- [ ] `go vet ./...` dan `gofmt -l .` menghasilkan 0 warning / 0 file tidak rapi.
- [ ] `go build -o bin/cloudguard.exe ./cmd/cloudguard` (Windows) sukses tanpa error.
- [ ] `./bin/cloudguard.exe scan --help`, `rules`, dan `version` berjalan normal.
- [ ] `go test -v ./...` lulus 100% di semua package (dan `go test -race ./...` jika `gcc` sudah tersedia).
- [ ] Seluruh perubahan di-commit bersih dengan Conventional Commit:
  `feat(cli): initialize cobra commands, core models, rule catalog, and config loader`