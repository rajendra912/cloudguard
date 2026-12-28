# Fase 4 — Spesifikasi Teknis: Multi-Format Reporter, SARIF v2.1.0, & Interactive Auto-Fix

**Status:** Siap Eksekusi  
**Target Modul:** `internal/models/`, `internal/engine/`, `internal/reporter/`, `internal/fixer/`, `cmd/cloudguard/scan.go`  
**Prasyarat:** Fase 3.5 selesai (`commit 0f68d25`), `docs/PRD.md`, `docs/PHASE_3_5_SPEC.md`

---

## 1. Tujuan Fase 4

Fase 4 mengubah hasil mentah pemindaian Layer 1 + Layer 2 menjadi **pengalaman pengguna kelas produksi** baik untuk manusia di terminal maupun untuk integrasi sistem/CI:
1. **4 Format Reporter (`internal/reporter/`):** Terminal berwarna (`table`), `json`, `markdown` (siap tempel ke Pull Request GitHub), dan `sarif` (standar SARIF v2.1.0 untuk *GitHub Code Scanning*), lengkap dengan dukungan `--output <filepath>`.
2. **Interactive & Safe Auto-Fix (`internal/fixer/`):** Pratinjau *unified diff* berwarna, konfirmasi interaktif (`--fix`) atau otomatis (`--fix-yes`), validasi *in-memory AST re-parse*, dan penulisan file atomik yang aman di Windows maupun Linux.
3. **Penyempurnaan Kontrak & CLI:** Menambahkan `AIProviders` opsional di `ScanSummary` serta menolak kombinasi flag `--no-ai` + `--ai-provider` dengan `ExitCodeError (2)`.

---

## 2. Bedah Detail Setiap Komponen

### 2.1. Pembaruan Minor Model & CLI (`internal/models/`, `internal/engine/`, `cmd/cloudguard/scan.go`)
* **`ScanSummary.AIProviders`:** Tambahkan field `AIProviders []string` dengan tag `json:"ai_providers,omitempty"` pada `models.ScanSummary` (100% *backward compatible*). Engine mengisi daftar unik (terurut) nama provider yang berhasil melayani analisis Layer 2 (mis. `["gemini"]` atau `["ollama"]`).
* **Validasi Flag Ketat:** Tolak kombinasi `--no-ai` bersama `--ai-provider` dengan `ExitCodeError (2)` dan pesan yang jelas (konsisten dengan penolakan `--no-ai --fix`).

---

### 2.2. Multi-Format Reporter (`internal/reporter/`)
Definisikan interface seragam:
```go
type Reporter interface {
    Write(w io.Writer, result *models.ScanResult) error
}
```
Buat factory `New(format string, opts Options) (Reporter, error)` yang mendukung 4 format:

1. **Terminal Table (`table.go`):**
   * **Deteksi Warna & TTY:** Gunakan warna ANSI (`CRITICAL` merah tebal, `HIGH` merah/oranye, `MEDIUM` kuning, `LOW` biru, skor hijau/kuning/merah) **hanya jika** output adalah terminal interaktif (TTY) DAN environment variable `NO_COLOR` tidak diset DAN output bukan file (`--output`).
   * **Konten:** Daftar temuan terkelompok rapi (File, Baris, RuleID, Severity, Source `[static|ai]`, Pesan, cuplikan kode, Saran Perbaikan, dan estimasi hemat biaya jika `> 0`), ditutup dengan kotak ringkasan **Health Score (0–100)**, total temuan per severity, status AI (`ai=true (gemini)` / `ai=false`), durasi (`DurationMs`), serta total estimasi penghematan biaya bulanan (`USD/month`).
2. **JSON (`json.go`):**
   * Marshal `models.ScanResult` menggunakan `json.Encoder` dengan indentasi 2 spasi (`SetIndent("", "  ")`) dan `SetEscapeHTML(false)` agar karakter seperti `>` atau `&` di cuplikan kode tetap terbaca bersih.
3. **Markdown (`markdown.go`):**
   * Dirancang khusus agar tampil profesional saat ditempel sebagai komentar Pull Request GitHub.
   * Menyertakan: header ringkasan (badge/tabel Health Score, jumlah temuan per severity, total estimasi penghematan USD), lalu blok lipat `<details><summary>...</summary>...</details>` per file yang berisi tabel temuan, cuplikan kode dalam code-block, dan saran perbaikan.
4. **SARIF v2.1.0 (`sarif.go`):**
   * Mengikuti skema resmi `https://json.schemastore.org/sarif-2.1.0.json` (`version: "2.1.0"`).
   * **`runs[0].tool.driver.rules`:** Wajib mendaftarkan **setiap `RuleID` unik** yang muncul di `result.Findings` (termasuk rule dinamis Layer 2 seperti `CG-AI-001`), bukan hanya 18 aturan statis dari `rules.AllRules()`.
   * **Pemetaan Level SARIF:** `CRITICAL` & `HIGH` $\rightarrow$ `"error"`, `MEDIUM` $\rightarrow$ `"warning"`, `LOW` $\rightarrow$ `"note"`.
   * **Normalisasi URI:** `artifactLocation.uri` wajib memakai path relatif berslash `/` tanpa awalan `./` dan tanpa backslash Windows `\`. Pastikan `region.startLine >= 1` dan `endLine >= startLine`.
5. **Output ke File (`--output <filepath>`):**
   * Jika `--output` diisi, tulis hasil reporter ke file tersebut (buat parent directory jika belum ada, atau kembalikan `ExitCodeError (2)` jika gagal menulis) tanpa kode warna ANSI.

---

### 2.3. Interactive & Safe Auto-Fix (`internal/fixer/`)
Dipicu saat flag `--fix` atau `--fix-yes` aktif dan terdapat temuan yang memiliki `Finding.Patch != nil`.

1. **Pengelompokan & Deteksi Konflik per File:**
   * Kelompokkan seluruh temuan ber-`Patch` berdasarkan `FilePath`.
   * **Deteksi *Overlapping Patches*:** Jika dalam satu file ada 2 patch dengan rentang baris saling bertabrakan (`StartLine..EndLine` tumpang tindih), pilih patch dengan *severity* lebih tinggi (atau yang pertama) dan lewati patch yang bertabrakan sambil mencatat peringatan.
   * **Urutan Penerapan (Bottom-Up):** Terapkan patch dari **bawah ke atas (`StartLine` descending)** agar perubahan jumlah baris pada satu patch tidak menggeser nomor baris patch lainnya di atasnya.
2. **Unified Diff & Konfirmasi Interaktif:**
   * Tampilkan pratinjau *unified diff* untuk setiap patch (`-` merah untuk baris lama, `+` hijau untuk baris baru, dengan warna menghormati `NO_COLOR`/TTY).
   * Mode `--fix`: minta input user per patch: `[y] terapkan / [n] lewati / [a] terapkan semua / [q] batal`. Gunakan `io.Reader` yang bisa di-inject agar mudah diuji di unit test.
   * Mode `--fix-yes`: langsung setujui seluruh patch tanpa prompt.
3. **In-Memory AST Re-Parse Validation (Wajib):**
   * Sebelum menulis perubahan ke disk, terapkan seluruh patch yang disetujui untuk file tersebut secara *in-memory*, lalu jalankan ulang AST parser Fase 2 (`ParseDockerfile` / `ParseCompose` / `ParseTerraform`).
   * Jika hasil patch menyebabkan **syntax error**, **batalkan seluruh perubahan untuk file tersebut** (atau isolasi patch yang merusak), jangan pernah menimpa file asli, dan cetak peringatan jelas.
4. **Windows-Safe Atomic File Write:**
   * Tulis konten baru yang sudah tervalidasi AST ke file sementara di direktori yang sama (`os.CreateTemp(dir, ".cloudguard-fix-*")`).
   * Pertahankan file permission asli (`os.Stat` -> `Chmod`).
   * **Wajib panggil `tmpFile.Close()` sebelum `os.Rename(tmpPath, targetPath)`** (krusial di Windows karena Windows menolak rename file yang handle-nya masih terbuka).

---

## 3. Analisis Worst-Case Scenario & Penanganannya

| No | Skenario Worst-Case | Dampak Jika Tidak Ditangani | Penanganan Wajib di Kode |
| :--- | :--- | :--- | :--- |
| 1 | **Kode warna ANSI masuk ke file `--output report.txt` atau pipe CI** | File laporan penuh karakter rusak seperti `\x1b[31m`. | Nonaktifkan warna ANSI secara otomatis jika output bukan TTY, atau `--output` aktif, atau env `NO_COLOR` diset. |
| 2 | **AI menghasilkan 2 patch pada baris yang sama/tumpang tindih** | Isi file terkorupsi karena baris yang sudah diganti ditimpa lagi. | Deteksi *overlapping line ranges* sebelum penerapan; lewati patch yang bertabrakan dengan peringatan. |
| 3 | **Multi-patch diterapkan dari atas ke bawah** | Patch ke-2 meleset ke baris yang salah jika Patch ke-1 menambah/mengurangi baris. | Selalu urutkan dan terapkan patch per file dari **`StartLine` terbesar ke terkecil (descending)**. |
| 4 | **Patch AI merusak indentasi YAML atau kurung kurawal HCL** | File infrastruktur produksi pengguna langsung rusak tidak bisa di-deploy. | Wajib jalankan *in-memory AST re-parse* memakai `internal/parser/` sebelum menulis ke disk; batalkan jika gagal parse. |
| 5 | **`os.Rename` gagal di Windows saat atomic write** | Windows melempar `Access is denied` jika file sementara masih terbuka. | Pastikan `tmpFile.Sync()` lalu `tmpFile.Close()` sebelum `os.Rename`, dan bersihkan file temp via `defer os.Remove` jika gagal. |
| 6 | **SARIF ditolak GitHub Code Scanning karena rule dinamis `CG-AI-001` tidak terdaftar** | Workflow upload SARIF gagal di Fase 5. | Kumpulkan semua `RuleID` unik dari `result.Findings` dan daftarkan semuanya di `runs[0].tool.driver.rules`. |
| 7 | **Menjalankan `--fix` di lingkungan non-interaktif (CI) tanpa `--fix-yes`** | Program *hang* menunggu input `stdin` selamanya. | Jika `stdin` mengembalikan `io.EOF`, perlakukan sebagai `[q] batal` secara aman tanpa *infinite loop*. |

---

## 4. Matriks Pengujian & Definition of Done (DoD)

### Unit Tests Wajib
* `internal/reporter/reporter_test.go`:
  * Uji keempat format (`table`, `json`, `markdown`, `sarif`) pada `ScanResult` yang memuat temuan static + AI + `EstimatedMonthlySavingUSD` + `AIProviders`.
  * Uji `NO_COLOR` / non-TTY pada `table` (pastikan nol karakter `\x1b[`).
  * Uji validasi struktur JSON SARIF v2.1.0 (versi `2.1.0`, semua `RuleID` termasuk `CG-AI-*` terdaftar di `driver.rules`, URI berslash `/` tanpa `./`, dan pemetaan level `error`/`warning`/`note`).
* `internal/fixer/fixer_test.go`:
  * Uji di `t.TempDir()` untuk: penerapan multi-patch *bottom-up* yang valid, penolakan *overlapping patches*, penolakan patch yang merusak sintaks (uji *in-memory AST re-parse* pada Dockerfile/Compose/Terraform), mode interaktif (`y`, `n`, `a`, `q`, dan `EOF`), serta mode `--fix-yes`.
* `cmd/cloudguard/cli_test.go`:
  * Uji `--format` (keempat format), `--output <tmpfile>`, penolakan `--no-ai --ai-provider`, serta verifikasi exit code (`0`, `1`, `2`).

### Checklist Definition of Done (DoD)
- [ ] `go vet ./...` dan `gofmt -l .` menghasilkan 0 warning / 0 file unformatted.
- [ ] `go build -o bin/cloudguard.exe ./cmd/cloudguard` sukses tanpa error.
- [ ] `go test -v ./...` lulus 100% di seluruh package (termasuk `internal/reporter` dan `internal/fixer`).
- [ ] Uji manual keempat format (`--format table`, `json`, `markdown`, `sarif`) pada `./testdata/vulnerable --no-ai` berjalan mulus dan `--output` berhasil menulis file valid.
- [ ] Verifikasi exit code di terminal: `1` untuk `./testdata/vulnerable --no-ai --fail-on HIGH`, `0` untuk `./testdata/secure --no-ai`, dan `2` untuk `--no-ai --ai-provider gemini`.
- [ ] Seluruh perubahan di-commit bersih dengan Conventional Commit:
  `feat(reporter,fixer): add multi-format reporters, SARIF v2.1.0, and AST-verified auto-fix`