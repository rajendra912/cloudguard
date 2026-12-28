# Fase 3 — Spesifikasi Teknis: Layer 2 (Gemini AI Engine, Secret Redaction, & Structured Output)

**Status:** Siap Eksekusi  
**Target Modul:** `internal/ai/`, `internal/engine/`, `cmd/cloudguard/scan.go`, `internal/config/` (jika perlu tambah opsi AI concurrency)  
**Prasyarat:** Fase 2 selesai (`commit e9b538f`), `docs/PRD.md`, `docs/PHASE_2_SPEC.md`

---

## 1. Tujuan Fase 3

Fase 3 menambahkan **otak kontekstual (Layer 2)** menggunakan **Gemini API** (`google.golang.org/genai`) di atas hasil Layer 1. Layer 2 bertugas:
1. **Memperkaya temuan Layer 1:** Menjelaskan risiko nyata dan dampak bisnis tiap temuan, serta menghitung `EstimatedMonthlySavingUSD` untuk temuan kategori `cost`.
2. **Menemukan masalah lintas-blok (*contextual findings*):** Menangkap celah arsitektur atau pemborosan yang tidak bisa dideteksi aturan statis sederhana.
3. **Menghasilkan `Patch` perbaikan kode yang aman:** Memberikan `StartLine`, `EndLine`, `Original`, dan `Replacement` dalam format **Structured Output (JSON Schema ketat)** yang divalidasi sebelum ditawarkan ke pengguna.

---

## 2. Bedah Detail Setiap Komponen

### 2.1. Abstraksi Interface & Mock (`internal/ai/analyzer.go`, `internal/ai/mock.go`)
* Definisikan interface `Analyzer`:
  ```go
  type AnalysisRequest struct {
      FilePath        string
      TargetType      string // "dockerfile" | "compose" | "terraform"
      RedactedContent string
      StaticFindings  []models.Finding // CodeSnippet sudah di-redact
  }

  type AnalysisResponse struct {
      Enrichments    []FindingEnrichment // Mengisi penjelasan bisnis, saving USD, dan Patch untuk temuan Layer 1
      ExtraFindings  []models.Finding    // Temuan kontekstual baru (Source: models.SourceAI)
  }

  type Analyzer interface {
      Analyze(ctx context.Context, req AnalysisRequest) (*AnalysisResponse, error)
  }
  ```
* Sediakan `MockAnalyzer` yang deterministik untuk seluruh unit test offline (termasuk simulasi skenario sukses, rate-limit `429`, timeout, dan invalid JSON).

---

### 2.2. Double Secret Redaction (`internal/ai/redactor.go`)
Sebelum data apa pun dikirim ke Gemini API, `Redactor` wajib menyamarkan kredensial sensitif di **dua tempat sekaligus**:
1. **Isi file mentah (`RawContent`)** -> `RedactedContent`.
2. **Setiap `Finding.CodeSnippet`** dari Layer 1 (terutama temuan `CG-DKR-003`, `CG-CMP-003`, `CG-TF-006`).

* **Pola yang Wajib Disamarkan menjadi `[REDACTED_SECRET]`:**
  * Nilai literal pada key sensitif (`PASSWORD`, `PASSWD`, `SECRET`, `TOKEN`, `API_KEY`, `ACCESS_KEY`, `SECRET_KEY`, `PRIVATE_KEY`, `DB_PASSWORD`, dll.) dalam format `KEY=val`, `KEY: "val"`, `key = "val"`, maupun `ENV KEY val`.
  * Pola token umum: AWS Access Key (`AKIA[0-9A-Z]{16}`), GitHub token (`ghp_...`), Private Key block (`-----BEGIN ... PRIVATE KEY-----`), dan Bearer/JWT token.
* **Aturan Penting untuk Patch AI:**
  * Instruksikan secara eksplisit di *system prompt* Gemini bahwa `[REDACTED_SECRET]` adalah placeholder keamanan.
  * AI **DILARANG** menghasilkan `Patch.Replacement` yang berisi literal `[REDACTED_SECRET]`. Untuk temuan secret, `Patch.Replacement` harus menggantinya dengan referensi variabel lingkungan/secret manager yang benar (misalnya `${DB_PASSWORD}`, `var.db_password`, atau menghapus `ENV` hardcoded).

---

### 2.3. Gemini Client & Structured Output (`internal/ai/gemini.go`)
* Gunakan SDK resmi `google.golang.org/genai`.
* Baca API key dari environment variable `GEMINI_API_KEY`.
* **Model default:** `config.AI.Model` (`gemini-2.5-flash`).
* **Structured Output (JSON Schema Ketat):**
  * Gunakan `ResponseMIMEType: "application/json"` dan `ResponseSchema` (`*genai.Schema`) agar Gemini **wajib** mengembalikan JSON sesuai struktur `AnalysisResponse` (bukan Markdown atau teks bebas).
  * Sertakan nomor baris (`1: ...`, `2: ...`) pada `RedactedContent` yang dikirim ke prompt agar Gemini dapat menentukan `StartLine` dan `EndLine` dengan akurat.
* **Timeout & Retry Resilience:**
  * Terapkan `context.WithTimeout` per file sesuai `config.AI.TimeoutSeconds` (default 30 detik).
  * Terapkan *exponential backoff retry* (maksimal 3 percobaan, mis. 1s -> 2s -> 4s + jitter) khusus untuk error sementara: HTTP `429` (Rate Limit), `503` (Service Unavailable), atau *transient network error*. Jangan retry error fatal seperti `401`/`403` (API Key salah).

---

### 2.4. Validasi Patch Sebelum Diterima (`internal/ai/validator.go`)
Karena LLM terkadang meleset 1–2 baris atau merusak sintaks:
* Setiap `Patch` yang dikembalikan Gemini wajib melewati validasi dasar sebelum dimasukkan ke `Finding.Patch`:
  1. `StartLine >= 1` dan `EndLine >= StartLine` serta tidak melebihi jumlah baris file.
  2. `Replacement` tidak boleh mengandung string literal `[REDACTED_SECRET]`.
  3. `Original` (jika diisi) cocok dengan isi baris asli (setelah normalisasi whitespace/redaction).
* Jika sebuah `Patch` gagal validasi, **buang `Patch`-nya saja (`Patch = nil`)** tanpa membuang penjelasan teks/remediation-nya, dan catat warning internal.

---

### 2.5. Integrasi Engine & Rate-Limited AI Concurrency (`internal/engine/`)
* **Pemisahan Concurrency:** Layer 1 tetap berjalan paralel penuh sesuai `--concurrency` (`runtime.NumCPU()`). Namun panggilan Layer 2 AI **wajib dibatasi** dengan semaphore/worker limit terpisah (maksimal **3 concurrent request** ke Gemini API) agar tidak langsung terkena *rate limit* `HTTP 429`.
* **Alur Eksekusi Engine:**
  1. Jika `--no-ai` aktif -> lewati Layer 2, set `Summary.AIEnabled = false`.
  2. Jika `--no-ai` tidak aktif, cek `GEMINI_API_KEY`:
     * Jika kosong -> lakukan **graceful fallback** ke hasil Layer 1, set `Summary.AIEnabled = false`, dan tambahkan `ScanWarning` ramah (*"GEMINI_API_KEY not set; falling back to Layer 1 static analysis"*).
     * Jika ada -> jalankan `Analyzer.Analyze()` per file. Jika satu file gagal setelah retry, lakukan fallback ke hasil Layer 1 untuk file tersebut + catat `ScanWarning` (jangan gagalkan seluruh scan).
  3. Gabungkan enrichment Layer 2 ke `Finding` Layer 1 (perbarui `Message`/`Remediation`, isi `EstimatedMonthlySavingUSD`, pasang `Patch` yang valid) serta tambahkan `ExtraFindings` (dengan `Source: models.SourceAI`, dan pastikan menghormati `# cloudguard:ignore`).
  4. Hitung ulang `Summary.TotalEstimatedSavingUSD`, `Summary.BySeverity`, `Summary.HealthScore`, dan urutkan ulang `Findings` secara deterministik.

---

## 3. Analisis Worst-Case Scenario & Penanganannya

| No | Skenario Worst-Case | Dampak Jika Tidak Ditangani | Penanganan Wajib di Kode |
| :--- | :--- | :--- | :--- |
| 1 | **Kebocoran secret lewat `Finding.CodeSnippet`** | Raw file sudah di-redact, tapi secret asli tetap terkirim ke Gemini lewat field `CodeSnippet` di prompt. | Jalankan `Redactor.Redact()` pada **kedua** input: `RawContent` dan seluruh `Finding.CodeSnippet` sebelum membangun prompt. |
| 2 | **AI menghasilkan `Patch` berisi `[REDACTED_SECRET]`** | Saat user menjalankan `--fix`, konfigurasi rusak karena diisi string literal `[REDACTED_SECRET]`. | Tolak/buang `Patch` yang mengandung `[REDACTED_SECRET]` di `internal/ai/validator.go`, dan larang secara eksplisit di system prompt. |
| 3 | **16 Goroutine menembak Gemini API serentak** | Langsung kena `HTTP 429 Too Many Requests` di free tier maupun paid tier. | Batasi konkurensi Layer 2 terpisah (maks 3 concurrent calls) + *exponential backoff retry* dengan jitter. |
| 4 | **`GEMINI_API_KEY` tidak di-set atau kuota habis** | Aplikasi *crash* (exit code 2) di CI padahal Layer 1 bisa bekerja offline. | *Graceful fallback* ke hasil Layer 1, set `AIEnabled = false`, dan tampilkan peringatan jelas di `stderr`/warnings. |
| 5 | **Gemini mengembalikan JSON terpotong atau `StartLine` di luar batas file** | Panic `index out of range` atau error unmarshal yang membatalkan seluruh hasil scan. | Validasi unmarshal + bounds checking pada `StartLine`/`EndLine` sebelum menerima `Patch` atau `ExtraFindings`. |
| 6 | **API Key bocor di log error** | `GEMINI_API_KEY` tercetak di log CI saat terjadi error HTTP. | Jangan pernah mencetak nilai `GEMINI_API_KEY` atau header auth pada pesan error/warning. |

---

## 4. Matriks Pengujian & Definition of Done (DoD)

### Unit Tests Wajib
* `internal/ai/redactor_test.go`: Uji penyamaran password/token/API key di Dockerfile, Docker Compose, Terraform, serta `Finding.CodeSnippet`.
* `internal/ai/validator_test.go`: Uji penerimaan patch valid, penolakan patch dengan `[REDACTED_SECRET]`, dan penolakan patch dengan nomor baris di luar batas.
* `internal/ai/gemini_test.go`: Uji `MockAnalyzer`, mekanisme retry untuk error sementara (`429`/`503`), tidak retry untuk error fatal (`401`), dan `context.WithTimeout`.
* `internal/engine/engine_test.go`: Uji integrasi Layer 1 + `MockAnalyzer` (enrichment, `EstimatedMonthlySavingUSD`, `ExtraFindings`), uji *graceful fallback* saat `Analyzer` error atau `GEMINI_API_KEY` kosong, dan uji batas konkurensi AI.

### Checklist Definition of Done (DoD)
- [ ] `go vet ./...` dan `gofmt -l .` menghasilkan 0 warning / 0 file unformatted.
- [ ] `go build -o bin/cloudguard.exe ./cmd/cloudguard` sukses tanpa error.
- [ ] `go test -v ./...` lulus 100% di seluruh package (termasuk `internal/ai`).
- [ ] `./bin/cloudguard.exe scan ./testdata/vulnerable` **tanpa** `GEMINI_API_KEY` tidak crash, melakukan *graceful fallback* ke Layer 1 (tetap mendeteksi 18 pelanggaran), dan menampilkan peringatan ramah.
- [ ] (Jika `GEMINI_API_KEY` tersedia di environment lokal) Uji scan nyata terhadap 1 file di `testdata/vulnerable/` dan verifikasi output enrichment/saving USD ter-parse tanpa error.
- [ ] Seluruh perubahan di-commit bersih dengan Conventional Commit:
  `feat(ai): integrate Gemini structured output analyzer with secret redaction and fallback`