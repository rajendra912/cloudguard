# Fase 3.5 — Spesifikasi Teknis: Multi-LLM Orchestrator & BYOK (Gemini + OpenAI-Compatible / Ollama)

**Status:** Siap Eksekusi  
**Target Modul:** `internal/config/`, `internal/ai/openai_compat.go`, `internal/ai/orchestrator.go`, `internal/engine/`, `cmd/cloudguard/scan.go`  
**Prasyarat:** Fase 3 selesai (`commit fe79b68`), `docs/PRD.md`, `docs/PHASE_3_SPEC.md`

---

## 1. Tujuan Fase 3.5

Meng-upgrade Layer 2 dari *single-provider* (Gemini saja) menjadi **Multi-LLM Orchestrator (BYOK — Bring Your Own Key / Model)** yang *provider-agnostic*. Siapa pun yang mengunduh CloudGuard dari GitHub dapat langsung memakai:
1. **Gemini API** (Google AI Studio Free/Paid Tier).
2. **OpenAI-Compatible API** (OpenAI, OpenRouter, Groq, DeepSeek, Together, dll.) cukup lewat 1 adapter HTTP standar.
3. **Local LLM (Ollama / LM Studio / vLLM)** secara 100% *offline* dan privat tanpa API key.
4. **Fallback Chain Otomatis:** Jika provider utama kena *rate-limit* (`429`), *timeout*, atau *down*, Orchestrator otomatis beralih ke provider cadangan berikutnya tanpa menggagalkan pemindaian.

---

## 2. Bedah Detail Setiap Komponen

### 2.1. Pembaruan Konfigurasi BYOK (`internal/config/config.go`)
Tetap pertahankan **100% backward compatibility** dengan konfigurasi `.cloudguard.yaml` lama (`ai.model`, `ai.timeout_seconds`).

* Tambahkan struktur opsional pada `AIConfig`:
  ```yaml
  ai:
    model: "gemini-2.5-flash"        # Tetap didukung sebagai default jika providers kosong
    timeout_seconds: 30
    fallback_order: ["gemini"]       # Urutan prioritas provider
    providers:
      gemini:
        type: "gemini"               # Valid: "gemini" | "openai_compat"
        model: "gemini-2.5-flash"
        api_key_env: "GEMINI_API_KEY"
      # Contoh BYOK lain (bisa dikomentari di template `cloudguard init`):
      # openrouter:
      #   type: "openai_compat"
      #   base_url: "https://openrouter.ai/api/v1"
      #   model: "deepseek/deepseek-chat"
      #   api_key_env: "OPENROUTER_API_KEY"
      # ollama:
      #   type: "openai_compat"
      #   base_url: "http://localhost:11434/v1"
      #   model: "qwen2.5-coder:7b"
      #   api_key_env: ""            # Kosong = tanpa auth (lokal)
  ```
* **Validasi Config Ketat:**
  * `type` wajib `"gemini"` atau `"openai_compat"`.
  * Jika `type == "openai_compat"`, `base_url` wajib diisi dan memiliki skema valid (`http://` atau `https://`).
  * Setiap nama di `fallback_order` wajib terdaftar di map `providers`.
  * Jika `providers` kosong, secara internal sistem otomatis membangun 1 provider default `gemini` memakai `ai.model` dan `GEMINI_API_KEY`.

### 2.2. Adapter OpenAI-Compatible (`internal/ai/openai_compat.go`)
* Gunakan **`net/http` standar Go** (tanpa menambah dependency SDK berat baru) untuk memanggil `POST {base_url}/chat/completions`.
* **Header & Auth:**
  * Jika `api_key_env` tidak kosong dan env var tersedia, kirim `Authorization: Bearer <key>`.
  * Jika `api_key_env` kosong (misal Ollama lokal), kirim request tanpa header `Authorization`.
* **Structured Output & Prompting:**
  * Gunakan system prompt dan format input (nomor baris + larangan `[REDACTED_SECRET]` pada `patch.replacement`) yang konsisten dengan `GeminiAnalyzer`.
  * Kirim `"response_format": {"type": "json_object"}` agar model mengembalikan JSON murni, lalu parsing hasilnya dengan `ParseAnalysisResponse()` (yang sudah tahan terhadap *markdown code fence*).
* **Resilience:** Terapkan `context.WithTimeout` sesuai `config.AI.TimeoutSeconds` dan *exponential backoff retry* (maks 3x) untuk HTTP `429`/`5xx`/transient error, tanpa retry untuk `401`/`403`.

### 2.3. Multi-LLM Orchestrator (`internal/ai/orchestrator.go`)
* `Orchestrator` mengimplementasikan interface **`Analyzer`** yang sama (`Analyze(ctx, req) -> (*AnalysisResponse, error)`), sehingga `internal/engine/` tetap bersih dan tidak terikat detail tiap provider.
* **Alur Eksekusi Fallback Chain:**
  1. Iterasi daftar provider sesuai `fallback_order`.
  2. Jika sebuah provider membutuhkan `api_key_env` tetapi env var-nya kosong di mesin user, lewati provider tersebut secara halus dan lanjut ke provider berikutnya.
  3. Panggil `provider.Analyze(ctx, req)`. Jika sukses, langsung kembalikan responsnya (catatan: bisa menyertakan metadata nama provider yang berhasil).
  4. Jika gagal (setelah retry internal provider habis), catat error yang sudah disanitasi dan otomatis coba provider berikutnya di `fallback_order`.
  5. Jika **semua** provider gagal atau tidak ada yang memiliki API key, kembalikan error gabungan yang rapi agar `engine` melakukan *graceful fallback* ke Layer 1 statis.

### 2.4. CLI Flag Override (`cmd/cloudguard/scan.go`)
* Tambahkan flag opsional `--ai-provider <name>` pada `cloudguard scan` agar pengguna bisa memaksa pemakaian 1 provider tertentu dari `.cloudguard.yaml` (misal `--ai-provider ollama`) tanpa mengedit file config.

---

## 3. Analisis Worst-Case Scenario & Penanganannya

| No | Skenario Worst-Case | Dampak Jika Tidak Ditangani | Penanganan Wajib di Kode |
| :--- | :--- | :--- | :--- |
| 1 | **Model lokal (Ollama) menolak parameter `response_format` atau mengembalikan JSON di dalam ```` ```json ````** | Request gagal dengan HTTP 400 atau gagal *unmarshal* JSON. | Jika server mengembalikan 400 terkait `response_format`, lakukan 1x fallback request tanpa `response_format`, dan selalu parse output lewat `ParseAnalysisResponse()`. |
| 2 | **Kebocoran API key provider lain (OpenRouter/OpenAI/Groq) di log error** | `SanitizeError` sebelumnya hanya menyamarkan `GEMINI_API_KEY`. | Perbarui `SanitizeError` agar menerima daftar semua secret/API key aktif dari seluruh provider yang dikonfigurasi dan menyamarkan semuanya. |
| 3 | **Config lama (Fase 1–3) tanpa blok `providers`** | Breaking change pada unit test lama dan pengguna yang sudah memakai `.cloudguard.yaml` versi awal. | Jika `ai.providers` kosong, otomatis fallback membuat konfigurasi default `gemini` dari `ai.model`. |
| 4 | **Provider utama kena `429` saat scan 10 file paralel** | Scan langsung gagal tanpa mencoba provider cadangan. | Orchestrator otomatis melompat ke provider kedua di `fallback_order` untuk file tersebut, sambil tetap menghormati batas konkurensi AI (`DefaultAIConcurrency = 3`). |
| 5 | **User salah menulis `base_url` tanpa skema (`localhost:11434/v1`)** | Error HTTP cryptik saat runtime. | Validasi `url.Parse` di `internal/config` (wajib `http` atau `https` dan host tidak kosong). |
| 6 | **Flag `--ai-provider` diisi nama yang tidak ada di config** | Silent fallback yang membingungkan user. | Tolak sejak validasi CLI dengan `ExitCodeError (2)` dan tampilkan daftar provider yang tersedia. |

---

## 4. Matriks Pengujian & Definition of Done (DoD)

### Unit Tests Wajib
* `internal/config/config_test.go`: Uji config BYOK lengkap (`gemini` + `openai_compat` + `ollama`), uji *backward compatibility* config lama tanpa `providers`, dan uji validasi error (`type` invalid, `base_url` invalid, nama di `fallback_order` tidak ada di `providers`).
* `internal/ai/openai_compat_test.go`: Gunakan `net/http/httptest.NewServer` untuk menguji respons JSON valid, respons dibungkus markdown fence, mode tanpa API key (Ollama), retry `429`/`503`, tidak retry `401`, dan *secret sanitization* pada error.
* `internal/ai/orchestrator_test.go`: Uji skenario **Fallback Chain** (Provider 1 gagal -> otomatis sukses di Provider 2), uji skip provider yang API key-nya kosong, dan uji semua provider gagal -> mengembalikan error bersih untuk fallback Layer 1.
* `cmd/cloudguard/cli_test.go`: Uji flag `--ai-provider` valid dan invalid (`ExitCodeError = 2`).

### Checklist Definition of Done (DoD)
- [ ] `go vet ./...` dan `gofmt -l .` menghasilkan 0 warning / 0 file unformatted.
- [ ] `go build -o bin/cloudguard.exe ./cmd/cloudguard` sukses tanpa error.
- [ ] `go test -v ./...` lulus 100% di seluruh package (termasuk seluruh tes lama tanpa regresi).
- [ ] `./bin/cloudguard.exe init --force` menghasilkan template `.cloudguard.yaml` yang memuat dokumentasi BYOK (Gemini, OpenRouter/OpenAI, Ollama).
- [ ] `./bin/cloudguard.exe scan ./testdata/vulnerable` tanpa API key apa pun tetap fallback mulus ke Layer 1 (18 temuan, tidak crash).
- [ ] Seluruh perubahan di-commit bersih dengan Conventional Commit:
  `feat(ai): add BYOK multi-LLM orchestrator with OpenAI-compatible/Ollama adapter and fallback chain`