# CloudGuard CLI — Product Requirements & Architecture Contract (`PRD.md`)

> **Instruksi untuk AI Agent (Antigravity):**
> File ini adalah *single source of truth* untuk proyek **CloudGuard CLI**. Kamu wajib mematuhi struktur direktori, kontrak struct Go, pilihan library, dan standar pengujian di dokumen ini di setiap fase pengerjaan. Jangan membuat kode *mock/placeholder* yang dibiarkan kosong di jalur produksi.

---

## 1. Ringkasan Proyek

**CloudGuard** adalah *open-source CLI tool* kelas produksi berbasis **Go (Golang)** untuk mengaudit file *Infrastructure as Code* (IaC) terhadap celah keamanan (*security*) dan pemborosan biaya (*cost*).

### Arsitektur Hybrid 2-Layer
1. **Layer 1 — Deterministic Static Engine (Lokal, Offline, Instan):**
   Memindai file menggunakan **AST Parser** (bukan Regex) terhadap 18 aturan baku keamanan dan biaya. Menghasilkan temuan akurat hingga nomor baris.
2. **Layer 2 — AI Context & Auto-Fix Engine (Gemini API):**
   Menerima kode yang sudah disamarkan (*secret-redacted*) bersama temuan Layer 1, lalu menggunakan **Structured Output (JSON Schema)** untuk memberikan analisis risiko kontekstual, estimasi penghematan biaya bulanan (USD), serta *patch* perbaikan kode yang valid secara sintaks.

### Target File Audit
1. **Dockerfile** (`Dockerfile`, `*.Dockerfile`)
2. **Docker Compose** (`docker-compose.yml`, `docker-compose.yaml`, `compose.yml`, `compose.yaml`)
3. **Terraform** (`*.tf`)

---

## 2. Struktur Repositori (Wajib Dipatuhi)

```text
cloudguard/
├── cmd/
│   └── cloudguard/
│       └── main.go           # Entry point & Cobra CLI commands
├── internal/
│   ├── models/               # Kontrak struct inti (Finding, Patch, ScanResult, Severity)
│   ├── config/               # Loader .cloudguard.yaml & default config
│   ├── parser/               # AST parser: Terraform (HCL), Dockerfile (Buildkit), Compose (yaml.Node)
│   ├── rules/                # Registry & 18 static rules (CG-DKR, CG-CMP, CG-TF)
│   ├── ai/                   # Gemini SDK client, secret redactor, prompt builder, MockAnalyzer
│   ├── engine/               # Parallel worker pool (errgroup) orchestrating Layer 1 + Layer 2
│   ├── reporter/             # Formatters: Table (Terminal), JSON, Markdown, SARIF v2.1.0
│   └── fixer/                # Unified diff viewer, interactive prompt, & safe atomic patcher
├── testdata/
│   ├── vulnerable/           # File IaC sengaja rentan/boros (Dockerfile, docker-compose.yml, main.tf)
│   └── secure/               # File IaC aman (harus menghasilkan 0 temuan)
├── .github/
│   └── workflows/
│       ├── ci.yml            # Unit test (-race) & linter
│       ├── pr-audit-demo.yml # Demo PR audit & SARIF upload
│       └── release.yml       # GoReleaser otomatis saat tag v*
├── action.yml                # Reusable GitHub Action
├── Dockerfile                # Multi-stage distroless build (< 20 MB)
├── .goreleaser.yaml          # Cross-platform binary release config
├── docs/
│   ├── PRD.md                # Dokumen arsitektur utama ini
│   └── PHASE_1_SPEC.md       # Spesifikasi teknis & worst-case Fase 1
├── Makefile                  # Shortcut build, test, test-race, lint, clean
└── README.md                 # Dokumentasi portofolio kelas industri
```

---

## 3. Stack & Library Go Resmi

* **Go Version:** `1.23+`
* **CLI Framework:** `github.com/spf13/cobra`
* **YAML & AST:** `gopkg.in/yaml.v3`
* **Terraform HCL Parser:** `github.com/hashicorp/hcl/v2/hclsyntax`
* **Dockerfile AST Parser:** `github.com/moby/buildkit/frontend/dockerfile/parser`
* **Concurrency:** `golang.org/x/sync/errgroup`
* **Gemini AI SDK:** `google.golang.org/genai`

---

## 4. Kontrak Data Inti (`internal/models`)

Semua modul wajib menggunakan struktur data berikut agar integrasi antar-fase tidak pernah pecah:

```go
package models

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityNone     Severity = "NONE" // Khusus kebijakan fail_on (tidak valid untuk Finding.Severity)
)

type Category string

const (
	CategorySecurity Category = "security"
	CategoryCost     Category = "cost"
)

type Source string

const (
	SourceStatic Source = "static"
	SourceAI     Source = "ai"
)

type Patch struct {
	StartLine   int    `json:"start_line"`
	EndLine     int    `json:"end_line"`
	Original    string `json:"original"`
	Replacement string `json:"replacement"`
}

type Finding struct {
	RuleID                    string   `json:"rule_id"`
	Title                     string   `json:"title"`
	Severity                  Severity `json:"severity"`
	Category                  Category `json:"category"`
	FilePath                  string   `json:"file_path"`
	StartLine                 int      `json:"start_line"`
	EndLine                   int      `json:"end_line"`
	CodeSnippet               string   `json:"code_snippet"`
	Message                   string   `json:"message"`
	Remediation               string   `json:"remediation"`
	EstimatedMonthlySavingUSD float64  `json:"estimated_monthly_saving_usd,omitempty"`
	Source                    Source   `json:"source"`
	Patch                     *Patch   `json:"patch,omitempty"`
}

type ScanSummary struct {
	TotalFilesScanned       int            `json:"total_files_scanned"`
	TotalFindings           int            `json:"total_findings"`
	BySeverity              map[string]int `json:"by_severity"`
	HealthScore             int            `json:"health_score"` // 0 - 100
	TotalEstimatedSavingUSD float64        `json:"total_estimated_saving_usd"`
	DurationMs              int64          `json:"duration_ms"`
	AIEnabled               bool           `json:"ai_enabled"`
}

type ScanResult struct {
	Findings []Finding   `json:"findings"`
	Summary  ScanSummary `json:"summary"`
}
```

---

## 5. Daftar 18 Aturan Statis (Layer 1)

### Dockerfile (`CG-DKR`)
| Rule ID | Severity | Category | Kondisi Deteksi |
| :--- | :--- | :--- | :--- |
| `CG-DKR-001` | `MEDIUM` | `security` | Base image menggunakan tag `:latest` atau tanpa tag eksplisit. |
| `CG-DKR-002` | `HIGH` | `security` | Tidak ada instruksi `USER` non-root di stage akhir. |
| `CG-DKR-003` | `CRITICAL` | `security` | Hardcoded secret/password/token pada instruksi `ENV` atau `ARG`. |
| `CG-DKR-004` | `LOW` | `security` | Menggunakan `ADD` untuk file lokal (seharusnya `COPY`). |
| `CG-DKR-005` | `MEDIUM` | `cost` | `apt-get install` tanpa pembersihan cache (`rm -rf /var/lib/apt/lists/*`). |
| `CG-DKR-006` | `LOW` | `security` | Tidak ada instruksi `HEALTHCHECK` pada stage akhir. |

### Docker Compose (`CG-CMP`)
| Rule ID | Severity | Category | Kondisi Deteksi |
| :--- | :--- | :--- | :--- |
| `CG-CMP-001` | `CRITICAL` | `security` | Service menjalankan container dengan `privileged: true`. |
| `CG-CMP-002` | `CRITICAL` | `security` | Port database (`5432`, `3306`, `27017`, `6379`) terekspos ke `0.0.0.0` atau tanpa bind `127.0.0.1`. |
| `CG-CMP-003` | `HIGH` | `security` | Password/secret mentah di `environment` (bukan referensi `${VAR}`). |
| `CG-CMP-004` | `MEDIUM` | `cost` | Tidak ada batas memori (`mem_limit` / `deploy.resources.limits.memory`). |
| `CG-CMP-005` | `CRITICAL` | `security` | Volume me-mount `/var/run/docker.sock`. |
| `CG-CMP-006` | `MEDIUM` | `security` | Image menggunakan tag `:latest` atau tanpa tag eksplisit. |

### Terraform (`CG-TF`)
| Rule ID | Severity | Category | Kondisi Deteksi |
| :--- | :--- | :--- | :--- |
| `CG-TF-001` | `CRITICAL` | `security` | Security Group / Firewall membuka `0.0.0.0/0` pada port sensitif (`22`, `3389`, `5432`, `3306`). |
| `CG-TF-002` | `CRITICAL` | `security` | S3 Bucket / GCS Bucket dikonfigurasi publik (`public-read` / `allUsers`). |
| `CG-TF-003` | `HIGH` | `security` | Database atau storage volume tidak mengaktifkan enkripsi (`encrypted = false` / `storage_encrypted = false`). |
| `CG-TF-004` | `MEDIUM` | `cost` | Instance type terlalu besar (`xlarge`, `2xlarge`, `16`, `32`) pada resource bertag/bernama `dev` atau `staging`. |
| `CG-TF-005` | `LOW` | `cost` | Volume EBS menggunakan tipe lama `gp2` (seharusnya `gp3`) atau ukuran > 500GB tanpa alasan. |
| `CG-TF-006` | `CRITICAL` | `security` | Hardcoded credentials (`access_key`, `secret_key`, `password`) di dalam blok resource/provider. |

---

## 6. Standar Engineering & Aturan Wajib Agent

1. **Zero Data Race:** Semua kode paralel wajib lulus `go test -race ./...`.
2. **Privasi Ketat:** Sebelum mengirim kode ke Gemini API, wajib menyamarkan nilai secret menjadi `[REDACTED_SECRET]`.
3. **Inline Ignore:** Parser wajib menghormati komentar `# cloudguard:ignore CG-XXX` pada baris yang sama atau tepat 1 baris di atas baris kode.
4. **Exit Codes:** `0` (`ExitCodeOK` — sukses/aman, atau `fail_on: NONE`), `1` (`ExitCodeViolation` — ditemukan pelanggaran >= `--fail-on`), `2` (`ExitCodeError` — error runtime/config/flag).
5. **Conventional Commits:** Setiap akhir fase wajib di-commit dengan format `feat(scope): deskripsi`.