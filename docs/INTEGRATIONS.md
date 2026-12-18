# External Integrations (Threat Intelligence, AI Providers & Sandbox)

All external integrations are **optional and disabled by default** until configured in `.env`.

## 1. Threat Intelligence (`backend/integrations/threat_intel.py`)

| Provider | Env Variable | Auth / Limits | Notes |
|----------|--------------|---------------|-------|
| VirusTotal v3 | `VIRUSTOTAL_API_KEY` | Header `x-apikey`, 4 req/min budget | File hashes, IPs, domains |
| MalwareBazaar | `MALWAREBAZAAR_API_KEY` | Header `Auth-Key`, 15 req/min | Hash lookups |
| URLhaus | `URLHAUS_AUTH_KEY` | Header `Auth-Key`, 15 req/min | URL and host lookups |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | Header `Key`, 15 req/min | IP reputation |
| MITRE ATT&CK | Built-in offline subset | No key required | Technique reference enrichment |

- Results are cached in `threat_intel_records` for `TI_CACHE_TTL_SECONDS` with `retrieved_at` and `provenance_url`.
- Unconfigured providers explicitly return `status: "unconfigured"`.

## 2. Remote Sandbox (`backend/integrations/sandbox.py`)

- Supports **CAPE** and **Cuckoo** REST APIs via `SANDBOX_ENABLED=true`, `SANDBOX_PROVIDER`, `SANDBOX_BASE_URL`, `SANDBOX_API_TOKEN`.
- Requires `RETAIN_UPLOADED_SAMPLES=true` so raw quarantined sample bytes are available for explicit analyst submission.
- Normalizes process trees, file modifications, registry modifications, and network activity into `sandbox_submissions` and `extracted_indicators`.
- Returns `unavailable` when unconfigured; **never** executes samples on the application host.

## 3. AI Security Assistant Providers (`backend/services/chat_service.py`)

- Requires `AI_PROVIDER_ALLOW_EXTERNAL=true` plus `OPENAI_API_KEY` or `ANTHROPIC_API_KEY` before sending sanitized scan context externally.
- Defaults to `local_evidence_kb` / `local_kb` with zero external data egress.
