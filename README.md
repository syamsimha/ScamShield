# ScamShield AI

> **Team Code:** `HWA26-BRAE`  
> **Enterprise-Grade Multilingual Phishing, Scam & Threat Detection Platform (R1–R5)**

---

## 1. Project Overview

**ScamShield AI** is a full-stack cybersecurity platform that inspects suspicious URLs and digital messages (SMS, WhatsApp, Telegram, email) using a **Defense-in-Depth, Multi-Engine Pipeline**. It combines external threat intelligence, local feed caches, custom scikit-learn ML models, and an **Evidence-Based Risk Scoring Engine (ERSE)** to produce auditable forensic verdicts (`MALICIOUS`, `SUSPICIOUS`, `NO_KNOWN_THREAT`, `UNVERIFIED`).

### Implemented Requirements (R1–R5)
- **R1 — Threat Detection & Intelligence:** Passive URL/message inspection, SSRF protection, rate limiting, SQL-backed TTL caching, disk-backed OpenPhish & URLhaus local feed caches, and multi-provider aggregation (VirusTotal, URLhaus, OpenPhish; optional Google Web Risk & PhishTank) with strict quorum rules.
- **R2 — Machine Learning Detection:** Two SHA-256-verified scikit-learn models (`url_lexical_char_hybrid_lr_v2.0` and `indian_multilingual_scam_tfidf_lr_v1.0`) with deterministic CPU inference, feature/n-gram explainability, and `/api/v1/health/ml` telemetry.
- **R3 — History, Analytics, Community & Telegram:** User-isolated scan history, SQL-aggregated analytics, hourly trending scam feed, community scam reporting & admin moderation, 5-question awareness quiz, and live Telegram Bot polling (`TelegramBotService` / `TelegramPollingScheduler`).
- **R4 — Production Auth & RBAC:** Supabase Auth (Email/Password, Password Recovery, Google OAuth, Facebook OAuth via PKCE), ES256/JWKS JWT verification, fail-closed `public.profiles` role/status checks (`USER`, `ADMIN`, `SUPER_ADMIN`), Admin Controls, and audit logging.
- **R5 — Multilingual & Accessible Web App:** Full English (`en`), Hindi (`hi`), and Telugu (`te`) UI translations, persistent language switcher, 4-step replayable onboarding modal, responsive mobile layout, and Web Speech API Text-to-Speech (`speechSynthesis` for `en-IN`, `hi-IN`, `te-IN`; voice input/STT is not implemented).
- **Browser Extension:** Manifest V3 Chrome extension (`extension/`) for quick URL inspection.

---

## 2. Architecture

ScamShield AI is built as a **Modular Monolith** with strict separation between the React client, FastAPI gateway, ML/Threat-Intel engines, and Supabase PostgreSQL:

```text
[ Frontend: React 18 + TypeScript + Vite + Tailwind + i18n + Web Speech TTS ]
        |  (Supabase Auth PKCE + Bearer ES256 JWT -> v1 REST API)
        v
[ Backend: FastAPI Gateway + ES256/JWKS Auth + RBAC + Rate Limiter + SSRF Guard ]
        |
        +-----------------------------------+-----------------------------------+
        v                                   v                                   v
[ Threat Intel Aggregator ]       [ R2 ML Inference Engine ]          [ R3 Community & Telegram ]
(VirusTotal, URLhaus, OpenPhish,  (URL Hybrid LR v2.0 +               (Trending Feed, Reports,
 local feed store, TTL cache)      Multilingual TF-IDF LR v1.0)        Quiz, Bot Polling/Webhook)
        |                                   |
        +-----------------+-----------------+
                          v
        [ Evidence-Based Risk Engine (ERSE) ]
        Verdicts: MALICIOUS | SUSPICIOUS | NO_KNOWN_THREAT | UNVERIFIED
                          |
                          v
        [ Supabase PostgreSQL + RLS Policies ]
        (profiles, scans, threat_findings, provider_reports, scam_reports, audit_events)
```

### Repository Structure

```text
ScamShield/
├── backend/
│   ├── app/
│   │   ├── api/v1/endpoints/   # scan_url, scan_message, auth, admin, history, analytics, community, telegram, health
│   │   ├── core/               # config, ES256/JWKS auth, RBAC dependencies, rate limiter, exceptions
│   │   ├── db/                 # asyncpg pool & ScanRepository SQL queries
│   │   ├── schemas/            # Pydantic v2 request/response contracts
│   │   └── services/           # ML artifact loader, threat_intel, unified_analysis, community, telegram_bot
│   ├── migrations/             # 001_phase10_supabase.sql .. 005_supabase_production_auth.sql
│   ├── scripts/                # provision_super_admin.py
│   └── tests/                  # pytest test suite
├── frontend/
│   └── src/
│       ├── api/                # REST client & bearer token session helpers
│       ├── components/         # layout, scanner, report, auth, onboarding, LanguageSwitcher
│       ├── context/            # AuthContext (Supabase session + backend /auth/me sync)
│       ├── i18n/               # en.ts, hi.ts, te.ts, I18nContext, i18nUtils
│       ├── utils/              # speech.ts (Web Speech TTS)
│       └── views/              # AuthView, OverviewView, HistoryView, AnalyticsView, CommunityView, AdminView, MyAccountView
├── ml/
│   ├── datasets/               # Segregated real/synthetic datasets
│   ├── models/artifacts/       # url_classifier_v2.json, message_classifier_v1.json, manifests
│   └── src/                    # Training & validation scripts
├── extension/                  # Manifest V3 Chrome extension + tests
└── docs/                       # Architecture, API spec, threat model
```

---

## 3. Environment Variables

Copy the `.env.example` templates before running locally. **Never commit `.env` files or secret keys.**

### Backend (`backend/.env` from `backend/.env.example`)

| Variable | Required | Purpose |
| :--- | :--- | :--- |
| `ENVIRONMENT` | Yes | `development`, `staging`, or `production` (`production`/`staging` enforce fail-closed DB profile checks) |
| `HOST`, `PORT`, `LOG_LEVEL` | Yes | Uvicorn bind host (`0.0.0.0`), port (`8000`), and logging level |
| `CORS_ORIGINS` | Yes | JSON list of allowed frontend origins (e.g. `["http://localhost:5173","http://127.0.0.1:5173"]`) |
| `SUPABASE_URL` | Yes | Supabase project URL (used for JWKS/issuer verification and Auth API) |
| `SUPABASE_ANON_KEY` | Yes | Supabase publishable/anon key |
| `SUPABASE_SERVICE_ROLE_KEY` | Yes | Backend-only Supabase secret/service-role key for admin provisioning |
| `SUPABASE_DB_URL` | Yes | Pooled PostgreSQL connection string (`DB_SSL_MODE=require`) |
| `ALLOW_UNAUTHENTICATED_DEMO` | Yes | Must be `false` in staging/production |
| `DEMO_AUTH_ENABLED` | No | Local test/demo toggle; keep `false` in production |
| `VIRUSTOTAL_API_KEY` | Optional | VirusTotal v3 API key |
| `URLHAUS_API_KEY` | Optional | abuse.ch URLhaus auth key |
| `OPENPHISH_ENABLED` | Optional | `true` to enable free OpenPhish feed cache (no key required) |
| `GOOGLE_WEB_RISK_ENABLED`, `GOOGLE_WEB_RISK_API_KEY` | Optional | Google Web Risk toggle and API key |
| `PHISHTANK_ENABLED`, `PHISHTANK_API_KEY` | Optional | PhishTank toggle and API key |
| `TELEGRAM_BOT_TOKEN` | Optional | Telegram Bot token for polling/replies |
| `TELEGRAM_WEBHOOK_SECRET` | Optional | Required `X-Telegram-Bot-Api-Secret-Token` if exposing `/api/v1/telegram/webhook` |
| `RATE_LIMIT_PER_MINUTE` | Yes | Per-client scan rate limit (default `30`) |

### Frontend (`frontend/.env` from `frontend/.env.example`)

| Variable | Required | Purpose |
| :--- | :--- | :--- |
| `VITE_API_BASE_URL` | Yes | Backend v1 API base URL (e.g. `http://localhost:8000/api/v1`) |
| `VITE_SUPABASE_URL` | Yes | Supabase project URL |
| `VITE_SUPABASE_ANON_KEY` | Yes | Browser-safe Supabase publishable/anon key |

---

## 4. Setup & Run Steps

### Prerequisites
- Python 3.11+ (tested on Python 3.13)
- Node.js 18+ / npm
- Git
- Supabase project with migrations `backend/migrations/001_*.sql` through `005_*.sql` applied

### 1. Backend Setup & Run
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env
# Populate backend/.env with your Supabase and provider values
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
- API Docs (when running): `http://127.0.0.1:8000/docs`
- Health endpoints: `GET /api/v1/health`, `GET /api/v1/health/ml`, `GET /api/v1/health/feeds`

### 2. Frontend Setup & Run
```powershell
cd frontend
npm install
copy .env.example .env
# Populate frontend/.env with VITE_API_BASE_URL, VITE_SUPABASE_URL, VITE_SUPABASE_ANON_KEY
npm run dev -- --host 127.0.0.1 --port 5173
```
- Web App: `http://127.0.0.1:5173/`

### 3. Browser Extension (Optional)
1. Open `chrome://extensions/` and enable **Developer mode**.
2. Click **Load unpacked** and select the `extension/` directory.

---

## 5. Test & Verification Commands

Run all automated suites from the repository root (and `frontend/`):

```powershell
# 1. Backend unit, ML, security, and RBAC test suite
python -m pytest backend/tests -q

# 2. Frontend unit tests (i18n, validation, sanitization, analytics, community)
cd frontend
npm test

# 3. Frontend TypeScript type-check
npm run type-check

# 4. Frontend ESLint
npm run lint

# 5. Frontend production build
npm run build

# 6. Browser extension tests (from repository root)
cd ..
node --test extension/tests/linkUtils.test.mjs
```

---

## 6. Security & Responsible Use
- **Passive Scanning & SSRF Defense:** Basic URL scanning never fetches untrusted target pages directly; SSRF guards block private/loopback/link-local CIDRs.
- **Zero Frontend Secrets:** Service-role keys, database URLs, and threat-intel API keys stay strictly on the backend.
- **Fail-Closed Auth & Webhooks:** Backend JWTs are verified via Supabase ES256/JWKS; `POST /api/v1/telegram/webhook` fails closed (`503`) unless `TELEGRAM_WEBHOOK_SECRET` is configured and matched via constant-time `hmac.compare_digest`.
- **ML Integrity:** Model artifacts are verified on load via SHA-256 checksums and protected with LF line endings in `.gitattributes`.
