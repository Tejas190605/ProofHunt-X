# ProofHunt X — Sanitized Public Portfolio Edition

> [!IMPORTANT]
> **Sanitized Derivative Notice:** This repository is a **sanitized public portfolio edition** derived from a private website-quality and responsible-disclosure workspace. All real target lists, operational CSVs, vulnerability findings, evidence captures, contact records, and local databases have been excluded.

## Server-Side Safety Controls (`PUBLIC_DEMO_MODE=true`)
- External live website scanning, contact-discovery campaigns, and outreach/disclosure dispatch endpoints (`/api/v1/audits`, `/api/v1/targets`, `/api/v1/contacts`, `/api/v1/outreach`, `/api/v1/submissions`, etc.) are **enforced disabled server-side** (HTTP `403`) in public portfolio mode.
- Read-only dashboard, laboratory fixture workflows, and health endpoints (`/`, `/docs`, `/api/v1/health`) remain testable without exposing private operational data.

## Architecture
- **Backend:** FastAPI + SQLAlchemy/SQLite (`backend/app/main.py`)
- **Frontend:** React + Vite + Tailwind CSS (`frontend/`)

## Local Verification
```bash
cd backend
python -m compileall app -q
uvicorn app.main:app --reload
```
```bash
cd frontend
npm ci && npm run build
```
