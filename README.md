# AISG Security Dashboard

A local-first web dashboard for [AI Security Gate](https://github.com/sumitpurandare/ai-security-gate). It runs the existing Python scanner, stores scan history locally in SQLite, and presents findings with JSON and SARIF exports.

## Architecture

- **Backend:** FastAPI + SQLite. Calls the AISG Python package; it does not duplicate scanner rules.
- **Frontend:** React + TypeScript + Vite.
- **Storage:** Local SQLite database under `.aisg/dashboard.db`.
- **Execution:** Scans run on the machine hosting the backend. This is a local developer tool, not a hosted multi-tenant service.

## Requirements

- Python 3.10+
- Node.js 20+
- npm

## Quick start

### 1. Start the API

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

The backend installs AISG directly from its public GitHub repository. To use a local checkout during development:

```bash
pip install -e /path/to/ai-security-gate
```

### 2. Start the frontend

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open http://127.0.0.1:5173.

The frontend expects the API at http://127.0.0.1:8000. Set `VITE_API_URL` to override it.

## API

- `GET /api/health` — API and AISG availability
- `POST /api/scans` — scan a local file or directory
- `GET /api/scans` — recent scan history
- `GET /api/scans/{scan_id}` — scan details and findings
- `GET /api/scans/{scan_id}/report?format=json|sarif` — download report
- Dashboard includes severity summaries, rule distribution, scan trends, and per-rule RAG security coverage for the selected scan.
- `GET /api/policy` and `PUT /api/policy` — read/update local YAML policy

Interactive API docs: http://127.0.0.1:8000/docs

## Security notes

- The API scans paths on the backend host. Keep it bound to loopback unless you have deliberately secured the deployment.
- Do not expose this development API to the public internet.
- Treat scan paths and findings as potentially sensitive. The SQLite database and policy file remain local.
- AISG performs static checks; a clean scan is not proof that a repository is secure.
- The scanner is read-only and does not execute scanned project code.

## Development

Backend tests:

```bash
cd backend
pip install -r requirements-dev.txt
pytest
```

Frontend checks:

```bash
cd frontend
npm install
npm run build
```

## License

MIT. See [LICENSE](LICENSE).
