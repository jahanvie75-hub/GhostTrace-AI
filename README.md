ect/node_modules/vite/dist/node/cli.js:852:3)
    at async applyMiddlewares (file:///C:/Users/HP/Downloads/ghosttrace-project/node_modules/vite/dist/node/chunks/node.js:26096:84)
    at async _createServer (file:///C:/Users/HP/Downloads/ghosttrace-project/node_modules/vite/dist/node/chunks/node.js:26008:3)
    at async CAC.<anonymous> (file:///C:/Users/HP/Downloads/ghosttrace-project/node_modules/vite/dist/node/cli.js:962:18) {
  plugin: 'vite:command-lock',
  hook: 'configureServer'# GhostTrace AI – The Invisible Attack Connection Detector
"See the connections others miss."

```
ghosttrace-project/
├─ frontend/index.html        Complete UI (single file; Cytoscape.js from CDN). Works standalone.
├─ backend/
│  ├─ app/main.py             FastAPI routes, PDF + JSON report export, serves ../frontend at /
│  ├─ app/engine.py           Rules + Isolation Forest scoring, correlation, NetworkX chain, narrative
│  ├─ app/parsing.py          CSV / JSON / TXT parsing and normalization (Pandas)
│  ├─ app/sample.py           Simulated NexaTech Solutions scenario
│  ├─ app/schemas.py          Pydantic models
│  ├─ app/db.py               Optional PostgreSQL persistence (SQLAlchemy)
│  ├─ sql/schema.sql          9 tables: users … investigation_reports
│  ├─ tests/test_engine.py
│  ├─ requirements.txt, Dockerfile
├─ docker-compose.yml         API + PostgreSQL
└─ .env.example
```

## Run
```
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload        # UI at http://localhost:8000, API docs at /docs
pytest                               # 3 tests
```
With PostgreSQL: `docker compose up --build` (or set DATABASE_URL). Without it, data stays in memory.

## Honest status
- The backend is complete and tested. The UI in `frontend/index.html` still runs its own browser-side copy of the analysis and does **not yet call** the API; use `/docs` or curl to exercise the backend.
- The UI is plain HTML/JS, not React + TypeScript + Tailwind + Recharts. Rewriting it in that stack is a separate step.
- All sample data is fictional and simulated. Findings are inferences, never confirmed attacks.
