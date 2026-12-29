# AgentMaze Deployment Readiness Guide

## Target Free-Tier Portfolio Architecture

- **Frontend:** Vercel Hobby (`frontend/`, Vite static SPA via [frontend/vercel.json](../frontend/vercel.json))
- **Backend:** Render Free Web Service (`backend/`, FastAPI + Uvicorn via [render.yaml](../render.yaml))
- **Database:** SQLite (`data/agentmaze.db`), initialized on startup via `create_tables()` and safely populated once via `seed_demo_data_if_empty()` only when `scenarios` and `attack_events` are empty.

---

## Configuration & Environment Variables

### Backend (`backend/` on Render)
Copy `backend/.env.example` or configure in the Render service environment:
- `AGENTMAZE_DATABASE_PATH` (default: `data/agentmaze.db`) — Path to the SQLite database file. Parent directories are created automatically by `create_tables()`.
- `AGENTMAZE_CORS_ORIGINS` (default: `http://localhost:5173,http://127.0.0.1:5173`) — Comma-separated list of allowed frontend origins (for example, `https://your-app.vercel.app`). Trailing slashes are stripped automatically.

### Frontend (`frontend/` on Vercel)
Copy `frontend/.env.example` to `.env.production` or set in Vercel Project Settings -> Environment Variables:
- `VITE_API_BASE_URL` (default: `http://127.0.0.1:8000`) — Public Render backend URL baked into the Vite production bundle (for example, `https://agentmaze-api.onrender.com`).

---

## Render & Vercel Configuration

### Backend on Render (`render.yaml`)
- **Root Directory:** `backend`
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `uvicorn app.api:app --host 0.0.0.0 --port $PORT --workers 1`
- **Health Check Path:** `/health`

> Always run with `--workers 1` when backed by SQLite to avoid write-lock contention across worker processes.

### Frontend on Vercel (`frontend/vercel.json`)
- **Root Directory:** `frontend`
- **Framework Preset:** `Vite`
- **Build Command:** `npm run build`
- **Output Directory:** `dist`
- **SPA Rewrite:** All routes rewrite to `/index.html`.

---

## Local Production Build Verification

### Backend
```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.api:app --host 0.0.0.0 --port 8000 --workers 1
```

### Frontend
```powershell
cd frontend
npm ci
npm run build
npm run lint
```

---

## Persistence & Free-Tier Operational Limitations

- **Render Free Ephemeral Storage:** Render Free web services do not include persistent disks. Whenever the container sleeps (after ~15 minutes of inactivity), restarts, or redeploys, local SQLite changes reset and the startup hook (`seed_demo_data_if_empty()`) restores the baseline portfolio demo dataset safely without overwriting any non-empty database.
- **Cold-Start Wakeup:** Render Free services take ~30–50 seconds to wake from sleep. The React dashboard checks `/health` with automatic retries (`Waking Backend...`) and loads security data automatically once healthy.
- **Multi-Instance Limitations:** SQLite is an embedded, single-writer database. Do not scale horizontally across multiple instances against a local SQLite file.
- **Logging & Error Handling:** FastAPI logs HTTP requests and unhandled exceptions via Uvicorn without returning raw Python stack traces in HTTP 500 responses.
- **Network Access Control:** AgentMaze does not include user authentication middleware or rate limiting; treat public portfolio deployments as demonstration environments without sensitive data.
