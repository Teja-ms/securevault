# SecureVault

A credential manager with built-in security auditing (web + mobile).
Stores credentials encrypted, scores password strength / reuse / age,
checks passwords against known breaches (k-anonymity) and keeps an activity log.

## Structure
- `backend/`  FastAPI server (REST API) + PostgreSQL
- `web/`      Web client (HTML, CSS, JavaScript)
- `mobile/`   Android client (Android Studio, Kotlin)
- `docs/`     FRD, SDD, test report, progress report
- `backend/tests/`  Automated tests (run: `cd backend && pytest`)

## Run the backend locally
```bash
cd backend
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp ../.env.example .env         # then fill in the secrets
uvicorn app.main:app --reload
```
Open http://127.0.0.1:8000/health and http://127.0.0.1:8000/docs

## Run the web client locally
With the backend running, in a second terminal:
```bash
cd web
python -m http.server 5500
```
Open http://localhost:5500 (this origin is allowed in `.env.example`).
Before deploying, set `API_BASE` at the top of `web/index.html` to your Render API URL.

## Deploy
Push to GitHub, then create a Render Blueprint from the repo.
Follow `DEPLOY.md` (Render Blueprint, uses `render.yaml`).

## Status
See `docs/` for the FRD and SDD. Progress is tracked in the project Excel tracker.
