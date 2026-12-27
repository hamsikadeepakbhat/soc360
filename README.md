# SOC360

## Run in VS Code (Python 3.10+, Node 18+), two terminals
Terminal 1:
    cd backend
    python -m venv .venv
    .venv\Scripts\activate          (Mac/Linux: source .venv/bin/activate)
    pip install -r requirements.txt
    copy ..\.env.example .env       (Mac/Linux: cp ../.env.example .env)
    uvicorn main:app
Terminal 2:
    cd frontend
    npm install
    npm run dev
Open http://localhost:5173

## Demo logins (from .env, used when the database is first created)
manager@soc360.local / Manager@123
arjun@soc360.local, divya@soc360.local, kiran@soc360.local / Analyst@123
Delete backend/soc360.db to reset the data.

## Architecture
React + Tailwind + Recharts -> REST (/api) -> FastAPI -> SQLite (SQLAlchemy).
Analysts are users with the analyst role. Managers see everything, delete, change settings and simulate events; analysts see their own alerts.
Priority: severity points (80/60/40/20), +15 for an attack indicator. Overdue: not acknowledged or not resolved within the limits in Settings.
Health score formula is shown on its page.

## Origin of the work
A. Existing: rows in data/repo_sample.csv come from github.com/Marina64-64/SOC-Alert-Dashboard (no license file found; credit the author and ask permission).
B. Modified: its threat labels are mapped to severities (malicious: Critical/High, suspicious: Medium/Low, chosen at random for the demo).
C. New: everything else. Received/acknowledged/resolved times and analyst assignments are SIMULATED.

## Microsoft GUIDE model
The Kaggle notebook could not be read, so none of its code is used. train_guide.py is our own XGBoost baseline.
    python train_guide.py sample_GUIDE_Train.csv sample_GUIDE_Test.csv
It prints accuracy, precision, recall, F1 and a confusion matrix, and adds 100 predicted incidents (unassigned) with confidence and main factors.
Accuracy: share correct. Precision: how often a predicted class is right. Recall: how many real cases are found.
F1: balance of precision and recall. Confusion matrix: which classes get mistaken for which.
Run it once, on a fresh database if you re-run. No accuracy is claimed until you run it on the real data.
