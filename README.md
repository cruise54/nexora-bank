# NEXORA BANK

NEXORA BANK is a fictional USD banking simulator built with Flask and SQLite. It is a learning/demo project only, not a real bank or financial service.

## Features

- Register and sign in with a password hash
- Unique 10-digit NEXORA account numbers
- USD-only demo balances
- $1,000 fictional welcome credit for each new demo account
- Internal transfers between NEXORA accounts
- Atomic balance updates and transaction history
- CSRF protection for form submissions
- Responsive desktop and mobile interface

## Run locally

1. Install Python 3.10 or newer.
2. Create and activate a virtual environment.
3. Install dependencies: `pip install -r requirements.txt`
4. Set a strong random `SECRET_KEY` environment variable.
5. Start the app: `python app.py`
6. Visit `http://127.0.0.1:5000`

For production, run with Gunicorn:

```bash
gunicorn app:app --bind 0.0.0.0:$PORT
```

## Environment variables

- `SECRET_KEY`: required in production; use a long random secret.
- `DATABASE_PATH`: optional path for the SQLite database. Use persistent storage.
- `COOKIE_SECURE=1`: enable secure session cookies when served over HTTPS.

## Deployment notes

Use a host with persistent disk storage for SQLite, or replace SQLite with a managed database before deploying multiple app instances. Configure `SECRET_KEY` in the host's environment settings; never commit secrets or the local database.

## Important disclaimer

All balances are fictional test credits. Transfers only move simulated balances between users inside this application. The app has no real deposits, withdrawals, debit cards, payment processing, bank integrations, or monetary value. Do not collect real banking credentials or sensitive financial information.
