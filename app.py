import os
import re
import secrets
import base64
import sqlite3
from io import BytesIO
from contextlib import contextmanager
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from functools import wraps

from flask import Flask, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATABASE = os.environ.get("DATABASE_PATH", os.path.join(BASE_DIR, "nexora.sqlite3"))

# These three named simulator profiles display an illustrative KYC-style status.
SIMULATOR_VERIFIED_EMAILS = frozenset({
    "oyinlolaayomide234@gmail.com",
    "ranbrown429@hotmail.com",
    "richardbr109@outlook.com",
})

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", "dev-only-change-this-secret"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    MAX_CONTENT_LENGTH=1200 * 1024,
    SEND_FILE_MAX_AGE_DEFAULT=86400,
)


def connect_db():
    db = sqlite3.connect(DATABASE, timeout=15)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA busy_timeout = 15000")
    return db


@contextmanager
def db_session():
    db = connect_db()
    try:
        with db:
            yield db
    finally:
        db.close()


def init_db():
    os.makedirs(os.path.dirname(DATABASE) or ".", exist_ok=True)
    with db_session() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                phone_number TEXT,
                country TEXT,
                date_of_birth TEXT,
                address_line TEXT,
                city TEXT,
                state_region TEXT,
                postal_code TEXT,
                profile_image TEXT,
                occupation TEXT,
                company TEXT,
                website TEXT,
                bio TEXT,
                password_hash TEXT NOT NULL,
                account_number TEXT NOT NULL UNIQUE,
                balance_cents INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS transactions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER,
                receiver_id INTEGER,
                amount_cents INTEGER NOT NULL CHECK(amount_cents > 0),
                reference TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL,
                account_type TEXT NOT NULL DEFAULT 'current',
                created_at TEXT NOT NULL,
                FOREIGN KEY(sender_id) REFERENCES users(id),
                FOREIGN KEY(receiver_id) REFERENCES users(id)
            );
            CREATE INDEX IF NOT EXISTS idx_tx_sender ON transactions(sender_id, id DESC);
            CREATE INDEX IF NOT EXISTS idx_tx_receiver ON transactions(receiver_id, id DESC);
            CREATE INDEX IF NOT EXISTS idx_tx_sender_created ON transactions(sender_id, created_at);
            CREATE INDEX IF NOT EXISTS idx_tx_receiver_created ON transactions(receiver_id, created_at);
            CREATE TABLE IF NOT EXISTS login_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                user_agent TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_login_events_user ON login_events(user_id, id DESC);
        """)
        notification_columns = {row["name"] for row in db.execute("PRAGMA table_info(notifications)").fetchall()}
        if "transaction_id" not in notification_columns:
            db.execute("ALTER TABLE notifications ADD COLUMN transaction_id INTEGER")
        db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_notification_transaction_user
                      ON notifications(user_id, transaction_id) WHERE transaction_id IS NOT NULL""")
        transaction_columns = {row["name"] for row in db.execute("PRAGMA table_info(transactions)").fetchall()}
        if "account_type" not in transaction_columns:
            db.execute("ALTER TABLE transactions ADD COLUMN account_type TEXT NOT NULL DEFAULT 'current'")
        user_columns = {row["name"] for row in db.execute("PRAGMA table_info(users)").fetchall()}
        if "is_admin" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0")
        if "phone_number" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN phone_number TEXT")
        if "country" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN country TEXT")
        if "transaction_pin_hash" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN transaction_pin_hash TEXT")
        for column in ("date_of_birth", "address_line", "city", "state_region", "postal_code",
                       "profile_image", "occupation", "company", "website", "bio"):
            if column not in user_columns:
                db.execute(f"ALTER TABLE users ADD COLUMN {column} TEXT")
        db.execute("""
            CREATE TABLE IF NOT EXISTS virtual_cards (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL UNIQUE,
                card_number TEXT NOT NULL UNIQUE,
                expiry_month TEXT NOT NULL,
                expiry_year TEXT NOT NULL,
                cvv TEXT NOT NULL,
                spending_limit_cents INTEGER NOT NULL DEFAULT 500000,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS savings_accounts (
                user_id INTEGER PRIMARY KEY,
                balance_cents INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS system_balance_seeds (
                seed_key TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                balance_cents INTEGER NOT NULL,
                applied_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)
        # Grant administrator access only to the two explicitly approved email addresses.
        admin_emails = ("oyinlolaayomide234@gmail.com", "ranbrown429@hotmail.com")
        db.execute("UPDATE users SET is_admin=1 WHERE lower(email) IN (?,?)", admin_emails)
        # Apply this simulator's one-time admin demo balance only to the named account.
        admin = db.execute(
            "SELECT id FROM users WHERE email = ? COLLATE NOCASE",
            ("oyinlolaayomide234@gmail.com",),
        ).fetchone()
        if admin and not db.execute(
            "SELECT 1 FROM system_balance_seeds WHERE seed_key = ?",
            ("nexora-admin-demo-balance-2026-12",),
        ).fetchone():
            demo_balance_cents = 357086000
            db.execute(
                "UPDATE users SET balance_cents = ? WHERE id = ?",
                (demo_balance_cents, admin["id"]),
            )
            db.execute(
                "INSERT INTO system_balance_seeds(seed_key,user_id,balance_cents,applied_at) VALUES(?,?,?,?)",
                ("nexora-admin-demo-balance-2026-12", admin["id"], demo_balance_cents, utc_now()),
            )
        # One-time opening savings balance for the same account; never reset on restart.
        savings_seed_key = "nexora-admin-savings-opening-2026-12"
        if admin and not db.execute(
            "SELECT 1 FROM system_balance_seeds WHERE seed_key = ?", (savings_seed_key,)
        ).fetchone():
            savings_balance_cents = 154676050
            db.execute(
                "INSERT OR IGNORE INTO savings_accounts(user_id, balance_cents) VALUES(?, 0)",
                (admin["id"],),
            )
            db.execute(
                "UPDATE savings_accounts SET balance_cents = balance_cents + ? WHERE user_id = ?",
                (savings_balance_cents, admin["id"]),
            )
            db.execute(
                "INSERT INTO system_balance_seeds(seed_key,user_id,balance_cents,applied_at) VALUES(?,?,?,?)",
                (savings_seed_key, admin["id"], savings_balance_cents, utc_now()),
            )

        # One-time opening balances requested for the additional NEXORA account.
        additional_admin = db.execute(
            "SELECT id FROM users WHERE email = ? COLLATE NOCASE",
            ("Ranbrown429@hotmail.com",),
        ).fetchone()
        additional_seed_key = "nexora-ranbrown-opening-balances-2026-12"
        if additional_admin and not db.execute(
            "SELECT 1 FROM system_balance_seeds WHERE seed_key = ?", (additional_seed_key,)
        ).fetchone():
            current_opening_cents = 25879965
            savings_opening_cents = 876683000
            db.execute(
                "UPDATE users SET balance_cents = balance_cents + ? WHERE id = ?",
                (current_opening_cents, additional_admin["id"]),
            )
            db.execute(
                "INSERT OR IGNORE INTO savings_accounts(user_id, balance_cents) VALUES(?, 0)",
                (additional_admin["id"],),
            )
            db.execute(
                "UPDATE savings_accounts SET balance_cents = balance_cents + ? WHERE user_id = ?",
                (savings_opening_cents, additional_admin["id"]),
            )
            db.execute(
                "INSERT INTO system_balance_seeds(seed_key,user_id,balance_cents,applied_at) VALUES(?,?,?,?)",
                (additional_seed_key, additional_admin["id"], current_opening_cents + savings_opening_cents, utc_now()),
            )

        # One-time sample transaction history for the additional demo account.
        # These rows are display-only history and deliberately do not change balances.
        additional_history_key = "nexora-ranbrown-demo-transactions-2026-12"
        if additional_admin and not db.execute(
            "SELECT 1 FROM system_balance_seeds WHERE seed_key = ?", (additional_history_key,)
        ).fetchone():
            additional_history = [
                ("2026-12-02T09:15:00+00:00", "Incoming transfer from Jordan Ellis", "current", "in", 12500000),
                ("2026-12-03T14:42:00+00:00", "Online payment to Northstar Electronics", "current", "out", 2850000),
                ("2026-12-05T11:20:00+00:00", "Incoming wire from Meridian Consulting LLC", "current", "in", 45000000),
                ("2026-12-06T16:05:00+00:00", "Electricity bill payment - City Utilities", "current", "out", 187500),
                ("2026-12-08T10:30:00+00:00", "Transfer in from personal current account - Savings", "savings", "in", 2500000),
                ("2026-12-09T13:10:00+00:00", "Transfer out to personal current account - Savings", "savings", "out", 650000),
                ("2026-12-11T08:55:00+00:00", "Client payment received - Harper Design Studio", "current", "in", 18750000),
                ("2026-12-12T17:25:00+00:00", "Card payment - Greenway Market", "current", "out", 425000),
                ("2026-12-14T12:40:00+00:00", "Incoming wire from Redwood Capital Partners", "current", "in", 32000000),
                ("2026-12-15T15:18:00+00:00", "Scheduled payment to Westlake Property Management", "current", "out", 1250000),
                ("2026-12-17T09:05:00+00:00", "Transfer in from personal current account - Reserve", "savings", "in", 5000000),
                ("2026-12-18T18:32:00+00:00", "Transfer out to personal current account - Reserve", "savings", "out", 875000),
                ("2026-12-20T10:12:00+00:00", "Incoming ACH transfer from Summit Services Inc.", "current", "in", 27500000),
                ("2026-12-22T13:48:00+00:00", "Online payment to Metro Mobile Services", "current", "out", 325000),
                ("2026-12-24T09:35:00+00:00", "Incoming transfer from Alex Morgan", "current", "in", 15000000),
                ("2026-12-26T16:22:00+00:00", "Card payment - Lakeside Hotel", "current", "out", 975000),
            ]
            for created_at, description, account_type, direction, amount_cents in additional_history:
                sender_id = additional_admin["id"] if direction == "out" else None
                receiver_id = additional_admin["id"] if direction == "in" else None
                db.execute(
                    "INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,account_type,created_at) VALUES(?,?,?,?,?,?,?)",
                    (sender_id, receiver_id, amount_cents, "NX" + secrets.token_hex(7).upper(), description, account_type, created_at),
                )
            db.execute(
                "INSERT INTO system_balance_seeds(seed_key,user_id,balance_cents,applied_at) VALUES(?,?,0,?)",
                (additional_history_key, additional_admin["id"], utc_now()),
            )

        # One-time rename of already-created sample transactions for this account.
        additional_rename_key = "nexora-ranbrown-transaction-labels-2026-12"
        if additional_admin and not db.execute(
            "SELECT 1 FROM system_balance_seeds WHERE seed_key = ?", (additional_rename_key,)
        ).fetchone():
            label_updates = {
                "Incoming transfer - Personal funds received": "Incoming transfer from Jordan Ellis",
                "Outgoing transfer - Personal payment": "Online payment to Northstar Electronics",
                "Incoming wire transfer - Funds received": "Incoming wire from Meridian Consulting LLC",
                "Utility payment - Monthly services": "Electricity bill payment - City Utilities",
                "Savings deposit - Monthly contribution": "Transfer in from personal current account - Savings",
                "Outgoing transfer - Savings withdrawal": "Transfer out to personal current account - Savings",
                "Incoming transfer - Client payment": "Client payment received - Harper Design Studio",
                "Outgoing transfer - Household expenses": "Card payment - Greenway Market",
                "Incoming wire transfer - Account credit": "Incoming wire from Redwood Capital Partners",
                "Outgoing transfer - Scheduled payment": "Scheduled payment to Westlake Property Management",
                "Savings deposit - Reserve contribution": "Transfer in from personal current account - Reserve",
                "Outgoing transfer - Personal savings transfer": "Transfer out to personal current account - Reserve",
                "Incoming transfer - Funds received": "Incoming ACH transfer from Summit Services Inc.",
                "Outgoing transfer - Service payment": "Online payment to Metro Mobile Services",
                "Incoming transfer - Holiday funds received": "Incoming transfer from Alex Morgan",
                "Outgoing transfer - Personal expense": "Card payment - Lakeside Hotel",
            }
            for old_label, new_label in label_updates.items():
                db.execute(
                    "UPDATE transactions SET description=? WHERE (sender_id=? OR receiver_id=?) AND description=?",
                    (new_label, additional_admin["id"], additional_admin["id"], old_label),
                )
            db.execute(
                "INSERT INTO system_balance_seeds(seed_key,user_id,balance_cents,applied_at) VALUES(?,?,0,?)",
                (additional_rename_key, additional_admin["id"], utc_now()),
            )

        # One-time account-history entries requested for the named account.
        history_seed_key = "nexora-admin-account-history-2026-12"
        if admin and not db.execute(
            "SELECT 1 FROM system_balance_seeds WHERE seed_key = ?", (history_seed_key,)
        ).fetchone():
            history_entries = [
                ("2026-12-10T12:00:00+00:00", "Incoming transfer - Personal funds received", "current", 500000),
                ("2026-12-14T12:00:00+00:00", "Bank transfer received - Account funding", "current", 850000),
                ("2026-12-18T12:00:00+00:00", "Transfer to savings - Monthly savings contribution", "savings", 300000),
                ("2026-12-21T12:00:00+00:00", "Incoming wire transfer - Funds received", "current", 1200000),
                ("2026-12-24T12:00:00+00:00", "Savings deposit - Personal reserve funds", "savings", 500000),
            ]
            current_credit = sum(item[3] for item in history_entries if item[2] == "current")
            savings_credit = sum(item[3] for item in history_entries if item[2] == "savings")
            db.execute("UPDATE users SET balance_cents=balance_cents+? WHERE id=?", (current_credit, admin["id"]))
            db.execute("INSERT OR IGNORE INTO savings_accounts(user_id,balance_cents) VALUES(?,0)", (admin["id"],))
            db.execute("UPDATE savings_accounts SET balance_cents=balance_cents+? WHERE user_id=?", (savings_credit, admin["id"]))
            for created_at, description, account_type, amount_cents in history_entries:
                db.execute(
                    "INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,account_type,created_at) VALUES(NULL,?,?,?,?,?,?)",
                    (admin["id"], amount_cents, "NX" + secrets.token_hex(7).upper(), description, account_type, created_at),
                )
            db.execute(
                "INSERT INTO system_balance_seeds(seed_key,user_id,balance_cents,applied_at) VALUES(?,?,?,?)",
                (history_seed_key, admin["id"], current_credit + savings_credit, utc_now()),
            )

        # One-time simulated business account setup and reconciled transaction history.
        # All activity is illustrative and does not represent real banking transactions.
        richard = db.execute(
            "SELECT id FROM users WHERE email = ? COLLATE NOCASE",
            ("richardbr109@outlook.com",),
        ).fetchone()
        richard_seed_key = "nexora-richardbr109-history-through-2026-08-12-v1"
        if richard and not db.execute(
            "SELECT 1 FROM system_balance_seeds WHERE seed_key = ?", (richard_seed_key,)
        ).fetchone():
            # The supplied business ledger nets to $1,200,000 current and $4,000,000 savings.
            richard_history = [
                ("2020-08-03T09:10:00+00:00", "Timber sales payment - Weyerhaeuser", "current", "in", 8000000),
                ("2020-10-15T11:25:00+00:00", "Lumber customer payment - Builders FirstSource", "current", "in", 12000000),
                ("2021-02-10T13:40:00+00:00", "Grocery purchase - Walmart", "current", "out", 45000),
                ("2021-04-20T10:05:00+00:00", "Timber supply contract - West Fraser", "current", "in", 35000000),
                ("2021-06-02T15:15:00+00:00", "Timber supplier payment - Boise Cascade", "current", "out", 11000000),
                ("2022-01-12T09:35:00+00:00", "Lumber sales proceeds - 84 Lumber", "current", "in", 50000000),
                ("2022-03-04T17:20:00+00:00", "Supermarket purchase - Kroger", "current", "out", 82000),
                ("2022-08-19T08:45:00+00:00", "Payroll - ADP", "current", "out", 4500000),
                ("2023-05-06T12:30:00+00:00", "Major lumber contract - Interfor", "current", "in", 90000000),
                ("2023-06-10T14:10:00+00:00", "Fuel purchase - Shell", "current", "out", 1850000),
                ("2024-02-18T10:55:00+00:00", "Timber sales proceeds - Georgia-Pacific", "current", "in", 120000000),
                ("2024-04-02T16:05:00+00:00", "Supplier settlement - Fastenal", "current", "out", 28000000),
                ("2024-12-15T13:25:00+00:00", "Grocery purchase - Walmart", "current", "out", 125000),
                ("2025-03-12T09:40:00+00:00", "Commercial timber contract - Builders FirstSource", "current", "in", 150000000),
                ("2025-04-01T15:30:00+00:00", "Business expenses - The Home Depot", "current", "out", 31000000),
                ("2025-10-10T10:20:00+00:00", "Transfer to savings - Weyerhaeuser contract proceeds", "current", "out", 100000000),
                ("2025-10-10T10:20:00+00:00", "Savings transfer from current account", "savings", "in", 100000000),
                ("2026-02-07T11:15:00+00:00", "Large lumber sales payment - Rayonier", "current", "in", 180000000),
                ("2026-03-10T14:35:00+00:00", "Business expenses - The Home Depot", "current", "out", 43400000),
                ("2026-06-20T09:50:00+00:00", "Transfer to savings - Weyerhaeuser contract proceeds", "current", "out", 300000000),
                ("2026-06-20T09:50:00+00:00", "Savings transfer from current account", "savings", "in", 300000000),
                ("2026-08-11T12:10:00+00:00", "Grocery purchase - Walmart", "current", "out", 98000),
                ("2026-07-01T09:00:00+00:00", "Wholesale timber customer payment - 84 Lumber", "current", "in", 4250000),
                ("2026-07-01T16:20:00+00:00", "Freight service - FedEx Freight", "current", "out", 4250000),
                ("2026-07-03T10:15:00+00:00", "Oak and cedar supply contract - West Fraser", "current", "in", 6850000),
                ("2026-07-03T15:45:00+00:00", "Warehouse delivery - UPS Supply Chain Solutions", "current", "out", 6850000),
                ("2026-07-05T08:50:00+00:00", "Commercial timber invoice - Boise Cascade", "current", "in", 5200000),
                ("2026-07-05T17:10:00+00:00", "Supplier settlement - Grainger", "current", "out", 5200000),
                ("2026-07-07T11:30:00+00:00", "Lumber wholesale order - Builders FirstSource", "current", "in", 7350000),
                ("2026-07-07T16:55:00+00:00", "Fleet fuel purchase - ExxonMobil", "current", "out", 7350000),
                ("2026-07-09T09:25:00+00:00", "Timber export contract - Canfor", "current", "in", 8100000),
                ("2026-07-09T14:40:00+00:00", "Export freight - DHL", "current", "out", 8100000),
                ("2026-07-11T10:05:00+00:00", "Repeat lumber order - 84 Lumber", "current", "in", 3950000),
                ("2026-07-11T16:30:00+00:00", "Payroll and site services - ADP", "current", "out", 3950000),
                ("2026-07-13T09:45:00+00:00", "Timber processing contract - Interfor", "current", "in", 9200000),
                ("2026-07-13T15:25:00+00:00", "Machinery repair service - Caterpillar", "current", "out", 9200000),
                ("2026-07-15T10:35:00+00:00", "Hardwood sales proceeds - Weyerhaeuser", "current", "in", 5750000),
                ("2026-07-15T17:05:00+00:00", "Stock purchase - Lowe's", "current", "out", 5750000),
                ("2026-07-17T08:40:00+00:00", "Building materials payment - Builders FirstSource", "current", "in", 6450000),
                ("2026-07-17T14:50:00+00:00", "Intercity fuel purchase - Shell", "current", "out", 6450000),
                ("2026-07-19T11:20:00+00:00", "Timber supply agreement - Georgia-Pacific", "current", "in", 7800000),
                ("2026-07-19T16:15:00+00:00", "Supplier invoice - Fastenal", "current", "out", 7800000),
                ("2026-07-21T09:15:00+00:00", "Lumber distributor payment - 84 Lumber", "current", "in", 4650000),
                ("2026-07-21T15:40:00+00:00", "Warehouse utility payment - Duke Energy", "current", "out", 4650000),
                ("2026-07-23T10:50:00+00:00", "Timber contract milestone - West Fraser", "current", "in", 8800000),
                ("2026-07-23T17:25:00+00:00", "Machinery rental - United Rentals", "current", "out", 8800000),
                ("2026-07-25T09:35:00+00:00", "Wholesale customer payment - Lowe's", "current", "in", 5350000),
                ("2026-07-25T16:45:00+00:00", "Payroll processing - ADP", "current", "out", 5350000),
                ("2026-07-27T11:05:00+00:00", "Timber invoice settlement - Canfor", "current", "in", 7600000),
                ("2026-07-27T15:55:00+00:00", "Transport service - XPO", "current", "out", 7600000),
                ("2026-07-29T08:55:00+00:00", "Commercial lumber order - Builders FirstSource", "current", "in", 4950000),
                ("2026-07-29T14:30:00+00:00", "Packaging supplies - Uline", "current", "out", 4950000),
                ("2026-07-31T10:25:00+00:00", "Timber contract payment - Interfor", "current", "in", 8450000),
                ("2026-07-31T16:10:00+00:00", "Fleet fuel and service - ExxonMobil", "current", "out", 8450000),
                ("2026-08-02T09:40:00+00:00", "Lumber sales balance - 84 Lumber", "current", "in", 6100000),
                ("2026-08-02T15:35:00+00:00", "Supplier settlement - Grainger", "current", "out", 6100000),
                ("2026-08-04T11:15:00+00:00", "Hardwood supply contract - Weyerhaeuser", "current", "in", 8950000),
                ("2026-08-04T17:00:00+00:00", "Fleet delivery service - UPS", "current", "out", 8950000),
                ("2026-08-06T09:20:00+00:00", "Wholesale timber invoice - West Fraser", "current", "in", 5650000),
                ("2026-08-06T15:50:00+00:00", "Payroll and operating services - ADP", "current", "out", 5650000),
                ("2026-08-08T10:45:00+00:00", "Lumber contract installment - Builders FirstSource", "current", "in", 8250000),
                ("2026-08-08T16:25:00+00:00", "Timber freight service - XPO", "current", "out", 8250000),
                ("2026-08-10T09:30:00+00:00", "Summer timber sales payment - Georgia-Pacific", "current", "in", 6950000),
                ("2026-08-10T15:15:00+00:00", "Warehouse supplies - Uline", "current", "out", 6950000),
                ("2026-08-12T10:00:00+00:00", "August lumber contract - Boise Cascade", "current", "in", 9150000),
                ("2026-08-12T16:10:00+00:00", "Transport and payroll services - XPO", "current", "out", 9150000),
                ("2026-08-12T17:00:00+00:00", "Staff payroll - ADP", "current", "out", 4900000),
            ]
            # Additional paired savings activity keeps the savings ledger net unchanged.
            savings_pairs = [
                ("2026-07-02T09:10:00+00:00", "Savings reserve interest", "Reserve allocation from Weyerhaeuser proceeds", 2500000),
                ("2026-07-06T10:20:00+00:00", "Savings reserve interest", "Reserve allocation from West Fraser proceeds", 3250000),
                ("2026-07-10T11:30:00+00:00", "Savings reserve credit", "Reserve allocation from Boise Cascade proceeds", 4000000),
                ("2026-07-14T09:45:00+00:00", "Savings reserve interest", "Reserve allocation for Caterpillar machinery", 2750000),
                ("2026-07-18T13:05:00+00:00", "Savings reserve credit", "Reserve allocation from Georgia-Pacific contract", 3500000),
                ("2026-07-22T10:15:00+00:00", "Savings reserve interest", "Reserve allocation from Canfor timber sales", 4250000),
                ("2026-07-26T09:35:00+00:00", "Savings reserve credit", "Reserve allocation from 84 Lumber sales", 3000000),
                ("2026-07-30T14:10:00+00:00", "Savings reserve interest", "Reserve allocation from Builders FirstSource contract", 3750000),
                ("2026-08-03T09:25:00+00:00", "Savings reserve credit", "Reserve allocation for United Rentals equipment", 4500000),
                ("2026-08-06T15:00:00+00:00", "Savings reserve interest", "Reserve allocation from Fastenal settlement", 3250000),
                ("2026-08-09T10:40:00+00:00", "Savings reserve credit", "Reserve allocation from West Fraser proceeds", 4000000),
                ("2026-08-12T12:20:00+00:00", "Savings reserve interest", "Reserve allocation from Boise Cascade contract", 4750000),
            ]
            for created_at, description, account_type, direction, amount_cents in richard_history:
                sender_id = richard["id"] if direction == "out" else None
                receiver_id = richard["id"] if direction == "in" else None
                db.execute(
                    "INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,account_type,created_at) VALUES(?,?,?,?,?,?,?)",
                    (sender_id, receiver_id, amount_cents, "NX" + secrets.token_hex(7).upper(), description, account_type, created_at),
                )
            for created_at, credit_description, debit_description, amount_cents in savings_pairs:
                db.execute(
                    "INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,account_type,created_at) VALUES(NULL,?,?,?,?,?,?)",
                    (richard["id"], amount_cents, "NX" + secrets.token_hex(7).upper(), credit_description, "savings", created_at),
                )
                db.execute(
                    "INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,account_type,created_at) VALUES(?,?,?,?,?,?,?)",
                    (richard["id"], None, amount_cents, "NX" + secrets.token_hex(7).upper(), debit_description, "savings", created_at),
                )
            # Set exact requested closing balances; history above is balanced to these totals.
            db.execute("UPDATE users SET balance_cents=? WHERE id=?", (120000000, richard["id"]))
            db.execute("INSERT OR IGNORE INTO savings_accounts(user_id,balance_cents) VALUES(?,0)", (richard["id"],))
            db.execute("UPDATE savings_accounts SET balance_cents=? WHERE user_id=?", (400000000, richard["id"]))
            db.execute(
                "INSERT INTO system_balance_seeds(seed_key,user_id,balance_cents,applied_at) VALUES(?,?,?,?)",
                (richard_seed_key, richard["id"], 520000000, utc_now()),
            )

        # Backfill the final $49,000 expense if an earlier deployment already applied v1.
        # This is history-only: the requested closing balance remains exactly $1,200,000.
        richard_adjustment_key = "nexora-richardbr109-final-expense-history-2026-08-v1"
        if richard and not db.execute(
            "SELECT 1 FROM system_balance_seeds WHERE seed_key = ?", (richard_adjustment_key,)
        ).fetchone():
            existing_expense = db.execute(
                "SELECT 1 FROM transactions WHERE sender_id=? AND description=? AND created_at=? LIMIT 1",
                (richard["id"], "Staff and other expenses", "2026-08-12T17:00:00+00:00"),
            ).fetchone()
            if not existing_expense:
                db.execute(
                    "INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,account_type,created_at) VALUES(?,?,?, ?,?,?,?)",
                    (richard["id"], None, 4900000, "NX" + secrets.token_hex(7).upper(),
                     "Staff and other expenses", "current", "2026-08-12T17:00:00+00:00"),
                )
            db.execute(
                "INSERT INTO system_balance_seeds(seed_key,user_id,balance_cents,applied_at) VALUES(?,?,0,?)",
                (richard_adjustment_key, richard["id"], utc_now()),
            )

        # One-time display-name refresh for Richard's illustrative business ledger.
        # Company names are sample counterparties in this fictional banking simulator.
        richard_names_key = "nexora-richardbr109-company-names-2026-08-v1"
        if richard and not db.execute(
            "SELECT 1 FROM system_balance_seeds WHERE seed_key = ?", (richard_names_key,)
        ).fetchone():
            company_labels = {
                "Timber sales payment": "Timber sales payment - Weyerhaeuser",
                "Lumber customer payment": "Lumber customer payment - Builders FirstSource",
                "Grocery shopping": "Grocery purchase - Walmart",
                "Timber supply contract": "Timber supply contract - West Fraser",
                "Timber supplier payment": "Timber supplier payment - Boise Cascade",
                "Lumber sales proceeds": "Lumber sales proceeds - 84 Lumber",
                "Supermarket purchase": "Supermarket purchase - Kroger",
                "Staff salaries": "Payroll - ADP",
                "Major lumber contract": "Major lumber contract - Interfor",
                "Fuel and transportation": "Fuel purchase - Shell",
                "Timber sales proceeds": "Timber sales proceeds - Georgia-Pacific",
                "Supplier settlement": "Supplier settlement - Fastenal",
                "Commercial timber contract": "Commercial timber contract - Builders FirstSource",
                "Business operating expenses": "Business expenses - The Home Depot",
                "Transfer to savings": "Transfer to savings - Weyerhaeuser contract proceeds",
                "Transfer from current account": "Savings transfer from current account",
                "Large lumber sales payment": "Large lumber sales payment - Rayonier",
                "Wholesale timber customer settlement": "Wholesale timber customer payment - 84 Lumber",
                "Lumber yard transport and loading": "Freight service - FedEx Freight",
                "Oak and cedar supply contract": "Oak and cedar supply contract - West Fraser",
                "Warehouse handling and delivery": "Warehouse delivery - UPS Supply Chain Solutions",
                "Commercial timber invoice payment": "Commercial timber invoice - Boise Cascade",
                "Supplier materials settlement": "Supplier settlement - Grainger",
                "Lumber wholesale order payment": "Lumber wholesale order - Builders FirstSource",
                "Diesel and fleet maintenance": "Fleet fuel purchase - ExxonMobil",
                "Timber export contract installment": "Timber export contract - Canfor",
                "Export packing and freight": "Export freight - DHL",
                "Repeat customer lumber order": "Repeat lumber order - 84 Lumber",
                "Staff wages and site expenses": "Payroll and site services - ADP",
                "Timber processing contract": "Timber processing contract - Interfor",
                "Equipment servicing and repairs": "Machinery repair service - Caterpillar",
                "Bulk hardwood sales proceeds": "Hardwood sales proceeds - Weyerhaeuser",
                "Wholesale stock replenishment": "Stock purchase - Lowe's",
                "Building materials customer payment": "Building materials payment - Builders FirstSource",
                "Fuel and intercity delivery costs": "Intercity fuel purchase - Shell",
                "Timber supply agreement payment": "Timber supply agreement - Georgia-Pacific",
                "Supplier invoice and handling fees": "Supplier invoice - Fastenal",
                "Lumber distributor payment": "Lumber distributor payment - 84 Lumber",
                "Warehouse rent and utilities": "Warehouse utility payment - Duke Energy",
                "Timber contract milestone payment": "Timber contract milestone - West Fraser",
                "Machinery rental and logistics": "Machinery rental - United Rentals",
                "Repeat wholesale customer payment": "Wholesale customer payment - Lowe's",
                "Payroll and staff allowances": "Payroll processing - ADP",
                "Timber sales invoice settlement": "Timber invoice settlement - Canfor",
                "Transport contractor settlement": "Transport service - XPO",
                "Commercial lumber order proceeds": "Commercial lumber order - Builders FirstSource",
                "Packaging and warehouse supplies": "Packaging supplies - Uline",
                "Timber customer contract payment": "Timber contract payment - Interfor",
                "Fleet fuel and vehicle servicing": "Fleet fuel and service - ExxonMobil",
                "Lumber sales balance received": "Lumber sales balance - 84 Lumber",
                "Supplier account settlement": "Supplier settlement - Grainger",
                "Hardwood supply contract payment": "Hardwood supply contract - Weyerhaeuser",
                "Delivery fleet and loading expenses": "Fleet delivery service - UPS",
                "Wholesale timber invoice proceeds": "Wholesale timber invoice - West Fraser",
                "Staff payroll and operating costs": "Payroll and operating services - ADP",
                "Lumber customer contract installment": "Lumber contract installment - Builders FirstSource",
                "Timber processing and freight charges": "Timber freight service - XPO",
                "Final summer timber sales payment": "Summer timber sales payment - Georgia-Pacific",
                "Warehouse and supplier operating costs": "Warehouse supplies - Uline",
                "August lumber contract settlement": "August lumber contract - Boise Cascade",
                "August transport and staff expenses": "Transport and payroll services - XPO",
                "Staff and other expenses": "Staff payroll - ADP",
                "Savings interest credit": "Savings reserve interest",
                "Savings reserve credit": "Savings reserve credit",
            }
            for old_label, new_label in company_labels.items():
                db.execute(
                    "UPDATE transactions SET description=? WHERE (sender_id=? OR receiver_id=?) AND description=?",
                    (new_label, richard["id"], richard["id"], old_label),
                )
            db.execute(
                "INSERT INTO system_balance_seeds(seed_key,user_id,balance_cents,applied_at) VALUES(?,?,0,?)",
                (richard_names_key, richard["id"], utc_now()),
            )

        # One-time cleanup of the savings activity labels for the existing Richard account.
        richard_savings_labels_key = "nexora-richardbr109-savings-labels-2026-12-v1"
        if richard and not db.execute(
            "SELECT 1 FROM system_balance_seeds WHERE seed_key = ?", (richard_savings_labels_key,)
        ).fetchone():
            db.execute(
                "UPDATE transactions SET description='Savings reserve interest' "
                "WHERE (sender_id=? OR receiver_id=?) AND description='Savings reserve interest - NEXORA simulator'",
                (richard["id"], richard["id"]),
            )
            db.execute(
                "UPDATE transactions SET description='Savings reserve credit' "
                "WHERE (sender_id=? OR receiver_id=?) AND description='Savings reserve credit - NEXORA simulator'",
                (richard["id"], richard["id"]),
            )
            db.execute(
                "INSERT INTO system_balance_seeds(seed_key,user_id,balance_cents,applied_at) VALUES(?,?,0,?)",
                (richard_savings_labels_key, richard["id"], utc_now()),
            )

        db.executescript("""
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
                title TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0,
                transaction_id INTEGER,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY(transaction_id) REFERENCES transactions(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS beneficiaries (
                id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
                recipient_name TEXT NOT NULL, account_number TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(user_id, account_number),
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS savings_goals (
                id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
                goal_name TEXT NOT NULL, target_cents INTEGER NOT NULL,
                saved_cents INTEGER NOT NULL DEFAULT 0, target_date TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS scheduled_transfers (
                id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
                account_number TEXT NOT NULL, amount_cents INTEGER NOT NULL,
                note TEXT, execute_on TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'scheduled',
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS account_limits (
                user_id INTEGER PRIMARY KEY, daily_limit_cents INTEGER NOT NULL DEFAULT 500000,
                monthly_limit_cents INTEGER NOT NULL DEFAULT 5000000,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS support_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
                subject TEXT NOT NULL, message TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open',
                created_at TEXT NOT NULL,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            );
        """)
        db.execute("INSERT OR IGNORE INTO account_limits(user_id) SELECT id FROM users")



def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def money(cents):
    return f"${cents / 100:,.2f}"


app.jinja_env.filters["money"] = money


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_urlsafe(32)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def protect_posts():
    if request.method == "POST":
        # Login creates a fresh authenticated session. Do not reject the
        # sign-in attempt because a pre-authentication CSRF cookie is stale
        # or unavailable; keep CSRF validation on all other POST actions.
        if request.endpoint == "login":
            return
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not sent or not expected or not secrets.compare_digest(sent, expected):
            flash("Your session expired. Please try again.", "error")
            return redirect(request.referrer or url_for("index"))


@app.before_request
def load_user():
    g.user = None
    user_id = session.get("user_id")
    if user_id:
        with db_session() as db:
            g.user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if g.user is None:
            session.clear()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please sign in to continue.", "error")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if not g.user or not g.user["is_admin"]:
            flash("Administrator access is required.", "error")
            return redirect(url_for("dashboard"))
        return view(*args, **kwargs)
    return wrapped


def make_account_number(db):
    for _ in range(30):
        number = "4" + "".join(secrets.choice("0123456789") for _ in range(9))
        exists = db.execute("SELECT 1 FROM users WHERE account_number = ?", (number,)).fetchone()
        if not exists:
            return number
    raise RuntimeError("Could not generate a unique account number")


def parse_amount(value, maximum=Decimal("1000000")):
    try:
        amount = Decimal(value.strip())
        if not amount.is_finite() or amount <= 0 or amount > maximum:
            return None
        cents = amount.quantize(Decimal("0.01"))
        if cents != amount:
            return None
        return int(cents * 100)
    except (InvalidOperation, AttributeError):
        return None


@app.get("/")
def index():
    if g.user:
        return redirect(url_for("dashboard"))
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        phone_raw = request.form.get("phone_number", "").strip()
        phone = re.sub(r"[\s().-]", "", phone_raw)
        country = request.form.get("country", "").strip()
        date_of_birth = request.form.get("date_of_birth", "").strip()
        address_line = request.form.get("address_line", "").strip()
        city = request.form.get("city", "").strip()
        state_region = request.form.get("state_region", "").strip()
        postal_code = request.form.get("postal_code", "").strip()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")
        error = None
        if len(name) < 2 or len(name) > 80:
            error = "Enter your full name (2–80 characters)."
        elif not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 150:
            error = "Enter a valid email address."
        elif not re.fullmatch(r"\+?[0-9]{7,15}", phone):
            error = "Enter a valid mobile number with country code."
        elif not country or len(country) > 80:
            error = "Enter your country of residence."
        else:
            try:
                birth_date = date.fromisoformat(date_of_birth)
                valid_birth_date = date(1900, 1, 1) <= birth_date <= date.today()
            except ValueError:
                valid_birth_date = False
            if not valid_birth_date:
                error = "Enter a valid date of birth."
            elif not address_line or len(address_line) > 150:
                error = "Enter your residential address (up to 150 characters)."
            elif not city or len(city) > 80:
                error = "Enter your city."
            elif not state_region or len(state_region) > 80:
                error = "Enter your state or region."
            elif not postal_code or len(postal_code) > 20:
                error = "Enter your postal or ZIP code."
            elif len(password) < 10:
                error = "Choose a password with at least 10 characters."
            elif password != confirm_password:
                error = "Your password confirmation does not match."
        if error:
            flash(error, "error")
        else:
            try:
                with db_session() as db:
                    account = make_account_number(db)
                    approved_admin = email in ("oyinlolaayomide234@gmail.com", "ranbrown429@hotmail.com")
                    cur = db.execute(
                        "INSERT INTO users(full_name,email,phone_number,country,date_of_birth,address_line,city,state_region,postal_code,password_hash,account_number,balance_cents,created_at,is_admin) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (name, email, phone, country, date_of_birth, address_line, city, state_region, postal_code, generate_password_hash(password), account, 0, utc_now(), int(approved_admin)),
                    )
                    user_id = cur.lastrowid
                    db.execute("INSERT OR IGNORE INTO account_limits(user_id) VALUES(?)", (user_id,))
                    add_notice(db, user_id, "Account opened", "Your NEXORA simulator profile has been created. Your account overview and activity tools are ready to explore.")
                    add_notice(db, user_id, "Security checkup", "For a safer account experience, use a unique password and review your recent sign-ins in Security from time to time.")
                    add_notice(db, user_id, "Offers & updates", "Explore NEXORA features including savings goals, scheduled transfers and account statements. These are simulator features; no real-world financial offer or reward is attached.")
                session.clear()
                session["user_id"] = user_id
                flash("Your NEXORA account has been opened successfully.", "success")
                return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError:
                flash("An account with that email already exists. Please sign in.", "error")
    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        with db_session() as db:
            user = db.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            with db_session() as db:
                signed_in_at = utc_now()
                db.execute(
                    "INSERT INTO login_events(user_id, created_at, user_agent) VALUES(?,?,?)",
                    (user["id"], signed_in_at, request.user_agent.string[:240]),
                )
                add_notice(db, user["id"], "New sign-in", f"A successful sign-in was recorded on {signed_in_at[:16].replace('T', ' ')} UTC. If this wasn't you, change your password in Security.")
            session.clear()
            session["user_id"] = user["id"]
            flash("Welcome back to NEXORA.", "success")
            return redirect(url_for("dashboard"))
        if user:
            with db_session() as db:
                add_notice(db, user["id"], "Unsuccessful sign-in attempt", f"A sign-in attempt using your email was unsuccessful on {utc_now()[:16].replace('T', ' ')} UTC. If this wasn't you, review your account security.")
        flash("Email or password is incorrect.", "error")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    with db_session() as db:
        add_notice(db, g.user["id"], "Signed out", f"You signed out of your NEXORA account on {utc_now()[:16].replace('T', ' ')} UTC.")
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("index"))


@app.get("/dashboard")
@login_required
def dashboard():
    month_start = datetime.now(timezone.utc).strftime("%Y-%m-01T00:00:00")
    with db_session() as db:
        rows = db.execute("""
            SELECT t.*, s.full_name AS sender_name, s.account_number AS sender_account,
                   r.full_name AS receiver_name, r.account_number AS receiver_account
            FROM transactions t
            LEFT JOIN users s ON s.id = t.sender_id
            LEFT JOIN users r ON r.id = t.receiver_id
            WHERE t.sender_id = ? OR t.receiver_id = ?
            ORDER BY t.id DESC LIMIT 8
        """, (g.user["id"], g.user["id"])).fetchall()
        summary = db.execute("""
            SELECT
                COALESCE(SUM(CASE WHEN receiver_id = ? THEN amount_cents ELSE 0 END), 0) AS received_cents,
                COALESCE(SUM(CASE WHEN sender_id = ? THEN amount_cents ELSE 0 END), 0) AS sent_cents,
                COUNT(*) AS transaction_count
            FROM transactions
            WHERE (sender_id = ? OR receiver_id = ?) AND created_at >= ?
        """, (g.user["id"], g.user["id"], g.user["id"], g.user["id"], month_start)).fetchone()
        savings_summary = db.execute("""
            SELECT
                COALESCE((SELECT balance_cents FROM savings_accounts WHERE user_id = ?), 0)
                + COALESCE((SELECT SUM(saved_cents) FROM savings_goals WHERE user_id = ?), 0)
                AS savings_cents,
                (SELECT COUNT(*) FROM savings_goals WHERE user_id = ?) AS goal_count
        """, (g.user["id"], g.user["id"], g.user["id"])).fetchone()
    return render_template(
        "dashboard.html",
        transactions=rows,
        month_summary=summary,
        savings_summary=savings_summary,
        month_label=datetime.now(timezone.utc).strftime("%B %Y"),
    )


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST" and request.form.get("action") == "set_transaction_pin":
        new_pin = request.form.get("new_pin", "").strip()
        confirm_pin = request.form.get("confirm_pin", "").strip()
        current_pin = request.form.get("current_pin", "").strip()
        existing_hash = g.user["transaction_pin_hash"]
        if not re.fullmatch(r"\d{4}", new_pin):
            flash("Choose a 4-digit transaction PIN.", "error")
        elif new_pin != confirm_pin:
            flash("Your new PIN entries do not match.", "error")
        elif existing_hash and not check_password_hash(existing_hash, current_pin):
            flash("Your current transaction PIN is incorrect.", "error")
        elif existing_hash and current_pin == new_pin:
            flash("Choose a different transaction PIN.", "error")
        else:
            with db_session() as db:
                db.execute("UPDATE users SET transaction_pin_hash=? WHERE id=?",
                           (generate_password_hash(new_pin), g.user["id"]))
            flash("Your transaction PIN has been saved.", "success")
        return redirect(url_for("profile"))
    if request.method == "POST":
        phone_raw = request.form.get("phone_number", "").strip()
        phone = re.sub(r"[\s().-]", "", phone_raw)
        # Address details are hidden from customer profile editing; preserve stored values.
        country = g.user["country"] or ""
        address = g.user["address_line"] or ""
        city = g.user["city"] or ""
        region = g.user["state_region"] or ""
        postal = g.user["postal_code"] or ""
        occupation = request.form.get("occupation", "").strip()
        company = request.form.get("company", "").strip()
        website = request.form.get("website", "").strip()
        bio = request.form.get("bio", "").strip()
        image_data = g.user["profile_image"]
        upload = request.files.get("profile_picture")
        error = None
        if phone and not re.fullmatch(r"\+?[0-9]{7,15}", phone):
            error = "Enter a valid mobile number with country code."
        elif len(country) > 80 or len(address) > 150 or len(city) > 80 or len(region) > 80 or len(postal) > 20:
            error = "One or more profile fields are too long."
        elif len(occupation) > 80 or len(company) > 100 or len(website) > 200 or len(bio) > 300:
            error = "Occupation, company, website or bio is too long."
        elif website and not re.fullmatch(r"https?://[^\s]+", website):
            error = "Enter a website beginning with https:// or http://."
        if not error and upload and upload.filename:
            raw = upload.read(1_000_001)
            signatures = ((b"\xff\xd8\xff", "image/jpeg"), (b"\x89PNG\r\n\x1a\n", "image/png"),
                          (b"GIF87a", "image/gif"), (b"GIF89a", "image/gif"), (b"RIFF", "image/webp"))
            mime = None
            for signature, kind in signatures:
                if raw.startswith(signature) and (kind != "image/webp" or raw[8:12] == b"WEBP"):
                    mime = kind
                    break
            if len(raw) > 1_000_000:
                error = "Your profile picture must be smaller than 1 MB."
            elif mime is None:
                error = "Upload a valid JPG, PNG, GIF or WEBP image."
            else:
                image_data = "data:" + mime + ";base64," + base64.b64encode(raw).decode("ascii")
        if error:
            flash(error, "error")
        else:
            with db_session() as db:
                db.execute("""
                    UPDATE users SET phone_number=?, country=?, address_line=?,
                    city=?, state_region=?, postal_code=?, profile_image=?, occupation=?,
                    company=?, website=?, bio=? WHERE id=?
                """, (phone, country, address, city, region, postal, image_data,
                      occupation, company, website, bio, g.user["id"]))
            flash("Your profile has been updated.", "success")
            return redirect(url_for("profile"))
    return render_template("profile.html", kyc_verified=g.user["email"].strip().lower() in SIMULATOR_VERIFIED_EMAILS)


@app.route("/virtual-card", methods=["GET", "POST"])
@login_required
def virtual_card():
    if request.method == "POST":
        action = request.form.get("action", "")
        with db_session() as db:
            card = db.execute("SELECT * FROM virtual_cards WHERE user_id=?", (g.user["id"],)).fetchone()
            if action == "create" and card is None:
                number = "4" + "".join(secrets.choice("0123456789") for _ in range(15))
                expiry = date.today().replace(day=1)
                expiry_year = expiry.year + 3
                expiry_month = f"{expiry.month:02d}"
                cvv = "".join(secrets.choice("0123456789") for _ in range(3))
                db.execute("""
                    INSERT INTO virtual_cards(user_id,card_number,expiry_month,expiry_year,cvv,created_at)
                    VALUES(?,?,?,?,?,?)
                """, (g.user["id"], number, expiry_month, str(expiry_year)[-2:], cvv, utc_now()))
                flash("Your simulated virtual card has been created.", "success")
            elif card and action == "toggle":
                next_status = "frozen" if card["status"] == "active" else "active"
                db.execute("UPDATE virtual_cards SET status=? WHERE user_id=?", (next_status, g.user["id"]))
                flash("Your simulated card is now " + next_status + ".", "success")
            elif card and action == "limit":
                limit = parse_amount(request.form.get("spending_limit", ""))
                if limit is None or limit > 100000000:
                    flash("Enter a valid spending limit up to $1,000,000.", "error")
                else:
                    db.execute("UPDATE virtual_cards SET spending_limit_cents=? WHERE user_id=?", (limit, g.user["id"]))
                    flash("Your card spending limit has been updated.", "success")
        return redirect(url_for("virtual_card"))
    with db_session() as db:
        card = db.execute("SELECT * FROM virtual_cards WHERE user_id=?", (g.user["id"],)).fetchone()
    return render_template("virtual_card.html", card=card)


@app.route("/transfer", methods=["GET", "POST"])
@login_required
def transfer():
    if request.method == "POST":
        stage = request.form.get("stage", "review")
        if not g.user["transaction_pin_hash"]:
            flash("Set up your 4-digit transaction PIN in Profile before making a transfer.", "error")
            return redirect(url_for("profile"))
        if stage == "review":
            recipient_account = request.form.get("account_number", "").strip()
            amount_cents = parse_amount(request.form.get("amount", ""))
            note = request.form.get("note", "").strip()[:100]
            if not re.fullmatch(r"\d{10}", recipient_account):
                flash("Enter a valid 10-digit NEXORA account number.", "error")
            elif amount_cents is None:
                flash("Enter an amount with up to two decimal places.", "error")
            elif recipient_account == g.user["account_number"]:
                flash("You cannot transfer to your own account.", "error")
            else:
                with db_session() as db:
                    recipient = db.execute("SELECT id, full_name, account_number FROM users WHERE account_number=?", (recipient_account,)).fetchone()
                    sender = db.execute("SELECT balance_cents FROM users WHERE id=?", (g.user["id"],)).fetchone()
                    if recipient is None:
                        flash("That NEXORA account number was not found.", "error")
                    elif not within_account_limits(db, g.user["id"], amount_cents):
                        flash("Your daily or monthly outgoing limit would be exceeded. No transfer was made.", "error")
                    elif sender["balance_cents"] < amount_cents:
                        flash("Insufficient available balance. No transfer was made.", "error")
                    else:
                        session["pending_transfer"] = {
                            "account_number": recipient_account,
                            "amount_cents": amount_cents,
                            "note": note,
                        }
                        return render_template("transfer.html", review=recipient, review_amount=amount_cents,
                                               review_note=note, pin_set=True)
        elif stage == "confirm":
            pending = session.get("pending_transfer")
            pin = request.form.get("transaction_pin", "").strip()
            if not pending:
                flash("Your transfer review has expired. Please start again.", "error")
            elif not re.fullmatch(r"\d{4}", pin) or not check_password_hash(g.user["transaction_pin_hash"], pin):
                flash("The transaction PIN is incorrect. Please try again.", "error")
                with db_session() as db:
                    recipient = db.execute("SELECT id, full_name, account_number FROM users WHERE account_number=?",
                                           (pending.get("account_number", ""),)).fetchone()
                if recipient:
                    return render_template("transfer.html", review=recipient,
                                           review_amount=pending.get("amount_cents", 0),
                                           review_note=pending.get("note", ""), pin_set=True)
                session.pop("pending_transfer", None)
            else:
                try:
                    with db_session() as db:
                        db.execute("BEGIN IMMEDIATE")
                        recipient = db.execute("SELECT * FROM users WHERE account_number=?",
                                               (pending.get("account_number", ""),)).fetchone()
                        sender = db.execute("SELECT * FROM users WHERE id=?", (g.user["id"],)).fetchone()
                        amount_cents = pending.get("amount_cents", 0)
                        if (recipient is None or recipient["id"] == sender["id"] or
                                not isinstance(amount_cents, int) or amount_cents <= 0):
                            db.rollback()
                            session.pop("pending_transfer", None)
                            flash("The transfer details are no longer valid. Please start again.", "error")
                        elif not within_account_limits(db, sender["id"], amount_cents):
                            db.rollback()
                            flash("Your daily or monthly outgoing limit would be exceeded. No transfer was made.", "error")
                        elif sender["balance_cents"] < amount_cents:
                            db.rollback()
                            flash("Insufficient available balance. No transfer was made.", "error")
                        else:
                            db.execute("UPDATE users SET balance_cents=balance_cents-? WHERE id=?",
                                       (amount_cents, sender["id"]))
                            db.execute("UPDATE users SET balance_cents=balance_cents+? WHERE id=?",
                                       (amount_cents, recipient["id"]))
                            reference = "NX" + secrets.token_hex(7).upper()
                            description = pending.get("note") or "NEXORA internal transfer"
                            db.execute("INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,created_at) VALUES(?,?,?,?,?,?)",
                                       (sender["id"], recipient["id"], amount_cents, reference, description, utc_now()))
                            add_notice(db, sender["id"], "Transfer sent",
                                       f"{money(amount_cents)} sent to {recipient['full_name']}.")
                            add_notice(db, recipient["id"], "Money received",
                                       f"You received {money(amount_cents)} from {sender['full_name']}.")
                            db.commit()
                            session.pop("pending_transfer", None)
                            flash(f"Transfer of {money(amount_cents)} sent to {recipient['full_name']}.", "success")
                            return redirect(url_for("dashboard"))
                except sqlite3.Error:
                    flash("The transfer could not be completed. Please try again.", "error")
        else:
            flash("Please review the transfer details again.", "error")
    session.pop("pending_transfer", None)
    return render_template("transfer.html", pin_set=bool(g.user["transaction_pin_hash"]))


@app.route("/transactions", methods=["GET", "POST"])
@login_required
def transactions():
    if request.method == "POST":
        amount = parse_amount(request.form.get("amount", ""))
        account_type = request.form.get("account_type", "current")
        description = request.form.get("description", "").strip()[:140] or "Incoming transfer - Personal funds received"
        transaction_date = request.form.get("transaction_date", "").strip()
        try:
            selected_date = date.fromisoformat(transaction_date)
            valid_date = selected_date <= date.today()
        except ValueError:
            valid_date = False
        if amount is None or account_type not in ("current", "savings") or not valid_date:
            flash("Enter a valid amount, account and transaction date (today or earlier).", "error")
            return redirect(url_for("transactions"))
        created_at = selected_date.isoformat() + "T12:00:00+00:00"
        with db_session() as db:
            db.execute("BEGIN IMMEDIATE")
            if account_type == "savings":
                db.execute("INSERT OR IGNORE INTO savings_accounts(user_id,balance_cents) VALUES(?,0)", (g.user["id"],))
                db.execute("UPDATE savings_accounts SET balance_cents=balance_cents+? WHERE user_id=?", (amount, g.user["id"]))
            else:
                db.execute("UPDATE users SET balance_cents=balance_cents+? WHERE id=?", (amount, g.user["id"]))
            reference = "NX" + secrets.token_hex(7).upper()
            db.execute("INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,account_type,created_at) VALUES(NULL,?,?,?,?,?,?)",
                       (g.user["id"], amount, reference, description, account_type, created_at))
            add_notice(db, g.user["id"], "Incoming transaction recorded", f"{money(amount)} added to your {account_type} account.")
        flash(f"{money(amount)} added to your {account_type} account.", "success")
        return redirect(url_for("transactions"))
    search = request.args.get("q", "").strip()[:80]
    kind = request.args.get("type", "all")
    sql = """SELECT t.*, s.full_name AS sender_name, s.account_number AS sender_account,
             r.full_name AS receiver_name, r.account_number AS receiver_account
             FROM transactions t LEFT JOIN users s ON s.id=t.sender_id LEFT JOIN users r ON r.id=t.receiver_id
             WHERE (t.sender_id=? OR t.receiver_id=?)"""
    params = [g.user["id"],g.user["id"]]
    if kind == "incoming":
        sql += " AND t.receiver_id=?"; params.append(g.user["id"])
    elif kind == "outgoing":
        sql += " AND t.sender_id=?"; params.append(g.user["id"])
    if search:
        sql += " AND (t.description LIKE ? OR t.reference LIKE ? OR s.full_name LIKE ? OR r.full_name LIKE ?)"
        term = "%" + search + "%"
        params.extend([term,term,term,term])
    sql += " ORDER BY t.id DESC LIMIT 200"
    with db_session() as db:
        rows = db.execute(sql, params).fetchall()
        savings = db.execute("SELECT COALESCE((SELECT balance_cents FROM savings_accounts WHERE user_id=?),0) + COALESCE((SELECT SUM(saved_cents) FROM savings_goals WHERE user_id=?),0)", (g.user["id"],g.user["id"])).fetchone()[0]
    return render_template("transactions.html", transactions=rows, search=search, kind=kind, current_balance=g.user["balance_cents"], savings_balance=savings, today=date.today().isoformat())


@app.get("/transactions/<int:transaction_id>")
@login_required
def transaction_receipt(transaction_id):
    # A customer may only view a transaction involving their own account.
    with db_session() as db:
        tx = db.execute("""
            SELECT t.*,
                   s.full_name AS sender_name, s.account_number AS sender_account,
                   r.full_name AS receiver_name, r.account_number AS receiver_account
            FROM transactions t
            LEFT JOIN users s ON s.id=t.sender_id
            LEFT JOIN users r ON r.id=t.receiver_id
            WHERE t.id=? AND (t.sender_id=? OR t.receiver_id=?)
        """, (transaction_id, g.user["id"], g.user["id"])).fetchone()
    if tx is None:
        flash("That transaction could not be found in your account activity.", "error")
        return redirect(url_for("transactions"))
    incoming = tx["receiver_id"] == g.user["id"]
    return render_template("transaction_receipt.html", tx=tx, incoming=incoming)



def add_notice(db, user_id, title, body):
    db.execute("INSERT INTO notifications(user_id,title,body,created_at) VALUES(?,?,?,?)",
               (user_id, title, body, utc_now()))


def add_notice_once(db, user_id, title, body):
    exists = db.execute(
        "SELECT 1 FROM notifications WHERE user_id=? AND title=? AND body=? LIMIT 1",
        (user_id, title, body),
    ).fetchone()
    if not exists:
        add_notice(db, user_id, title, body)


def within_account_limits(db, user_id, amount_cents):
    # NEXORA simulated outgoing transfers and payments have no daily or monthly cap.
    # Available-balance checks still apply at each transaction.
    return True


def process_due_schedules(user_id):
    today = date.today().isoformat()
    with db_session() as db:
        due = db.execute("SELECT * FROM scheduled_transfers WHERE user_id=? AND status='scheduled' AND execute_on<=? ORDER BY id",
                         (user_id, today)).fetchall()
        for item in due:
            sender = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
            recipient = db.execute("SELECT * FROM users WHERE account_number=?", (item["account_number"],)).fetchone()
            if recipient and sender and sender["balance_cents"] >= item["amount_cents"] and recipient["id"] != user_id and within_account_limits(db, user_id, item["amount_cents"]):
                db.execute("UPDATE users SET balance_cents=balance_cents-? WHERE id=?", (item["amount_cents"], user_id))
                db.execute("UPDATE users SET balance_cents=balance_cents+? WHERE id=?", (item["amount_cents"], recipient["id"]))
                ref = "NX" + secrets.token_hex(7).upper()
                db.execute("INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,created_at) VALUES(?,?,?,?,?,?)",
                           (user_id, recipient["id"], item["amount_cents"], ref, item["note"] or "Scheduled transfer", utc_now()))
                status = "completed"
                add_notice(db, user_id, "Scheduled transfer completed", f"{money(item['amount_cents'])} was sent to {recipient['full_name']}.")
            else:
                status = "failed"
                add_notice(db, user_id, "Scheduled transfer not completed", "A scheduled transfer could not be processed. Check the recipient and available balance.")
            db.execute("UPDATE scheduled_transfers SET status=? WHERE id=?", (status, item["id"]))


@app.route("/features", methods=["GET", "POST"])
@login_required
def features():
    uid = g.user["id"]
    process_due_schedules(uid)
    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "add_funds":
            flash("Adding funds is restricted to administrators. Use the Admin dashboard.", "error")
            return redirect(url_for("admin_dashboard") if g.user["is_admin"] else url_for("features"))
        if action == "withdraw":
            flash("Customer withdrawals are currently disabled.", "error")
            return redirect(url_for("features"))
        if action in ("add_funds", "withdraw", "bill_pay"):
            maximum = Decimal("1000000000") if action == "add_funds" else Decimal("1000000")
            amount = parse_amount(request.form.get("amount", ""), maximum=maximum)
            if amount is None:
                flash("Enter a valid amount up to $1,000,000,000." if action == "add_funds" else "Enter a valid amount up to $1,000,000.", "error")
            else:
                with db_session() as db:
                    db.execute("BEGIN IMMEDIATE")
                    user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    if action == "add_funds":
                        db.execute("UPDATE users SET balance_cents=balance_cents+? WHERE id=?", (amount, uid))
                        ref = "NX" + secrets.token_hex(7).upper()
                        db.execute("INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,created_at) VALUES(NULL,?,?,?,?,?)",
                                   (uid, amount, ref, "Simulated funds added", utc_now()))
                        add_notice(db, uid, "Account credited", f"A credit of {money(amount)} was posted to your NEXORA current account. Reference: {ref}.")
                        flash(f"{money(amount)} added to your account.", "success")
                    elif action == "withdraw":
                        if not within_account_limits(db, uid, amount):
                            flash("Your daily or monthly outgoing limit would be exceeded.", "error")
                            db.rollback()
                            return redirect(url_for("features"))
                        if user["balance_cents"] < amount:
                            flash("Insufficient available balance. No withdrawal was made.", "error")
                            db.rollback()
                            return redirect(url_for("features"))
                        db.execute("UPDATE users SET balance_cents=balance_cents-? WHERE id=?", (amount, uid))
                        ref = "NX" + secrets.token_hex(7).upper()
                        db.execute("INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,created_at) VALUES(?,NULL,?,?,?,?)",
                                   (uid, amount, ref, "Simulated cash withdrawal", utc_now()))
                        add_notice(db, uid, "Withdrawal recorded", f"{money(amount)} was deducted from your simulated balance.")
                        flash(f"Withdrawal of {money(amount)} recorded.", "success")
                    else:
                        biller = request.form.get("biller", "").strip()[:60]
                        if not within_account_limits(db, uid, amount):
                            flash("Your daily or monthly outgoing limit would be exceeded.", "error")
                            db.rollback()
                            return redirect(url_for("features"))
                        if not biller:
                            flash("Choose a bill category.", "error")
                            db.rollback()
                            return redirect(url_for("features"))
                        if user["balance_cents"] < amount:
                            flash("Insufficient available balance. No bill payment was made.", "error")
                            db.rollback()
                            return redirect(url_for("features"))
                        db.execute("UPDATE users SET balance_cents=balance_cents-? WHERE id=?", (amount, uid))
                        ref = "NX" + secrets.token_hex(7).upper()
                        db.execute("INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,created_at) VALUES(?,NULL,?,?,?,?)",
                                   (uid, amount, ref, "Simulated bill: " + biller, utc_now()))
                        add_notice(db, uid, "Bill payment recorded", f"{biller} payment of {money(amount)} was recorded.")
                        flash(f"{biller} payment of {money(amount)} completed.", "success")
        elif action == "savings_move":
            direction = request.form.get("direction", "")
            amount = parse_amount(request.form.get("amount", ""))
            if direction not in ("to_savings", "from_savings") or amount is None:
                flash("Choose a valid savings action and amount.", "error")
            else:
                with db_session() as db:
                    db.execute("BEGIN IMMEDIATE")
                    user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    db.execute("INSERT OR IGNORE INTO savings_accounts(user_id,balance_cents) VALUES(?,0)", (uid,))
                    savings = db.execute("SELECT balance_cents FROM savings_accounts WHERE user_id=?", (uid,)).fetchone()["balance_cents"]
                    if direction == "to_savings" and user["balance_cents"] < amount:
                        db.rollback()
                        flash("Insufficient current-account balance. No money was moved.", "error")
                    elif direction == "from_savings" and savings < amount:
                        db.rollback()
                        flash("Insufficient savings balance. No money was moved.", "error")
                    else:
                        reference = "NX" + secrets.token_hex(7).upper()
                        if direction == "to_savings":
                            db.execute("UPDATE users SET balance_cents=balance_cents-? WHERE id=?", (amount, uid))
                            db.execute("UPDATE savings_accounts SET balance_cents=balance_cents+? WHERE user_id=?", (amount, uid))
                            db.execute("INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,account_type,created_at) VALUES(NULL,?,?,?,?,?,?)",
                                       (uid, amount, reference, "Transfer to savings account", "savings", utc_now()))
                            add_notice(db, uid, "Savings transfer completed", f"{money(amount)} moved from current account to savings.")
                            flash(f"{money(amount)} moved to savings.", "success")
                        else:
                            db.execute("UPDATE savings_accounts SET balance_cents=balance_cents-? WHERE user_id=?", (amount, uid))
                            db.execute("UPDATE users SET balance_cents=balance_cents+? WHERE id=?", (amount, uid))
                            db.execute("INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,account_type,created_at) VALUES(?,?,?,?,?,?,?)",
                                       (uid, None, amount, reference, "Transfer from savings account", "savings", utc_now()))
                            add_notice(db, uid, "Savings transfer completed", f"{money(amount)} moved from savings to current account.")
                            flash(f"{money(amount)} moved to your current account.", "success")
        elif action == "goal":
            name = request.form.get("goal_name", "").strip()[:60]
            target = parse_amount(request.form.get("target_amount", ""))
            target_date = request.form.get("target_date", "").strip()
            if not name or target is None:
                flash("Enter a goal name and valid target amount.", "error")
            else:
                with db_session() as db:
                    db.execute("INSERT INTO savings_goals(user_id,goal_name,target_cents,target_date,created_at) VALUES(?,?,?,?,?)",
                               (uid, name, target, target_date or None, utc_now()))
                    add_notice(db, uid, "Savings goal created", f"Your goal '{name}' is ready to track.")
                flash("Savings goal created.", "success")
        elif action == "goal_contribute":
            amount = parse_amount(request.form.get("amount", ""))
            goal_id = request.form.get("goal_id", "")
            if amount is None:
                flash("Enter a valid contribution amount.", "error")
            else:
                with db_session() as db:
                    db.execute("BEGIN IMMEDIATE")
                    goal = db.execute("SELECT * FROM savings_goals WHERE id=? AND user_id=?", (goal_id, uid)).fetchone()
                    user = db.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                    if not goal or goal["saved_cents"] + amount > goal["target_cents"]:
                        db.rollback()
                        flash("That contribution would exceed the goal target.", "error")
                    elif not within_account_limits(db, uid, amount):
                        db.rollback()
                        flash("Your daily or monthly outgoing limit would be exceeded.", "error")
                    elif user["balance_cents"] < amount:
                        db.rollback()
                        flash("Insufficient available balance for this contribution.", "error")
                    else:
                        db.execute("UPDATE users SET balance_cents=balance_cents-? WHERE id=?", (amount, uid))
                        db.execute("UPDATE savings_goals SET saved_cents=saved_cents+? WHERE id=?", (amount, goal_id))
                        ref = "NX" + secrets.token_hex(7).upper()
                        db.execute("INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,created_at) VALUES(?,NULL,?,?,?,?)",
                                   (uid, amount, ref, "Savings goal contribution: " + goal["goal_name"], utc_now()))
                        add_notice(db, uid, "Savings contribution added", f"{money(amount)} added to {goal['goal_name']}.")
                        flash("Savings goal contribution added.", "success")
        elif action == "delete_goal":
            with db_session() as db:
                goal = db.execute("SELECT * FROM savings_goals WHERE id=? AND user_id=?", (request.form.get("goal_id"), uid)).fetchone()
                if goal and goal["saved_cents"]:
                    db.execute("UPDATE users SET balance_cents=balance_cents+? WHERE id=?", (goal["saved_cents"], uid))
                    ref = "NX" + secrets.token_hex(7).upper()
                    db.execute("INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,created_at) VALUES(NULL,?,?,?,?,?)",
                               (uid, goal["saved_cents"], ref, "Savings goal returned: " + goal["goal_name"], utc_now()))
                    add_notice(db, uid, "Savings goal closed", f"{money(goal['saved_cents'])} was returned to your available balance.")
                db.execute("DELETE FROM savings_goals WHERE id=? AND user_id=?", (request.form.get("goal_id"), uid))
            flash("Savings goal removed. Any saved amount was returned to your available balance.", "success")
        elif action == "beneficiary":
            name = request.form.get("recipient_name", "").strip()[:80]
            account = request.form.get("account_number", "").strip()
            with db_session() as db:
                recipient = db.execute("SELECT id FROM users WHERE account_number=?", (account,)).fetchone()
                if not name or not recipient or recipient["id"] == uid:
                    flash("Enter a valid name and another NEXORA account number.", "error")
                else:
                    try:
                        db.execute("INSERT INTO beneficiaries(user_id,recipient_name,account_number,created_at) VALUES(?,?,?,?)",
                                   (uid, name, account, utc_now()))
                        flash("Beneficiary saved.", "success")
                    except sqlite3.IntegrityError:
                        flash("That beneficiary is already saved.", "error")
        elif action == "delete_beneficiary":
            with db_session() as db:
                db.execute("DELETE FROM beneficiaries WHERE id=? AND user_id=?", (request.form.get("beneficiary_id"), uid))
            flash("Beneficiary removed.", "success")
        elif action == "schedule":
            account = request.form.get("account_number", "").strip()
            amount = parse_amount(request.form.get("amount", ""))
            execute_on = request.form.get("execute_on", "").strip()
            note = request.form.get("note", "").strip()[:100]
            try:
                run_date = date.fromisoformat(execute_on)
                valid_date = run_date > date.today()
            except ValueError:
                valid_date = False
            with db_session() as db:
                recipient = db.execute("SELECT id FROM users WHERE account_number=?", (account,)).fetchone()
                if not re.fullmatch(r"\d{10}", account) or not recipient or recipient["id"] == uid or amount is None or not valid_date:
                    flash("Enter a valid recipient, amount and future date.", "error")
                else:
                    db.execute("INSERT INTO scheduled_transfers(user_id,account_number,amount_cents,note,execute_on,created_at) VALUES(?,?,?,?,?,?)",
                               (uid, account, amount, note, execute_on, utc_now()))
                    add_notice(db, uid, "Transfer scheduled", f"A transfer of {money(amount)} is scheduled for {execute_on}.")
                    flash("Transfer scheduled. It will be processed when you next access NEXORA on or after the selected date.", "success")
        elif action == "limits":
            daily = parse_amount(request.form.get("daily_limit", ""))
            monthly = parse_amount(request.form.get("monthly_limit", ""))
            if daily is None or monthly is None or daily > monthly:
                flash("Enter valid limits. The monthly limit must be at least the daily limit.", "error")
            else:
                with db_session() as db:
                    db.execute("UPDATE account_limits SET daily_limit_cents=?,monthly_limit_cents=? WHERE user_id=?",
                               (daily, monthly, uid))
                flash("Account limits updated.", "success")
        elif action == "support":
            subject = request.form.get("subject", "").strip()[:100]
            message = request.form.get("message", "").strip()[:2000]
            if not subject or len(message) < 10:
                flash("Enter a subject and a message of at least 10 characters.", "error")
            else:
                with db_session() as db:
                    db.execute("INSERT INTO support_requests(user_id,subject,message,created_at) VALUES(?,?,?,?)",
                               (uid, subject, message, utc_now()))
                    add_notice(db, uid, "Support request received", "Your message has been saved in your support centre.")
                flash("Your support request has been submitted.", "success")
        return redirect(url_for("features"))
    with db_session() as db:
        goals = db.execute("SELECT * FROM savings_goals WHERE user_id=? ORDER BY id DESC", (uid,)).fetchall()
        beneficiaries = db.execute("SELECT * FROM beneficiaries WHERE user_id=? ORDER BY id DESC", (uid,)).fetchall()
        schedules = db.execute("SELECT * FROM scheduled_transfers WHERE user_id=? ORDER BY id DESC LIMIT 10", (uid,)).fetchall()
        limits = db.execute("SELECT * FROM account_limits WHERE user_id=?", (uid,)).fetchone()
        tickets = db.execute("SELECT * FROM support_requests WHERE user_id=? ORDER BY id DESC LIMIT 5", (uid,)).fetchall()
        month_start = datetime.now(timezone.utc).strftime("%Y-%m-01T00:00:00")
        spend = db.execute("SELECT COALESCE(SUM(amount_cents),0) AS total FROM transactions WHERE sender_id=? AND created_at>=?", (uid, month_start)).fetchone()["total"]
        received = db.execute("SELECT COALESCE(SUM(amount_cents),0) AS total FROM transactions WHERE receiver_id=? AND created_at>=?", (uid, month_start)).fetchone()["total"]
        now_utc = datetime.now(timezone.utc)
        spending_months = []
        for offset in range(5, -1, -1):
            month_index = now_utc.year * 12 + now_utc.month - 1 - offset
            year, month_zero = divmod(month_index, 12)
            month = month_zero + 1
            next_year, next_month = (year + 1, 1) if month == 12 else (year, month + 1)
            period_start = f"{year:04d}-{month:02d}-01T00:00:00"
            period_end = f"{next_year:04d}-{next_month:02d}-01T00:00:00"
            totals = db.execute("""
                SELECT COALESCE(SUM(CASE WHEN sender_id=? THEN amount_cents ELSE 0 END),0) AS spent,
                       COALESCE(SUM(CASE WHEN receiver_id=? THEN amount_cents ELSE 0 END),0) AS received
                FROM transactions
                WHERE (sender_id=? OR receiver_id=?) AND created_at>=? AND created_at<?
            """, (uid, uid, uid, uid, period_start, period_end)).fetchone()
            spending_months.append({
                "label": datetime(year, month, 1).strftime("%b"),
                "spent": totals["spent"],
                "received": totals["received"],
            })
    with db_session() as db:
        savings_balance = db.execute("SELECT COALESCE(balance_cents,0) FROM savings_accounts WHERE user_id=?", (uid,)).fetchone()
    savings_balance = savings_balance[0] if savings_balance else 0
    chart_max = max([max(item["spent"], item["received"]) for item in spending_months] or [0]) or 1
    return render_template("features.html", savings_balance=savings_balance, goals=goals, beneficiaries=beneficiaries, schedules=schedules,
                           limits=limits, tickets=tickets, spend=spend, received=received,
                           spending_months=spending_months, chart_max=chart_max, today=date.today().isoformat())


@app.get("/notifications")
@login_required
def notifications():
    with db_session() as db:
        # Backfill a single notification for every existing account transaction.
        # This brings manually entered historical activity into the notification
        # centre without changing balances or transaction records.
        activity = db.execute("""
            SELECT t.*, s.full_name AS sender_name, r.full_name AS receiver_name
            FROM transactions t
            LEFT JOIN users s ON s.id=t.sender_id
            LEFT JOIN users r ON r.id=t.receiver_id
            WHERE t.sender_id=? OR t.receiver_id=?
            ORDER BY t.created_at ASC, t.id ASC
        """, (g.user["id"], g.user["id"])).fetchall()
        for tx in activity:
            incoming = tx["receiver_id"] == g.user["id"]
            amount_text = money(tx["amount_cents"])
            account_label = "savings" if tx["account_type"] == "savings" else "current"
            description = (tx["description"] or "Account transaction").strip()
            reference = tx["reference"]
            lower_description = description.lower()
            if incoming and tx["sender_id"]:
                title = "Transfer received"
                body = f"{amount_text} was received from {tx['sender_name'] or 'another NEXORA account'} and posted to your {account_label} account."
            elif incoming and "wire" in lower_description:
                title = "Incoming wire received"
                body = f"A wire credit of {amount_text} was recorded in your {account_label} account. Details: {description}."
            elif incoming and "ach" in lower_description:
                title = "ACH credit received"
                body = f"An ACH credit of {amount_text} was recorded in your {account_label} account. Details: {description}."
            elif incoming:
                title = "Account credited"
                body = f"A credit of {amount_text} was posted to your {account_label} account. Details: {description}."
            elif tx["receiver_id"]:
                title = "Transfer sent"
                body = f"A transfer of {amount_text} was sent to {tx['receiver_name'] or 'another NEXORA account'}. Details: {description}."
            elif "withdraw" in lower_description or "cash withdrawal" in lower_description:
                title = "Cash withdrawal recorded"
                body = f"A withdrawal of {amount_text} was recorded from your {account_label} account."
            elif "card" in lower_description or "debit card" in lower_description:
                title = "Card payment recorded"
                body = f"A card payment of {amount_text} was recorded against your {account_label} account. Details: {description}."
            elif "bill" in lower_description or "utility" in lower_description:
                title = "Bill payment recorded"
                body = f"A bill payment of {amount_text} was recorded from your {account_label} account. Details: {description}."
            elif "scheduled" in lower_description:
                title = "Scheduled payment recorded"
                body = f"A scheduled payment of {amount_text} was recorded from your {account_label} account. Details: {description}."
            elif "savings" in lower_description:
                title = "Savings activity recorded"
                body = f"{description}: {amount_text} was recorded against your account."
            else:
                title = "Payment recorded"
                body = f"A payment of {amount_text} was recorded from your {account_label} account. Details: {description}."
            body += f" Reference: {reference}."
            # Existing transaction-generated notices already cover recent actions.
            # Avoid duplicating one when the same amount was notified in the same minute.
            already_notified = db.execute("""
                SELECT 1 FROM notifications
                WHERE user_id=? AND transaction_id IS NULL
                  AND substr(created_at,1,16)=substr(?,1,16)
                  AND instr(body,?)>0 LIMIT 1
            """, (g.user["id"], tx["created_at"], amount_text)).fetchone()
            if not already_notified:
                db.execute("""
                    INSERT OR IGNORE INTO notifications(user_id,title,body,created_at,transaction_id)
                    VALUES(?,?,?,?,?)
                """, (g.user["id"], title, body, tx["created_at"], tx["id"]))
        # Add one-time service, security and feature-update notices for existing accounts.
        add_notice_once(db, g.user["id"], "Offers & updates",
                        "Explore NEXORA features including savings goals, scheduled transfers and account statements. These are simulator features; no real-world financial offer or reward is attached.")
        add_notice_once(db, g.user["id"], "Account security reminder",
                        "Review your recent sign-ins in Security and change your password if you notice activity you do not recognise.")
        add_notice_once(db, g.user["id"], "Statements & records",
                        "Your account activity can be reviewed in Transactions, and available activity statements can be generated from the statements option.")
        profile_fields = ("phone_number", "country", "date_of_birth", "address_line", "city", "state_region", "postal_code")
        if any(not g.user[field] for field in profile_fields):
            add_notice_once(db, g.user["id"], "Profile review",
                            "Some profile details are incomplete. Review your profile information to keep your NEXORA simulator account details up to date.")
        # Add a one-time account welcome notice if this account has no notices at all.
        has_any_notice = db.execute("SELECT 1 FROM notifications WHERE user_id=? LIMIT 1", (g.user["id"],)).fetchone()
        if not has_any_notice:
            db.execute("INSERT INTO notifications(user_id,title,body,created_at) VALUES(?,?,?,?)",
                       (g.user["id"], "Welcome to NEXORA", "Your NEXORA simulator account is ready. Explore your account overview, activity and account tools.", g.user["created_at"]))
        # One-time presentation seed: distribute up to 32 unread notices across the
        # full timeline so read and unread items appear naturally interspersed.
        unread_seed_key = f"nexora-notifications-mixed-32-user-{g.user['id']}-v2"
        unread_seeded = db.execute(
            "SELECT 1 FROM system_balance_seeds WHERE seed_key=?", (unread_seed_key,)
        ).fetchone()
        if not unread_seeded:
            db.execute("UPDATE notifications SET is_read=1 WHERE user_id=?", (g.user["id"],))
            notice_ids = [row["id"] for row in db.execute(
                "SELECT id FROM notifications WHERE user_id=? ORDER BY created_at DESC, id DESC",
                (g.user["id"],)
            ).fetchall()]
            count = min(32, len(notice_ids))
            selected_ids = []
            if count == 1:
                selected_ids = [notice_ids[0]]
            elif count > 1:
                selected_ids = [notice_ids[round(i * (len(notice_ids) - 1) / (count - 1))] for i in range(count)]
            if selected_ids:
                placeholders = ",".join("?" for _ in selected_ids)
                db.execute(
                    f"UPDATE notifications SET is_read=0 WHERE user_id=? AND id IN ({placeholders})",
                    [g.user["id"], *selected_ids],
                )
            db.execute(
                "INSERT INTO system_balance_seeds(seed_key,user_id,balance_cents,applied_at) VALUES(?,?,0,?)",
                (unread_seed_key, g.user["id"], utc_now()),
            )
        rows = db.execute("SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC, id DESC LIMIT 150", (g.user["id"],)).fetchall()
        unread_count = db.execute("SELECT COUNT(*) FROM notifications WHERE user_id=? AND is_read=0", (g.user["id"],)).fetchone()[0]
    return render_template("notifications.html", notifications=rows, unread_count=unread_count)


@app.post("/notifications/<int:notification_id>/read")
@login_required
def mark_notification_read(notification_id):
    with db_session() as db:
        db.execute("UPDATE notifications SET is_read=1 WHERE id=? AND user_id=?",
                   (notification_id, g.user["id"]))
    return redirect(url_for("notifications"))


@app.post("/notifications/read-all")
@login_required
def mark_all_notifications_read():
    with db_session() as db:
        db.execute("UPDATE notifications SET is_read=1 WHERE user_id=?", (g.user["id"],))
    return redirect(url_for("notifications"))


@app.route("/security", methods=["GET", "POST"])
@login_required
def security():
    if request.method == "POST":
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        if not check_password_hash(g.user["password_hash"], current):
            flash("Your current password is incorrect.", "error")
        elif len(new) < 10 or new != confirm:
            flash("Use at least 10 characters and make sure both new passwords match.", "error")
        else:
            with db_session() as db:
                db.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), g.user["id"]))
                add_notice(db, g.user["id"], "Password updated", "Your account password was changed.")
            flash("Password updated successfully.", "success")
            return redirect(url_for("security"))
    fields = ["full_name", "email", "phone_number", "country", "date_of_birth", "address_line", "city", "state_region", "postal_code"]
    completed = sum(1 for field in fields if g.user[field])
    with db_session() as db:
        login_history = db.execute(
            "SELECT created_at, user_agent FROM login_events WHERE user_id=? ORDER BY id DESC LIMIT 10",
            (g.user["id"],),
        ).fetchall()
    return render_template("security.html", completed=completed, total=len(fields), login_history=login_history)


@app.get("/statements")
@login_required
def statements():
    selected_month = request.args.get("month", "").strip()
    if selected_month:
        try:
            datetime.strptime(selected_month, "%Y-%m")
        except ValueError:
            flash("Choose a valid statement month.", "error")
            return redirect(url_for("transactions"))
    query = """SELECT t.*,s.full_name AS sender_name,r.full_name AS receiver_name
               FROM transactions t LEFT JOIN users s ON s.id=t.sender_id LEFT JOIN users r ON r.id=t.receiver_id
               WHERE (t.sender_id=? OR t.receiver_id=?)"""
    params = [g.user["id"], g.user["id"]]
    if selected_month:
        query += " AND substr(t.created_at,1,7)=?"
        params.append(selected_month)
    query += " ORDER BY t.id DESC LIMIT 500"
    with db_session() as db:
        rows = db.execute(query, params).fetchall()
    output = BytesIO()
    pdf = canvas.Canvas(output, pagesize=letter)
    width, height = letter
    y = height - 55
    pdf.setFont("Helvetica-Bold", 18); pdf.drawString(48, y, "NEXORA BANK")
    y -= 22; pdf.setFont("Helvetica", 10)
    statement_label = selected_month if selected_month else "All available activity"
    pdf.drawString(48, y, "Account activity statement · USD · " + statement_label)
    y -= 18; pdf.drawString(48, y, "Account holder: " + g.user["full_name"][:70])
    y -= 14; pdf.drawString(48, y, "Account number: " + g.user["account_number"])
    y -= 24; pdf.setFont("Helvetica-Bold", 9); pdf.drawString(48, y, "DATE / DESCRIPTION"); pdf.drawRightString(width-48, y, "AMOUNT")
    pdf.setFont("Helvetica", 8); y -= 15
    if not rows:
        pdf.drawString(48, y, "No account activity was recorded for this period.")
        y -= 13
    for tx in rows:
        if y < 55:
            pdf.showPage(); y = height - 55; pdf.setFont("Helvetica", 8)
        incoming = tx["receiver_id"] == g.user["id"]
        label = ("Credit · " + (tx["sender_name"] or tx["description"])) if incoming else ("Debit · " + (tx["receiver_name"] or tx["description"]))
        pdf.drawString(48, y, (tx["created_at"][:10] + " · " + label)[:90])
        pdf.drawRightString(width-48, y, ("+" if incoming else "-") + money(tx["amount_cents"]))
        y -= 13
    y -= 10; pdf.setFont("Helvetica-Oblique", 8)
    pdf.drawString(48, max(y, 35), "Illustrative account simulator statement. Not a bank-issued financial statement.")
    pdf.save(); output.seek(0)
    from flask import send_file
    filename = "nexora-statement-" + (selected_month or "all-activity") + ".pdf"
    return send_file(output, mimetype="application/pdf", as_attachment=True, download_name=filename)


@app.route("/admin", methods=["GET", "POST"])
@admin_required
def admin_dashboard():
    if request.method == "POST":
        target_raw = request.form.get("user_id", "").strip()
        account_type = request.form.get("account_type", "current")
        raw_amount = request.form.get("amount", "").strip().replace(",", "").replace("$", "")
        try:
            amount_decimal = Decimal(raw_amount)
            if not amount_decimal.is_finite() or amount_decimal <= 0 or amount_decimal > Decimal("1000000000"):
                raise InvalidOperation
            amount_decimal = amount_decimal.quantize(Decimal("0.01"))
            amount_cents = int(amount_decimal * 100)
        except (InvalidOperation, ValueError):
            amount_cents = None
        if not target_raw.isdigit() or amount_cents is None or account_type not in ("current", "savings"):
            flash("Choose a customer, account type and valid positive amount.", "error")
            return redirect(url_for("admin_dashboard"))
        with db_session() as db:
            db.execute("BEGIN IMMEDIATE")
            target = db.execute("SELECT id, full_name, email FROM users WHERE id=?", (int(target_raw),)).fetchone()
            if target is None:
                db.rollback()
                flash("That customer account could not be found.", "error")
                return redirect(url_for("admin_dashboard"))
            if account_type == "savings":
                db.execute("INSERT OR IGNORE INTO savings_accounts(user_id,balance_cents) VALUES(?,0)", (target["id"],))
                db.execute("UPDATE savings_accounts SET balance_cents=balance_cents+? WHERE user_id=?", (amount_cents, target["id"]))
            else:
                db.execute("UPDATE users SET balance_cents=balance_cents+? WHERE id=?", (amount_cents, target["id"]))
            reference = "NX" + secrets.token_hex(7).upper()
            db.execute(
                "INSERT INTO transactions(sender_id,receiver_id,amount_cents,reference,description,account_type,created_at) VALUES(NULL,?,?,?,?,?,?)",
                (target["id"], amount_cents, reference, "Administrator balance top-up", account_type, utc_now()),
            )
            add_notice(db, target["id"], "Account credited", f"A credit of {money(amount_cents)} was posted to your NEXORA {account_type} account. Reference: {reference}.")
        flash(f"{money(amount_cents)} added to {target['full_name']}'s {account_type} account.", "success")
        return redirect(url_for("admin_dashboard"))
    search = request.args.get("q", "").strip()[:80]
    with db_session() as db:
        stats = db.execute("""
            SELECT COUNT(*) AS customers,
                   COALESCE(SUM(balance_cents),0) AS current_total
            FROM users
        """).fetchone()
        savings_total = db.execute("SELECT COALESCE(SUM(balance_cents),0) FROM savings_accounts").fetchone()[0]
        sql = """SELECT u.id,u.full_name,u.email,u.account_number,u.balance_cents,u.created_at,u.is_admin,
                 COALESCE(sa.balance_cents,0) AS savings_cents
                 FROM users u LEFT JOIN savings_accounts sa ON sa.user_id=u.id"""
        params = []
        if search:
            sql += " WHERE u.full_name LIKE ? OR u.email LIKE ? OR u.account_number LIKE ?"
            term = "%" + search + "%"
            params = [term, term, term]
        sql += " ORDER BY u.id DESC LIMIT 200"
        customers = db.execute(sql, params).fetchall()
        recent = db.execute("""
            SELECT t.*,u.full_name AS customer_name,u.email AS customer_email
            FROM transactions t JOIN users u ON u.id=COALESCE(t.receiver_id,t.sender_id)
            ORDER BY t.id DESC LIMIT 30
        """).fetchall()
        admins = db.execute("SELECT email FROM users WHERE is_admin=1 ORDER BY email").fetchall()
    return render_template("admin_dashboard.html", stats=stats, savings_total=savings_total,
                           customers=customers, recent=recent, admins=admins, search=search)


@app.get("/health")
def health():
    return {"status": "ok", "app": "NEXORA BANK"}


init_db()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)