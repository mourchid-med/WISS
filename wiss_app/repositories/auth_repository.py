import sqlite3
import datetime
from typing import Optional, List, Dict, Any
from wiss_app.repositories.scans_repository import get_connection

def init_auth_db():
    """Crée les tables d'authentification et d'audit."""
    with get_connection() as conn:
        cursor = conn.cursor()
        # Table admin
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS admin_user (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                password_hash TEXT NOT NULL,
                totp_secret TEXT NOT NULL,
                failed_attempts INTEGER DEFAULT 0,
                lockout_until DATETIME NULL,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        # Table codes de secours
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS backup_codes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code_hash TEXT NOT NULL,
                used INTEGER DEFAULT 0,
                used_at DATETIME NULL
            )
        """)
        # A09: Security Logging - Logs d'audit tenus en BDD SQLite
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_type TEXT NOT NULL,
                ip_address TEXT,
                details TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.commit()

# A09: Fonction d'enregistrement des événements de sécurité
def log_security_event(event_type: str, ip_address: str, details: str = ""):
    init_auth_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        # A03: Requête SQL paramétrée (sécurisée)
        cursor.execute(
            "INSERT INTO audit_logs (event_type, ip_address, details) VALUES (?, ?, ?)",
            (event_type, ip_address, details)
        )
        conn.commit()

def get_admin() -> Optional[Dict[str, Any]]:
    init_auth_db()
    with get_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM admin_user LIMIT 1")
        row = cursor.fetchone()
        return dict(row) if row else None

def save_admin(password_hash: str, totp_secret: str) -> int:
    init_auth_db()
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM admin_user")
        cursor.execute("DELETE FROM backup_codes")
        cursor.execute(
            "INSERT INTO admin_user (password_hash, totp_secret) VALUES (?, ?)",
            (password_hash, totp_secret)
        )
        conn.commit()
        return cursor.lastrowid

def save_backup_codes(code_hashes: List[str]):
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.executemany(
            "INSERT INTO backup_codes (code_hash, used) VALUES (?, 0)",
            [(h,) for h in code_hashes]
        )
        conn.commit()

def get_backup_codes() -> List[Dict[str, Any]]:
    with get_connection() as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM backup_codes WHERE used = 0")
        return [dict(row) for row in cursor.fetchall()]

def mark_backup_code_used(code_id: int):
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE backup_codes SET used = 1, used_at = ? WHERE id = ?",
            (datetime.datetime.now(datetime.timezone.utc), code_id)
        )
        conn.commit()

def update_lockout(failed_attempts: int, lockout_until: Optional[datetime.datetime]):
    """A07: Persistance du verrouillage en BDD (survit aux redémarrages)."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "UPDATE admin_user SET failed_attempts = ?, lockout_until = ?",
            (failed_attempts, lockout_until)
        )
        conn.commit()