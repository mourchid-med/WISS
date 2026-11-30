"""
db_service.py — Point d'accès UNIQUE à la connexion SQLite.

Corrige le principal risque de deadlock de l'ancienne version : chaque
module (app.py, database.py, alert_manager.py...) ouvrait sa propre
connexion sqlite3.connect() sans configuration particulière. Avec 2-3
threads qui écrivent en parallèle (scanner, monitoring Wi-Fi, requêtes
Flask), le mode de journalisation par défaut de SQLite (DELETE) verrouille
la base entière à chaque écriture.

Ce module active :
- PRAGMA journal_mode=WAL : les lecteurs ne bloquent plus les écrivains
  et vice-versa (un seul writer à la fois reste vrai, mais il ne bloque
  plus les lectures concurrentes).
- PRAGMA busy_timeout : si un verrou est pris, SQLite attend au lieu de
  lever immédiatement une exception "database is locked".

Toute la couche `repositories/` passe par `get_connection()`.
"""

import os
import sqlite3
from contextlib import contextmanager

from config import DB_PATH

BUSY_TIMEOUT_MS = 5000


def _ensure_data_dir():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)


@contextmanager
def get_connection():
    """
    Context manager renvoyant une connexion SQLite configurée (WAL + timeout).
    Commit automatique en sortie normale, rollback automatique en cas
    d'exception, fermeture systématique de la connexion.
    """
    _ensure_data_dir()
    conn = sqlite3.connect(DB_PATH, timeout=BUSY_TIMEOUT_MS / 1000)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute(f"PRAGMA busy_timeout={BUSY_TIMEOUT_MS};")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
