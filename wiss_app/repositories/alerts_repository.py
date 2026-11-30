"""
alerts_repository.py — couche SQL pour la table `alerts`.
Extrait de l'ancien alert_manager.py, qui mélangeait logique métier
(sévérité, formatage) et accès SQLite direct.
"""

from wiss_app.services.db_service import get_connection


def init_alerts_table():
    with get_connection() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                ssid TEXT,
                bssid TEXT,
                anomaly_type TEXT,
                severity TEXT
            )
        ''')


def insert_alert(ssid, bssid, anomaly_type, severity):
    with get_connection() as conn:
        conn.execute('''
            INSERT INTO alerts (ssid, bssid, anomaly_type, severity)
            VALUES (?, ?, ?, ?)
        ''', (ssid, bssid, anomaly_type, severity))


def get_recent_alerts(limit=30):
    with get_connection() as conn:
        rows = conn.execute('''
            SELECT timestamp, ssid, bssid, anomaly_type, severity
            FROM alerts ORDER BY id DESC LIMIT ?
        ''', (limit,)).fetchall()
    return [dict(row) for row in rows]
