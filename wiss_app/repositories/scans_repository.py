"""
scans_repository.py — remplace database.py.

Toutes les requêtes SQL touchant la table `wifi_scans` vivent ici et
UNIQUEMENT ici. Utilise db_service.get_connection() (WAL + busy_timeout).
"""

from wiss_app.services.db_service import get_connection


def init_db():
    with get_connection() as conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS wifi_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                ssid TEXT,
                bssid TEXT,
                signal_dbm INTEGER,
                signal_percent INTEGER,
                frequency_mhz REAL,
                akm TEXT,
                cipher TEXT,
                security_score INTEGER,
                is_anomaly INTEGER DEFAULT 0,
                anomaly_type TEXT DEFAULT '',
                pos_x INTEGER,
                pos_y INTEGER,
                rssi INTEGER
            )
        ''')


def save_scan_results(scan_results):
    """Historique réel uniquement — n'insère jamais les réseaux de démo/simulation."""
    if not scan_results:
        return
    with get_connection() as conn:
        conn.executemany('''
            INSERT INTO wifi_scans
                (ssid, bssid, signal_dbm, signal_percent, frequency_mhz,
                 akm, cipher, security_score, is_anomaly, anomaly_type)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', [
            (
                net['ssid'], net['bssid'], net['signal_dbm'], net['signal_percent'],
                net['frequency_mhz'], net['akm'], net['cipher'], net['score'],
                1 if net['anomalies'] else 0, ", ".join(net['anomalies']),
            )
            for net in scan_results
        ])


def save_heatmap_point(pos_x, pos_y, networks):
    """Enregistre un point de la heatmap avec les réseaux détectés à cette position."""
    if not networks:
        return
    with get_connection() as conn:
        conn.executemany('''
            INSERT INTO wifi_scans (ssid, bssid, rssi, security_score, pos_x, pos_y)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', [
            (
                net.get('ssid', 'Inconnu'),
                net.get('bssid', ''),
                int(net.get('rssi') if net.get('rssi') is not None else net.get('signal', -70)),
                int(net.get('score', 100)),
                int(pos_x),
                int(pos_y),
            )
            for net in networks
        ])


def get_heatmap_points():
    with get_connection() as conn:
        rows = conn.execute('''
            SELECT pos_x, pos_y, AVG(rssi) as avg_rssi
            FROM wifi_scans
            WHERE pos_x IS NOT NULL AND pos_y IS NOT NULL
            GROUP BY pos_x, pos_y
        ''').fetchall()

    points = []
    for r in rows:
        raw_rssi = r['avg_rssi'] if r['avg_rssi'] is not None else -80
        intensity = min(100, max(10, int(2 * (raw_rssi + 100))))
        points.append({'x': int(r['pos_x']), 'y': int(r['pos_y']), 'value': intensity})
    return points


def get_ssid_signal_history(ssid):
    with get_connection() as conn:
        rows = conn.execute('''
            SELECT signal_dbm FROM wifi_scans
            WHERE ssid = ? AND ssid != '[SSID CACHE]'
            ORDER BY timestamp DESC LIMIT 50
        ''', (ssid,)).fetchall()
    return [row['signal_dbm'] for row in rows]


def get_average_score_before(timestamp):
    with get_connection() as conn:
        row = conn.execute(
            "SELECT AVG(security_score) as avg_score FROM wifi_scans WHERE timestamp <= ?",
            (timestamp,),
        ).fetchone()
    return int(row['avg_score']) if row and row['avg_score'] is not None else 100
