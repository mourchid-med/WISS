from wiss_app.services.db_service import get_connection


def get_security_score_trend(limit=20):
    """Évolution du score moyen global sur les N derniers cycles de scan."""
    with get_connection() as conn:
        rows = conn.execute('''
            SELECT
                strftime('%H:%M:%S', timestamp) as time_label,
                AVG(security_score) as avg_score,
                SUM(is_anomaly) as total_anomalies
            FROM wifi_scans
            GROUP BY timestamp
            ORDER BY id DESC
            LIMIT ?
        ''', (limit,)).fetchall()

    # Inverser pour l'ordre chronologique (gauche -> droite sur le graphique)
    data = list(reversed(rows))

    return {
        'labels': [r['time_label'] for r in data],
        'scores': [round(r['avg_score'], 1) if r['avg_score'] else 100 for r in data],
        'anomalies': [r['total_anomalies'] for r in data],
    }


def get_security_stats():
    """Statistiques globales cumulées pour le rapport exécutif."""
    with get_connection() as conn:
        ssids = conn.execute(
            "SELECT COUNT(DISTINCT ssid) as unique_ssids FROM wifi_scans"
        ).fetchone()['unique_ssids']

        alerts = conn.execute(
            "SELECT COUNT(*) as total_alerts FROM wifi_scans WHERE is_anomaly = 1"
        ).fetchone()['total_alerts']

    return {
        'unique_ssids_count': ssids,
        'total_anomalies_logged': alerts,
    }
