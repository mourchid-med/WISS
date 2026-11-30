"""
alert_manager.py — Transforme les anomalies brutes détectées
(anomaly_detector.py + ml_model.py) en alertes qualifiées avec un niveau
de sévérité, les persiste via alerts_repository, et fournit l'historique
au frontend / à l'export PDF.

Ne remplace ni le Z-score par SSID ni la détection de doublon SSID — il
consomme leurs résultats (champ `anomalies` déjà présent sur chaque
réseau) et y ajoute une couche de classification.

log_alert_and_emit() ajoutée ici : elle manquait dans l'ancien module
alors que wifi_monitor.py l'appelait déjà (bug latent — jamais levé car
la fonction n'était jamais réellement exécutée avant la migration).
"""

import time

from extensions import socketio
from wiss_app.repositories.alerts_repository import (
    init_alerts_table,
    insert_alert,
    get_recent_alerts,
)

SEVERITY_MAP = {
    "EVIL_TWIN_UNAUTHORIZED_BSSID": "CRITICAL",
    "EVIL_TWIN_DUPLICATE_SSID": "CRITICAL",
    "EVIL_TWIN_SIMULATED_DEMO": "CRITICAL",
    "ML_ANOMALY_ISOLATION_FOREST": "WARNING",
}

__all__ = [
    "init_alerts_table",
    "process_scan",
    "get_recent_alerts",
    "log_alert_and_emit",
]


def _severity_for(anomaly_label):
    if anomaly_label.startswith("SIGNAL_ANOMALY_ZSCORE"):
        return "WARNING"
    return SEVERITY_MAP.get(anomaly_label, "INFO")


def process_scan(networks):
    """
    Parcourt les réseaux d'un scan déjà analysé (champ `anomalies` rempli),
    journalise chaque anomalie comme une alerte qualifiée, et renvoie la
    liste des alertes du cycle (pour le push WebSocket en direct).
    """
    cycle_alerts = []

    for net in networks:
        for anomaly_label in net.get("anomalies", []):
            severity = _severity_for(anomaly_label)
            insert_alert(net["ssid"], net["bssid"], anomaly_label, severity)
            cycle_alerts.append({
                "time": time.strftime("%H:%M:%S"),
                "ssid": net["ssid"],
                "bssid": net["bssid"],
                "type": anomaly_label,
                "severity": severity,
            })

    return cycle_alerts


def log_alert_and_emit(alert_data):
    """
    Journalise une alerte "système" (ex : instabilité Wi-Fi détectée par
    wifi_monitor.py, qui ne provient pas du pipeline de scan classique)
    et la pousse en direct au frontend via SocketIO.
    """
    ssid = alert_data.get("ssid", "N/A")
    bssid = alert_data.get("target", alert_data.get("bssid", "N/A"))
    anomaly_type = alert_data.get("type", "SYSTEM_ALERT")
    severity = str(alert_data.get("level") or alert_data.get("severity") or "WARNING").upper()

    insert_alert(ssid, bssid, anomaly_type, severity)

    # Nom d'événement 'new_alert' choisi pour matcher templates/system_monitor.html,
    # qui écoutait déjà ce nom (mais ne recevait jamais rien avant cette migration,
    # faute d'émission côté serveur).
    socketio.emit("new_alert", {
        "time": time.strftime("%H:%M:%S"),
        "ssid": ssid,
        "bssid": bssid,
        "type": anomaly_type,
        "severity": severity,
        "message": alert_data.get("message", ""),
    })
