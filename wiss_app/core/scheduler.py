"""
scheduler.py — Tâche planifiée pour l'audit périodique automatisé.
"""

from flask_apscheduler import APScheduler
import logging

from config import GATEWAY_IP
from wiss_app.core.alerting.email_notifier import send_alert_email
from wiss_app.core.scanning.port_scanner import scan_host
from wiss_app.core.analysis.port_risk_analyzer import analyze_scan_results

logger = logging.getLogger(__name__)
scheduler = APScheduler()

LAST_POSTURE_SCORE = 100


def scheduled_audit_job():
    """Exécute un scan automatique sur l'IP passerelle et prévient par mail si besoin."""
    global LAST_POSTURE_SCORE
    logger.info(f"[Scheduler] Lancement de l'audit planifié sur {GATEWAY_IP}...")

    try:
        raw_results = scan_host(GATEWAY_IP)
        analysis = analyze_scan_results(raw_results)

        current_score = analysis.get("posture_score", 100)
        critical_count = analysis.get("critical_count", 0)

        # Déclenchement de l'email si le score baisse ou s'il y a un problème critique
        if current_score < LAST_POSTURE_SCORE or critical_count > 0:
            logger.warning(f"[Scheduler] Alerte : score tombé à {current_score}/100 ! Envoi du rapport...")
            send_alert_email(analysis)

        LAST_POSTURE_SCORE = current_score
    except Exception as e:
        logger.error(f"[Scheduler] Erreur lors de l'exécution du scan planifié : {e}")