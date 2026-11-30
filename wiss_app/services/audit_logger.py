"""
wiss_app/services/audit_logger.py — OWASP A09: Security Logging & Monitoring
Journalisation d'audit immuable (Append-Only) pour les événements de sécurité sensibles.
"""

import os
import logging
from datetime import datetime

# Chemin du dossier et du fichier de logs d'audit
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LOG_DIR = os.path.join(BASE_DIR, "logs")
AUDIT_LOG_PATH = os.path.join(LOG_DIR, "security_audit.log")

# Assurer l'existence du dossier logs
os.makedirs(LOG_DIR, exist_ok=True)

# Configuration du logger dédié
audit_logger = logging.getLogger("security_audit")
audit_logger.setLevel(logging.INFO)

# Handler de fichier en mode 'a' (Append-Only) avec encodage UTF-8
file_handler = logging.FileHandler(AUDIT_LOG_PATH, mode='a', encoding='utf-8')
formatter = logging.Formatter(
    '[%(asctime)s] [AUDIT] [%(levelname)s] [IP: %(ip)s] [USER: %(user)s] - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
file_handler.setFormatter(formatter)

# Éviter les doublons si le handler est déjà ajouté
if not audit_logger.handlers:
    audit_logger.addHandler(file_handler)


def log_security_event(event_type: str, message: str, ip_address: str = "127.0.0.1", username: str = "SYSTEM", level: str = "INFO"):
    """
    Enregistre un événement de sécurité immuable.
    
    Exemples d'événements :
    - AUTH_LOGIN_SUCCESS
    - AUTH_LOGIN_FAILED
    - AUTH_2FA_FAILED
    - AUTH_LOGOUT
    - CONFIG_CHANGE
    - ATTACK_DETECTED
    """
    extra = {'ip': ip_address, 'user': username}
    full_message = f"[{event_type}] {message}"

    if level == "WARNING":
        audit_logger.warning(full_message, extra=extra)
    elif level == "ERROR":
        audit_logger.error(full_message, extra=extra)
    elif level == "CRITICAL":
        audit_logger.critical(full_message, extra=extra)
    else:
        audit_logger.info(full_message, extra=extra)