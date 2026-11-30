"""
Test manuel d'envoi d'email d'alerte via Brevo.
Nécessite WISS_BREVO_API_KEY, WISS_SENDER_EMAIL, WISS_RECIPIENT_EMAIL
définies en variables d'environnement (voir config.py).

Usage : python scripts/maintenance/test_email.py
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from config import SENDER_EMAIL, RECIPIENT_EMAIL
from wiss_app.core.alerting.email_notifier import send_alert_email

print("=" * 50)
print("🧪 TEST D'ENVOI D'EMAIL D'ALERTE WISS")
print("=" * 50)
print(f"Expéditeur   : {SENDER_EMAIL or '(non configuré)'}")
print(f"Destinataire : {RECIPIENT_EMAIL or '(non configuré)'}")
print("-" * 50)

fake_alert = {
    'type': 'Evil Twin Détecté',
    'level': 'CRITICAL',
    'target': '00:11:22:33:44:55',
    'message': "Point d'accès malveillant simulant un réseau légitime détecté lors du test.",
}

print("[*] Tentative d'envoi de l'email d'alerte...")
send_alert_email(fake_alert)
print("=" * 50)
