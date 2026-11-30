"""
email_notifier.py — Notification par email via l'API Brevo.

SÉCURITÉ : la clé API, l'expéditeur et le destinataire ne sont plus en dur
dans le code (ils l'étaient dans l'ancien fichier — pensez à révoquer/
régénérer cette clé Brevo puisqu'elle a circulé en clair). Ils viennent
maintenant de config.py, qui les lit depuis des variables d'environnement :

    export WISS_BREVO_API_KEY="votre_cle"
    export WISS_SENDER_EMAIL="expediteur@example.com"
    export WISS_RECIPIENT_EMAIL="destinataire@example.com"

Si ces variables ne sont pas définies, l'envoi d'email est simplement
désactivé (pas de crash) — utile en environnement de dev/démo.
"""

import time

import requests

from config import (
    BREVO_API_KEY,
    SENDER_EMAIL,
    RECIPIENT_EMAIL,
    EMAIL_GLOBAL_COOLDOWN_SECONDS,
)

_last_global_email_time = 0


def send_alert_email(alert):
    """Envoie un email d'alerte via Brevo avec un verrou global anti-spam."""
    global _last_global_email_time

    if not BREVO_API_KEY or not SENDER_EMAIL or not RECIPIENT_EMAIL:
        print("[INFO Email] Notification email désactivée (variables d'environnement manquantes).")
        return

    current_time = time.time()
    time_since_last_global = current_time - _last_global_email_time

    if time_since_last_global < EMAIL_GLOBAL_COOLDOWN_SECONDS:
        remaining = int(EMAIL_GLOBAL_COOLDOWN_SECONDS - time_since_last_global)
        print(f"[INFO Email] Envoi ignoré (anti-spam actif encore {remaining}s).")
        return

    severity = str(alert.get('level') or alert.get('severity') or 'INFO').upper()
    if severity not in ['HIGH', 'CRITICAL', 'DANGER']:
        return

    alert_type = alert.get('type') or alert.get('title') or 'Anomalie Wi-Fi'
    target = alert.get('target') or alert.get('bssid') or alert.get('ssid') or 'Équipement inconnu'
    message = alert.get('message') or alert.get('details') or 'Aucun détail fourni.'

    url = "https://api.brevo.com/v3/smtp/email"
    headers = {
        "accept": "application/json",
        "api-key": BREVO_API_KEY,
        "content-type": "application/json",
    }
    payload = {
        "sender": {"name": "WISS Security", "email": SENDER_EMAIL},
        "to": [{"email": RECIPIENT_EMAIL}],
        "subject": f"🚨 [WISS Alert] Anomalie : {alert_type}",
        "htmlContent": f"""
        <html>
          <body style="font-family: Arial, sans-serif; color: #333; background-color: #f4f4f4; padding: 20px;">
            <div style="max-width: 600px; margin: 0 auto; background: #ffffff; border-radius: 8px; padding: 20px; border-top: 4px solid #ff0055;">
              <h2 style="color: #ff0055; margin-top: 0;">🚨 Alerte de Sécurité Wi-Fi (WISS)</h2>
              <p>Une anomalie importante a été identifiée par le scanner de sécurité.</p>
              <table style="width: 100%; border-collapse: collapse; margin-top: 15px;">
                <tr style="background-color: #f8f9fa;">
                  <td style="padding: 10px; border: 1px solid #ddd; font-weight: bold;">Type d'Alerte</td>
                  <td style="padding: 10px; border: 1px solid #ddd;">{alert_type}</td>
                </tr>
                <tr>
                  <td style="padding: 10px; border: 1px solid #ddd; font-weight: bold;">Niveau de Risque</td>
                  <td style="padding: 10px; border: 1px solid #ddd; color: #ff0055; font-weight: bold;">{severity}</td>
                </tr>
                <tr style="background-color: #f8f9fa;">
                  <td style="padding: 10px; border: 1px solid #ddd; font-weight: bold;">Cible (BSSID/SSID)</td>
                  <td style="padding: 10px; border: 1px solid #ddd;"><code>{target}</code></td>
                </tr>
                <tr>
                  <td style="padding: 10px; border: 1px solid #ddd; font-weight: bold;">Message</td>
                  <td style="padding: 10px; border: 1px solid #ddd;">{message}</td>
                </tr>
              </table>
              <p style="margin-top: 20px; font-size: 0.85em; color: #777;">
                Rappel : pour éviter la saturation, les alertes emails sont temporisées
                à 1 email toutes les {int(EMAIL_GLOBAL_COOLDOWN_SECONDS / 60)} minutes.
              </p>
            </div>
          </body>
        </html>
        """,
    }

    try:
        response = requests.post(url, json=payload, headers=headers, timeout=10)
        if response.status_code in [200, 201]:
            _last_global_email_time = time.time()
            print(f"[+] Email d'alerte envoyé à {RECIPIENT_EMAIL}. Verrouillage {EMAIL_GLOBAL_COOLDOWN_SECONDS}s.")
        else:
            print(f"[ERROR Email API] Code {response.status_code} : {response.text}")
    except Exception as e:
        print(f"[ERROR Email] Échec de la requête : {e}")
