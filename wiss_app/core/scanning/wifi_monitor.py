import subprocess
import time

from wiss_app.core.alerting.email_notifier import send_alert_email
from wiss_app.core.alerting import alert_manager


def check_wlan_status():
    try:
        output = subprocess.check_output("netsh wlan show interfaces", shell=True).decode('utf-8', errors='ignore')
        for line in output.split('\n'):
            if "État" in line or "State" in line:
                return line.split(":")[1].strip()
    except Exception as e:
        print(f"Erreur netsh : {e}")
    return "Inconnu"


def monitor_wifi_instability():
    print("[*] Surveillance de la stabilité Wi-Fi sous Windows activée...")
    disconnect_count = 0
    check_window = 30
    start_time = time.time()

    while True:
        status = check_wlan_status()

        if status in ["Déconnecté", "disconnected", "Associateur", "associating"]:
            disconnect_count += 1
            print(f"⚠️ [Alerte Statut] État Wi-Fi instable : {status} (Anomalie #{disconnect_count})")

        if disconnect_count >= 3:
            print("🚨 [ATTENTION] Forte instabilité réseau détectée !")

            alert_data = {
                'type': 'Instabilité Wi-Fi / DoS Suspecté',
                'level': 'HIGH',
                'target': 'Interface Wi-Fi Locale',
                'message': 'Déconnexions répétées détectées par le sous-système WLAN Windows.',
            }

            # 1. Notification Email
            send_alert_email(alert_data)

            # 2. Intégration Dashboard : journalisation + push WebSocket
            alert_manager.log_alert_and_emit(alert_data)

            disconnect_count = 0

        if time.time() - start_time > check_window:
            disconnect_count = 0
            start_time = time.time()

        time.sleep(2)
