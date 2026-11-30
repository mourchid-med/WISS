"""
scan_service.py — Orchestration des threads de fond (remplace
background_scanner() qui vivait directement dans app.py, avec les globals
latest_networks / latest_global_score / _pending_demo_injection remplacés
par services/state.py).
"""

import threading
import time

from config import SCAN_INTERVAL
from wiss_app.core.scanning.scanner import scan_wifi, is_simulation_mode
from wiss_app.core.scanning.scenario_simulator import inject_evil_twin_demo
from wiss_app.core.scanning.wifi_monitor import monitor_wifi_instability
from wiss_app.core.alerting import alert_manager
from wiss_app.core.alerting.email_notifier import send_alert_email
from wiss_app.core.analysis.trend_analyzer import get_security_score_trend
from wiss_app.repositories.scans_repository import save_scan_results
from wiss_app.services.state import state
from wiss_app.services.arp_monitor_service import start_arp_monitor
from wiss_app.services.device_enrichment_service import start_device_enrichment
from wiss_app.services.port_scan_service import start_initial_scan_delayed


def _run_scan_cycle(socketio):
    networks = scan_wifi()
    save_scan_results(networks)  # historique réel uniquement
    cycle_alerts = alert_manager.process_scan(networks)

    display_networks = networks
    if state.consume_demo_injection():
        display_networks = inject_evil_twin_demo(networks)
        demo_alerts = alert_manager.process_scan([display_networks[-1]])
        cycle_alerts += demo_alerts

    # --- Notifications email en temps réel (avec anti-spam intégré) ---
    for alert in cycle_alerts:
        try:
            send_alert_email(alert)
        except Exception as email_err:
            print(f"[ERROR Email Dispatch] {email_err}")

    if display_networks:
        global_score = int(sum(n['score'] for n in display_networks) / len(display_networks))
        anomalies_count = sum(1 for n in display_networks if n['anomalies'])
    else:
        global_score = 100
        anomalies_count = 0

    # Sauvegarde en mémoire pour l'exportation PDF
    state.update_scan(networks, global_score)

    trends = get_security_score_trend(limit=15)

    payload = {
        'timestamp': time.strftime('%H:%M:%S'),
        'global_score': global_score,
        'anomalies_count': anomalies_count,
        'networks_count': len(display_networks),
        'networks': display_networks,
        'trends': trends,
        'alerts': cycle_alerts,
        'simulation_mode': is_simulation_mode(),
    }

    socketio.emit('wifi_update', payload)


def background_scanner(socketio):
    """Boucle de scan continue, poussant les résultats + tendances au frontend."""
    while True:
        try:
            _run_scan_cycle(socketio)
        except Exception as e:
            print(f"[ERROR Scanner] {e}")
        time.sleep(SCAN_INTERVAL)


def start_background_threads(socketio):
    """Démarre les threads de fond (scanner + monitoring Wi-Fi + surveillance ARP) en mode daemon."""
    scan_thread = threading.Thread(target=background_scanner, args=(socketio,), daemon=True)
    scan_thread.start()

    wifi_thread = threading.Thread(target=monitor_wifi_instability, daemon=True)
    wifi_thread.start()

    start_arp_monitor()  # gère elle-même son absence de dépendances (Scapy) sans jamais bloquer le reste
    start_device_enrichment()  # thread lent, résout nom/fabricant des appareils déjà détectés
    start_initial_scan_delayed()  # premier audit de ports automatique, différé de quelques secondes

    return scan_thread, wifi_thread
