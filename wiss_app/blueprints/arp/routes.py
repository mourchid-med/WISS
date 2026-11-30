from flask import Blueprint, jsonify

import config
from wiss_app.services.state import state
from wiss_app.services.arp_monitor_service import start_active_sweep_async, is_sweep_in_progress

arp_bp = Blueprint('arp', __name__)


@arp_bp.route('/api/arp-table')
def api_arp_table():
    """Instantané de la table ARP observée + statut de la surveillance."""
    snapshot = state.get_arp_snapshot()
    snapshot['flap_window_seconds'] = config.ARP_HOST_FLAP_WINDOW_SECONDS
    snapshot['flap_threshold'] = config.ARP_HOST_FLAP_THRESHOLD
    return jsonify(snapshot)


@arp_bp.route('/api/arp-sweep', methods=['POST'])
def api_arp_sweep():
    """
    Déclenche une sonde ARP active sur le sous-réseau (quelques secondes,
    non-bloquant pour le serveur). Force chaque appareil actif à répondre
    directement, contournant la limite de visibilité passive du Wi-Fi.
    """
    if is_sweep_in_progress():
        return jsonify({'status': 'busy', 'message': 'Une sonde est déjà en cours.'}), 409

    started = start_active_sweep_async()
    if not started:
        return jsonify({'status': 'error', 'message': 'Impossible de démarrer la sonde (Scapy indisponible ?).'}), 503

    return jsonify({'status': 'ok', 'message': 'Sonde ARP active démarrée — les résultats apparaîtront sous quelques secondes.'})

