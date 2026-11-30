from flask import Blueprint, render_template, jsonify

from wiss_app.services.state import state
from wiss_app.core.scanning.scanner import is_simulation_mode

networks_bp = Blueprint('networks', __name__)


@networks_bp.route('/networks')
def networks_view():
    return render_template('networks.html')


@networks_bp.route('/api/networks/latest')
def api_networks_latest():
    """
    Renvoie le dernier scan connu en mémoire (avant même le premier tick
    WebSocket) pour que la page affiche immédiatement quelque chose au
    chargement plutôt qu'un tableau vide pendant SCAN_INTERVAL secondes.
    """
    networks, global_score = state.snapshot_scan()
    anomalies_count = sum(1 for n in networks if n.get('anomalies'))
    return jsonify({
        'networks': networks,
        'global_score': global_score,
        'networks_count': len(networks),
        'anomalies_count': anomalies_count,
        'simulation_mode': is_simulation_mode(),
    })
