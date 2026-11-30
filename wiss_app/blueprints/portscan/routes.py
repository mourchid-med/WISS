from flask import Blueprint, render_template, jsonify

from wiss_app.services.state import state
from wiss_app.services.port_scan_service import start_port_scan_async, is_scan_available

portscan_bp = Blueprint('portscan', __name__)


@portscan_bp.route('/portscan')
def portscan_view():
    return render_template('portscan.html')


@portscan_bp.route('/api/portscan/latest')
def api_portscan_latest():
    snapshot = state.get_port_scan_snapshot()
    snapshot['available'] = is_scan_available()
    return jsonify(snapshot)


@portscan_bp.route('/api/portscan/run', methods=['POST'])
def api_portscan_run():
    if not is_scan_available():
        return jsonify({
            'status': 'error',
            'message': "Nmap n'est pas disponible (binaire nmap non installé, ou python-nmap manquant).",
        }), 503

    started = start_port_scan_async()
    if not started:
        return jsonify({'status': 'busy', 'message': 'Un audit est déjà en cours.'}), 409

    return jsonify({'status': 'ok', 'message': 'Audit démarré — résultats sous 10 à 60 secondes selon les ports.'})
