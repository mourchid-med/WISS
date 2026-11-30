from flask import Blueprint, render_template, jsonify, request
from wiss_app.services.state import state
from wiss_app.services.honeypot_service import (
    get_honeypot_ports,
    start_honeypot,
    stop_honeypot
)
from wiss_app.services.audit_logger import log_security_event

honeypot_bp = Blueprint('honeypot', __name__)


@honeypot_bp.route('/honeypot')
def honeypot_view():
    """Affiche la page du Honeypot."""
    return render_template('honeypot.html')


@honeypot_bp.route('/api/honeypot/latest', methods=['GET'])
def api_honeypot_latest():
    """Récupère le statut et les dernières captures enregistrées."""
    captures = []
    if hasattr(state, 'get_honeypot_captures'):
        captures = state.get_honeypot_captures(limit=200)
    elif hasattr(state, 'captures'):
        captures = state.captures[-200:]

    return jsonify({
        'status': 'success',
        'ports': get_honeypot_ports(),
        'running': state.get_honeypot_status(),
        'captures': captures,
    })


@honeypot_bp.route('/api/honeypot/start', methods=['POST'])
def api_honeypot_start():
    """Route d'action pour le bouton Démarrer."""
    client_ip = request.remote_addr or "127.0.0.1"
    target_port = 8080
    try:
        start_honeypot(port=target_port)
        
        # Log d'audit lors du démarrage
        log_security_event(
            event_type="HONEYPOT_STARTED",
            message=f"Service Honeypot démarré sur le port {target_port}",
            ip_address=client_ip,
            level="INFO"
        )
        
        return jsonify({
            'status': 'success',
            'message': f'Honeypot démarré avec succès sur le port {target_port}'
        })
    except Exception as e:
        log_security_event(
            event_type="HONEYPOT_START_FAILED",
            message=f"Échec du démarrage du Honeypot : {str(e)}",
            ip_address=client_ip,
            level="ERROR"
        )
        return jsonify({
            'status': 'error',
            'message': f"Erreur lors du démarrage : {str(e)}"
        }), 500


@honeypot_bp.route('/api/honeypot/stop', methods=['POST'])
def api_honeypot_stop():
    """Route d'action pour le bouton Arrêter."""
    client_ip = request.remote_addr or "127.0.0.1"
    try:
        stop_honeypot()
        
        # Log d'audit lors de l'arrêt
        log_security_event(
            event_type="HONEYPOT_STOPPED",
            message="Service Honeypot arrêté",
            ip_address=client_ip,
            level="WARNING"
        )
        
        return jsonify({
            'status': 'success',
            'message': 'Honeypot arrêté avec succès'
        })
    except Exception as e:
        log_security_event(
            event_type="HONEYPOT_STOP_FAILED",
            message=f"Échec de l'arrêt du Honeypot : {str(e)}",
            ip_address=client_ip,
            level="ERROR"
        )
        return jsonify({
            'status': 'error',
            'message': f"Erreur lors de l'arrêt : {str(e)}"
        }), 500