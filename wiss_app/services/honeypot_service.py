import threading
from typing import List, Dict, Any

# Importation du serveur autonome Honeypot
from wiss_app.core.scanning.honeypot_server import HoneypotServer
from wiss_app.services.state import state
from wiss_app.services.audit_logger import log_security_event  # Import du logger d'audit OWASP

# Essai d'import de socketio si présent dans le projet
try:
    from wiss_app.extensions import socketio  # type: ignore
except ImportError:
    socketio = None

_honeypot_instance: HoneypotServer | None = None
_honeypot_thread: threading.Thread | None = None
DEFAULT_PORTS = [8080]


def on_honeypot_capture(event: Dict[str, Any]) -> None:
    """Callback exécuté par HoneypotServer à chaque détection d'intrusion."""
    
    # Extraction des données de l'événement d'intrusion
    attacker_ip = event.get('ip', 'INCONNUE')
    target_port = event.get('port', 8080)
    http_method = event.get('method', 'GET')
    request_path = event.get('path', '/')

    # 1. OWASP A09: Enregistrement dans le journal d'audit immuable (CRITICAL)
    log_security_event(
        event_type="HONEYPOT_TRIGGERED",
        message=f"Intrusion détectée sur le leurre ({http_method} {request_path}) - Port {target_port}",
        ip_address=attacker_ip,
        level="CRITICAL"
    )

    # 2. Mise à jour de l'état global
    if hasattr(state, 'add_honeypot_capture'):
        state.add_honeypot_capture(event)
    elif hasattr(state, 'captures'):
        state.captures.append(event)

    # 3. Notification temps réel Dashboard (si WebSocket est configuré)
    if socketio is not None:
        try:
            socketio.emit('new_alert', {
                'type': 'HONEYPOT',
                'severity': 'CRITICAL',
                'title': '🚨 Détection d\'intrusion Honeypot',
                'source_ip': attacker_ip,
                'port': target_port,
                'user_agent': event.get('user_agent'),
                'method': http_method,
                'path': request_path,
                'timestamp': event.get('timestamp')
            })
        except Exception as e:
            print(f"[Honeypot Service] Erreur émission SocketIO : {e}")


def get_honeypot_ports() -> List[int]:
    """Retourne les ports configurés pour le leurre."""
    return DEFAULT_PORTS


def start_honeypot(port: int = 8080) -> None:
    """Démarre le serveur Honeypot dans un thread séparé."""
    global _honeypot_instance, _honeypot_thread
    
    if _honeypot_instance is not None and _honeypot_instance.is_running():
        print("[Honeypot Service] Serveur déjà actif.")
        return

    _honeypot_instance = HoneypotServer(
        host="0.0.0.0", 
        port=port, 
        on_capture=on_honeypot_capture
    )
    
    _honeypot_thread = threading.Thread(target=_honeypot_instance.start, daemon=True)
    _honeypot_thread.start()
    
    if hasattr(state, 'set_honeypot_status'):
        state.set_honeypot_status(True)
    print(f"[Honeypot Service] Démarré avec succès sur le port {port}.")


def stop_honeypot() -> None:
    """Arrête proprement le serveur Honeypot."""
    global _honeypot_instance
    
    if _honeypot_instance is not None:
        _honeypot_instance.stop()
        _honeypot_instance = None
        if hasattr(state, 'set_honeypot_status'):
            state.set_honeypot_status(False)
        print("[Honeypot Service] Arrêté avec succès.")