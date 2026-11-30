"""
run.py — Point d'entrée unique du serveur WISS.

Démarre le serveur SocketIO, lance les threads d'écoute Wi-Fi/ARP en arrière-plan
et initialise le planificateur d'audit périodique (APScheduler).
"""

import os
from wiss_app import create_app
from extensions import socketio
from wiss_app.services.scan_service import start_background_threads
from wiss_app.services.honeypot_service import start_honeypot

# Import du scheduler et de la tâche planifiée
from wiss_app.core.scheduler import scheduler, scheduled_audit_job

app = create_app()

# --- Configuration d'APScheduler ---
# Audit planifié toutes les 24 heures (ajustable via app.config)
app.config['JOBS'] = [{
    'id': 'job_daily_audit',
    'func': scheduled_audit_job,
    'trigger': 'interval',
    'hours': 24
}]
app.config['SCHEDULER_API_ENABLED'] = True

# Initialisation du Scheduler avec l'application Flask
scheduler.init_app(app)

if __name__ == '__main__':
    # Protection contre le double lancement si Werkzeug reloader est actif
    if not app.debug or os.environ.get('WERKZEUG_RUN_MAIN') == 'true':
        # Démarrage du Scheduler d'arrière-plan
        if not scheduler.running:
            scheduler.start()
            print("[+] Tâche planifiée d'audit réseau activée (APScheduler running)")

        # Démarrage des threads de capture / surveillance
        start_background_threads(socketio)
        start_honeypot()

    print("[+] WISS Server démarré sur http://127.0.0.1:5000")
    
    # Lancement du serveur WebSockets / Flask
    socketio.run(
        app, 
        host='0.0.0.0', 
        port=5000, 
        debug=False, 
        allow_unsafe_werkzeug=True
    )