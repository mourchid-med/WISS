"""
wiss_app/__init__.py — Application Factory.
"""

import os
import datetime
from flask import Flask, session, request, redirect, url_for, render_template

from extensions import socketio
from wiss_app.repositories.scans_repository import init_db
from wiss_app.repositories.alerts_repository import init_alerts_table
from wiss_app.services import auth_service

# Importation des Blueprints
from wiss_app.blueprints.auth.routes import auth_bp
from wiss_app.blueprints.dashboard.routes import dashboard_bp
from wiss_app.blueprints.networks.routes import networks_bp
from wiss_app.blueprints.devices.routes import devices_bp
from wiss_app.blueprints.heatmap.routes import heatmap_bp
from wiss_app.blueprints.alerts.routes import alerts_bp
from wiss_app.blueprints.trends.routes import trends_bp
from wiss_app.blueprints.reporting.routes import reporting_bp
from wiss_app.blueprints.assistant.routes import assistant_bp
from wiss_app.blueprints.arp.routes import arp_bp
from wiss_app.blueprints.portscan.routes import portscan_bp
from wiss_app.blueprints.honeypot.routes import honeypot_bp
from wiss_app.blueprints.profile.routes import profile_bp


def create_app(config_object="config"):
    base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    app = Flask(
        __name__,
        template_folder=os.path.join(base_dir, "templates"),
        static_folder=os.path.join(base_dir, "static"),
    )
    app.config.from_object(config_object)

    # Initialisation de SocketIO avec gestion CORS restreinte
    socketio.init_app(
        app, 
        cors_allowed_origins=app.config.get("CORS_ALLOWED_ORIGINS")
    )

    # Enregistrement des Blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(networks_bp)
    app.register_blueprint(devices_bp)
    app.register_blueprint(heatmap_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(trends_bp)
    app.register_blueprint(reporting_bp)
    app.register_blueprint(assistant_bp, url_prefix="/api")
    app.register_blueprint(arp_bp)
    app.register_blueprint(portscan_bp)
    app.register_blueprint(honeypot_bp)
    app.register_blueprint(profile_bp)

    # Initialisation BDD
    init_db()
    init_alerts_table()

    # OWASP A01: Broken Access Control - Protéger TOUT sauf Auth, Static et HONEYPOT
    @app.before_request
    def global_auth_guard():
        # 1. Autoriser explicitement toutes les requêtes d'actifs statiques (CSS, JS, images, fonts)
        if request.path.startswith('/static/'):
            return

        # 2. Honeypot intentionnellement ouvert aux attaquants
        if request.blueprint == 'honeypot':
            return

        # 3. Routes d'authentification publiques
        exempt_endpoints = {'auth.login', 'auth.setup', 'auth.logout'}
        if request.endpoint in exempt_endpoints:
            return

        # 4. Redirection vers le Setup si l'installation initiale n'est pas faite
        if not auth_service.is_setup_completed():
            return redirect(url_for('auth.setup'))

        # 5. Redirection vers la page de login si l'utilisateur n'est pas authentifié
        if not session.get('authenticated'):
            return redirect(url_for('auth.login'))

    # OWASP A05: Security Misconfiguration - En-têtes HTTP de sécurité ajustés
    @app.after_request
    def set_security_headers(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        
        # Autorise les styles/scripts locaux, CDNs (Bootstrap, FontAwesome, Google Fonts) et Data URIs
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
            "font-src 'self' data: https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
            "img-src 'self' data: blob:;"
        )
        return response

    # OWASP A05: Pages d'erreurs anonymisées
    @app.errorhandler(404)
    def not_found_error(error):
        return render_template('404.html'), 404

    @app.errorhandler(500)
    def internal_error(error):
        return render_template('500.html'), 500

    # OWASP A01: Protection des connexions WebSocket
    @socketio.on('connect')
    def handle_socket_connect():
        if not session.get('authenticated'):
            return False

    return app