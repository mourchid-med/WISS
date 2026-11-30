from flask import Blueprint, render_template, jsonify, request
from wiss_app.core.alerting import alert_manager

alerts_bp = Blueprint('alerts', __name__)


@alerts_bp.route('/alerts')
def alerts_view():
    return render_template('alerts.html')


@alerts_bp.route('/api/alerts')
def api_alerts():
    # Permet d'appeler /api/alerts?limit=500 depuis JS si besoin
    limit = request.args.get('limit', default=1000, type=int)
    return jsonify(alert_manager.get_recent_alerts(limit=limit))