from flask import Blueprint, render_template, jsonify

from wiss_app.services.state import state

dashboard_bp = Blueprint('dashboard', __name__)


@dashboard_bp.route('/')
def index():
    return render_template('dashboard.html')


@dashboard_bp.route('/api/simulate/evil_twin', methods=['POST'])
def simulate_evil_twin():
    state.request_demo_injection()
    return jsonify({'status': 'ok', 'message': 'Scénario Evil Twin programmé pour le prochain scan.'})
