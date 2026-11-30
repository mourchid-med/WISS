from flask import Blueprint, render_template, jsonify

from wiss_app.core.analysis.trend_analyzer import get_security_score_trend, get_security_stats

trends_bp = Blueprint('trends', __name__)


@trends_bp.route('/trends')
def trends_view():
    return render_template('trends.html')


@trends_bp.route('/api/trends')
def api_trends():
    trend = get_security_score_trend(limit=30)
    stats = get_security_stats()
    return jsonify({**trend, **stats})
