from flask import Blueprint, render_template, request, jsonify, send_file

from wiss_app.core.reporting.pdf_exporter import generate_pdf_report
from wiss_app.repositories.scans_repository import get_average_score_before
from wiss_app.services.state import state

reporting_bp = Blueprint('reporting', __name__)


@reporting_bp.route('/reports')
def reports_view():
    return render_template('reports.html')


@reporting_bp.route('/export/pdf')
def export_pdf():
    try:
        networks, global_score = state.snapshot_scan()
        pdf_path = generate_pdf_report(networks, global_score)
        return send_file(pdf_path, as_attachment=True, download_name="rapport_audit_wiss.pdf")
    except Exception as e:
        print(f"[ERROR Export PDF] {e}")
        return f"Erreur lors de la génération du PDF : {e}", 500


@reporting_bp.route('/export/pdf-comparison')
def export_pdf_comparison():
    """
    Génère un rapport comparatif entre deux timestamps.
    Exemple d'appel : /export/pdf-comparison?time1=10:00:00&time2=14:00:00
    """
    time1 = request.args.get('time1')
    time2 = request.args.get('time2')

    if not time1 or not time2:
        return jsonify({'status': 'error', 'message': 'Les paramètres time1 et time2 sont requis.'}), 400

    try:
        score1 = get_average_score_before(time1)
        score2 = get_average_score_before(time2)

        networks, _ = state.snapshot_scan()
        pdf_path = generate_pdf_report(
            networks,
            score2,
            comparison_data={'time1': time1, 'score1': score1, 'time2': time2, 'score2': score2},
        )
        return send_file(pdf_path, as_attachment=True, download_name="rapport_comparatif_wiss.pdf")
    except Exception as e:
        print(f"[ERROR Export PDF Comparatif] {e}")
        return jsonify({'status': 'error', 'message': str(e)}), 500
