from flask import Blueprint, render_template, request, jsonify

from wiss_app.core.scanning.scanner import scan_wifi, is_simulation_mode
from wiss_app.core.location.loc_engine import estimate_ap_positions
from wiss_app.repositories.scans_repository import save_heatmap_point, get_heatmap_points

heatmap_bp = Blueprint('heatmap', __name__)

MY_FIXED_X = 400
MY_FIXED_Y = 300


@heatmap_bp.route('/heatmap')
def heatmap_view():
    """Affiche la page de la Heatmap."""
    return render_template('heatmap.html')


@heatmap_bp.route('/api/heatmap/scan', methods=['POST'])
def api_save_heatmap_point():
    """Reçoit X, Y, déclenche un vrai scan Wi-Fi local et enregistre les données réelles."""
    data = request.get_json(silent=True) or {}
    pos_x = data.get('x')
    pos_y = data.get('y')

    if pos_x is None or pos_y is None:
        return jsonify({'status': 'error', 'message': 'Coordonnées X et Y requises'}), 400

    try:
        real_networks = scan_wifi()
        if not real_networks:
            return jsonify({'status': 'warning', 'message': 'Scan effectué, mais aucun réseau détecté.'})

        save_heatmap_point(pos_x, pos_y, real_networks)

        mode_note = ' (données simulées — aucune carte Wi-Fi détectée)' if is_simulation_mode() else ''
        return jsonify({
            'status': 'success',
            'message': f'Point enregistré en ({pos_x}, {pos_y}) avec {len(real_networks)} réseaux{mode_note} !',
        })
    except Exception as e:
        print(f"[ERROR Heatmap Scan] {e}")
        return jsonify({'status': 'error', 'message': f'Erreur : {str(e)}'}), 500


@heatmap_bp.route('/api/heatmap/data')
def api_get_heatmap_data():
    """Renvoie les points de chaleur basés sur la moyenne des signaux réels captés."""
    return jsonify(get_heatmap_points())


@heatmap_bp.route('/api/heatmap/live-location')
def api_live_location_heatmap():
    """API du radar Wi-Fi : scanne en direct et renvoie la carte d'emplacement des APs."""
    networks = scan_wifi()
    ap_locations = estimate_ap_positions(networks, my_x=MY_FIXED_X, my_y=MY_FIXED_Y)

    heatmap_points = []
    for ap in ap_locations:
        rssi_val = ap['rssi']
        if rssi_val > 0:
            rssi_val = (rssi_val / 2.0) - 100.0

        intensity = min(100, max(20, int(2 * (rssi_val + 100))))

        heatmap_points.append({
            'x': ap['x'],
            'y': ap['y'],
            'value': intensity,
            'ssid': ap['ssid'],
            'bssid': ap['bssid'],
            'distance': ap['distance_m'],
            'uncertainty': ap['uncertainty'],
            'is_anomaly': ap['is_anomaly'],
            'is_laa': ap['is_laa'],
        })

    return jsonify({
        'observer_position': {'x': MY_FIXED_X, 'y': MY_FIXED_Y},
        'points': heatmap_points,
        'simulation_mode': is_simulation_mode(),
    })
