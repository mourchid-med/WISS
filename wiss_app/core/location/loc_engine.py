"""
loc_engine.py — Estimation de la position des points d'accès (radar / heatmap
live) à partir du RSSI, avec lissage temporel et rayon d'incertitude.

Remplace la version dupliquée dans l'ancien app.py (estimate_ap_positions,
calculate_accurate_distance, get_smoothed_rssi) qui manipulait directement
le global RSSI_HISTORY. L'historique glissant vit maintenant dans
services/state.py (thread-safe), ce module ne fait que du calcul pur.
"""

import math

from wiss_app.core.analysis.mac_analyzer import MacAnalyzer
from wiss_app.services.state import state

PIXELS_PER_METER = 25


def calculate_accurate_distance(rssi, frequency_mhz):
    """Distance estimée en mètres, adaptée à un environnement intérieur (murs, obstacles)."""
    if rssi > 0:
        rssi = (rssi / 2.0) - 100.0

    if frequency_mhz and frequency_mhz > 4000:
        p0 = -48.0
        n = 3.2
    else:
        p0 = -45.0
        n = 2.9

    distance_m = 10 ** ((p0 - rssi) / (10 * n))
    return distance_m


def estimate_ap_positions(networks, my_x=400, my_y=300):
    """
    Calcule la position estimée (X, Y) de chaque point d'accès avec un rayon
    d'incertitude basé sur la variance du signal lissé dans le temps.
    """
    estimated_aps = []

    for net in networks:
        bssid = net.get('bssid', '')
        ssid = net.get('ssid', 'Inconnu')
        raw_rssi = net.get('rssi') or net.get('signal', -70)
        freq = net.get('frequency', 2412)

        history = state.push_rssi(bssid, raw_rssi)
        smoothed_rssi = sum(history) / len(history)

        if len(history) > 2:
            mean = sum(history) / len(history)
            variance = sum((x - mean) ** 2 for x in history) / len(history)
            uncertainty_radius = min(60, max(10, int(math.sqrt(variance) * 5)))
        else:
            uncertainty_radius = 15

        distance_m = calculate_accurate_distance(smoothed_rssi, freq)
        distance_px = min(12.0, distance_m) * PIXELS_PER_METER

        angle_rad = math.radians(abs(hash(bssid)) % 360)
        ap_x = int(my_x + distance_px * math.cos(angle_rad))
        ap_y = int(my_y + distance_px * math.sin(angle_rad))

        ap_x = max(30, min(770, ap_x))
        ap_y = max(30, min(570, ap_y))

        estimated_aps.append({
            'ssid': ssid,
            'bssid': bssid,
            'rssi': round(smoothed_rssi, 1),
            'distance_m': round(distance_m, 1),
            'x': ap_x,
            'y': ap_y,
            'uncertainty': uncertainty_radius,
            'is_anomaly': len(net.get('anomalies', [])) > 0,
            'is_laa': MacAnalyzer.is_locally_administered(bssid),
        })

    return estimated_aps
