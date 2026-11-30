"""
demo_data.py — Environnement Wi-Fi simulé, utilisé UNIQUEMENT en secours
quand aucune carte Wi-Fi réelle n'est exploitable par pywifi (pas
d'interface, pas de driver, droits insuffisants...).

Objectif : que le Dashboard, le Radar/Heatmap et les Tendances restent
démontrables même sans matériel Wi-Fi, en passant par EXACTEMENT le même
pipeline que les données réelles (detect_anomalies, scoring, puis
loc_engine.calculate_accurate_distance pour la distance) — seule la
SOURCE des mesures RSSI change, pas le traitement.

Le signal de chaque point d'accès simulé dérive dans le temps (sinusoïde
+ bruit aléatoire) pour imiter les fluctuations réelles d'un signal Wi-Fi,
plutôt que d'afficher des valeurs figées.
"""

import math
import random
import time

# Un point d'accès "légitime" proche (fort signal) + quelques réseaux
# voisins plus faibles, pour donner un radar réaliste et peuplé.
_DEMO_NETWORKS_BASE = [
    {'ssid': 'Fibre_MarocTelecom_2.4G', 'bssid': 'C4:EB:FF:70:94:C2', 'base_dbm': -47, 'freq': 2437, 'akm': 'WPA2-PSK', 'cipher': 'AES/CCMP', 'phase': 0.0},
    {'ssid': 'Fibre_MarocTelecom_5G',   'bssid': 'C4:EB:FF:50:94:C3', 'base_dbm': -53, 'freq': 5180, 'akm': 'WPA2-PSK', 'cipher': 'AES/CCMP', 'phase': 1.1},
    {'ssid': 'INWI_Home_4F2B',          'bssid': 'A4:2B:8C:11:9D:47', 'base_dbm': -68, 'freq': 2412, 'akm': 'WPA2-PSK', 'cipher': 'AES/CCMP', 'phase': 2.4},
    {'ssid': 'orange_A93E',             'bssid': 'F8:1A:67:C3:22:0B', 'base_dbm': -74, 'freq': 2462, 'akm': 'WPA2-PSK', 'cipher': 'AES/CCMP', 'phase': 3.7},
    {'ssid': '[SSID CACHE]',            'bssid': '9C:3E:53:0F:88:A1', 'base_dbm': -80, 'freq': 2422, 'akm': 'OPEN',      'cipher': 'NONE',      'phase': 5.0},
]


def generate_simulated_scan():
    """
    Renvoie une liste de réseaux au même format exact que scanner.scan_wifi()
    (avant passage dans detect_anomalies), avec un RSSI qui varie dans le
    temps de façon crédible.
    """
    # Import différé pour éviter tout cycle d'import avec analysis.scoring
    from wiss_app.core.analysis.scoring import calculate_security_score

    t = time.time()
    networks = []

    for net in _DEMO_NETWORKS_BASE:
        drift = 4 * math.sin(t / 14 + net['phase']) + random.uniform(-1.5, 1.5)
        signal_dbm = int(net['base_dbm'] + drift)
        signal_percent = max(0, min(100, 2 * (signal_dbm + 100)))
        score = calculate_security_score(net['akm'], net['cipher'], signal_percent)

        networks.append({
            'ssid': net['ssid'],
            'bssid': net['bssid'],
            'rssi': signal_dbm,
            'signal_dbm': signal_dbm,
            'signal_percent': signal_percent,
            'frequency': net['freq'],
            'frequency_mhz': net['freq'],
            'akm': net['akm'],
            'cipher': net['cipher'],
            'score': score,
        })

    return networks
