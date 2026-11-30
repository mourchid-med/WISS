import time

import pywifi
from pywifi import const

from wiss_app.core.analysis.scoring import calculate_security_score
from wiss_app.core.analysis.anomaly_detector import detect_anomalies
from wiss_app.core.scanning.demo_data import generate_simulated_scan

try:
    _wifi = pywifi.PyWiFi()
    _iface = _wifi.interfaces()[0] if _wifi.interfaces() else None
except Exception:
    # Aucun driver Wi-Fi exploitable sur cette machine (VM, conteneur,
    # carte absente, droits insuffisants...). On bascule en mode simulation
    # plutôt que de planter ou d'afficher une plateforme vide.
    _iface = None


def is_simulation_mode():
    """Utilisé par les routes pour informer le frontend que les données affichées sont simulées."""
    return _iface is None


def parse_akm(akm_list):
    if not akm_list or akm_list == [const.AKM_TYPE_NONE]:
        return "OPEN"

    types = []
    for akm in akm_list:
        if akm == const.AKM_TYPE_WPA:
            types.append("WPA")
        elif akm == const.AKM_TYPE_WPAPSK:
            types.append("WPA-PSK")
        elif akm == const.AKM_TYPE_WPA2:
            types.append("WPA2")
        elif akm == const.AKM_TYPE_WPA2PSK:
            types.append("WPA2-PSK")
        else:
            types.append("OTHER")
    return "/".join(types)


def parse_cipher(cipher):
    if cipher == const.CIPHER_TYPE_CCMP:
        return "AES/CCMP"
    elif cipher == const.CIPHER_TYPE_TKIP:
        return "TKIP"
    elif cipher == const.CIPHER_TYPE_WEP:
        return "WEP"
    elif cipher == const.CIPHER_TYPE_NONE:
        return "NONE"
    return "UNKNOWN"


def normalize_bssid(raw_bssid):
    """
    Nettoie le BSSID renvoyé par pywifi. Sur certains systèmes/pilotes,
    pywifi renvoie un BSSID avec un ':' final en trop (ex: "C4:EB:FF:70:94:C2:"
    au lieu de "C4:EB:FF:70:94:C2"), ce qui fait échouer silencieusement la
    comparaison avec WHITELIST dans anomaly_detector.py et déclenche de
    fausses alertes EVIL_TWIN_UNAUTHORIZED_BSSID sur vos propres points
    d'accès légitimes.
    """
    if not raw_bssid:
        return raw_bssid

    cleaned = raw_bssid.strip().upper()
    groups = [g for g in cleaned.split(':') if g]  # retire les segments vides (ex: ':' final)
    return ':'.join(groups[:6])  # une adresse MAC a 6 groupes, jamais plus


def scan_wifi():
    global _iface

    if not _iface:
        # Pas de carte Wi-Fi exploitable : environnement simulé, mais qui
        # passe par le MÊME pipeline (anomalies, scoring) que les vraies données.
        analyzed_demo = detect_anomalies(generate_simulated_scan())
        return analyzed_demo

    try:
        _iface.scan()
        time.sleep(1.5)
        raw_results = _iface.scan_results()
    except Exception:
        # Le scan réel a échoué en cours de route (interface débranchée,
        # permission refusée...) : même filet de sécurité qu'au démarrage.
        return detect_anomalies(generate_simulated_scan())

    processed_networks = []
    seen_bssids = set()

    for net in raw_results:
        bssid = normalize_bssid(net.bssid)

        if bssid in seen_bssids:
            continue
        seen_bssids.add(bssid)

        ssid = net.ssid.strip() if net.ssid.strip() else "[SSID CACHE]"
        signal_dbm = net.signal  # Valeur réelle en dBm (ex: -65)

        signal_percent = max(0, min(100, 2 * (signal_dbm + 100)))

        # Dans pywifi, net.freq est déjà en MHz (ex: 2412) ou parfois en kHz.
        freq_mhz = net.freq if net.freq < 10000 else net.freq / 1000.0

        akm_str = parse_akm(net.akm)
        cipher_str = parse_cipher(net.cipher)
        score = calculate_security_score(akm_str, cipher_str, signal_percent)

        processed_networks.append({
            'ssid': ssid,
            'bssid': bssid,
            'rssi': signal_dbm,
            'signal_dbm': signal_dbm,
            'signal_percent': signal_percent,
            'frequency': freq_mhz,
            'frequency_mhz': freq_mhz,
            'akm': akm_str,
            'cipher': cipher_str,
            'score': score,
        })

    analyzed_networks = detect_anomalies(processed_networks)
    return analyzed_networks
