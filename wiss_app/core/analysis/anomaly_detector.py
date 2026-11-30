import numpy as np

from config import Z_SCORE_THRESHOLD, MIN_HISTORY_SAMPLES, WHITELIST
from wiss_app.repositories.scans_repository import get_ssid_signal_history
from wiss_app.core.analysis.ml_model import detect_ml_anomaly


def detect_anomalies(current_scan):
    # Compter les BSSIDs uniques par SSID
    ssid_bssids = {}
    for net in current_scan:
        ssid = net.get('ssid')
        bssid = net.get('bssid')
        if ssid and ssid != '[SSID CACHE]':
            if ssid not in ssid_bssids:
                ssid_bssids[ssid] = set()
            ssid_bssids[ssid].add(bssid)

    for net in current_scan:
        anomalies = []
        ssid = net.get('ssid')
        bssid = net.get('bssid')
        signal = net.get('signal_dbm') or net.get('rssi') or net.get('signal', -70)

        if ssid != '[SSID CACHE]':
            # Règle 1 : Whitelist — SSID connu mais BSSID inattendu = vrai Evil Twin
            if ssid in WHITELIST:
                if bssid not in WHITELIST[ssid]:
                    anomalies.append("EVIL_TWIN_UNAUTHORIZED_BSSID")
            else:
                # SSID hors whitelist mais plusieurs BSSID différents pour ce même SSID
                if len(ssid_bssids.get(ssid, set())) > 1:
                    anomalies.append("EVIL_TWIN_DUPLICATE_SSID")

            # Règle 2 : Z-Score par SSID (variation anormale de signal)
            history = get_ssid_signal_history(ssid)
            clean_history = [val for val in history if val is not None]

            if len(clean_history) >= MIN_HISTORY_SAMPLES:
                mean = np.mean(clean_history)
                std = np.std(clean_history)

                if std > 0:
                    z_score = abs((signal - mean) / std)
                    if z_score > Z_SCORE_THRESHOLD:
                        anomalies.append(f"SIGNAL_ANOMALY_ZSCORE({z_score:.1f})")

            # Règle 3 : détection via Isolation Forest (bonus, complémentaire)
            if detect_ml_anomaly(ssid, signal):
                anomalies.append("ML_ANOMALY_ISOLATION_FOREST")

        net['anomalies'] = anomalies

    return current_scan
