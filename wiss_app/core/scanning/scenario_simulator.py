"""
scenario_simulator.py — Scénario Evil Twin rejouable pour la démo live.

Objectif : offrir un déclencheur logiciel fiable pour la démo, en plus de
la méthode réelle (renommer le hotspot du téléphone), qui reste la
démonstration à privilégier tant qu'elle est possible en salle.

Ce simulateur N'ÉCRIT JAMAIS dans l'historique SQLite des vrais SSID (il
ne doit jamais fausser la baseline Z-score d'un réseau réel). Il injecte
un réseau synthétique, clairement étiqueté [SIMULATION], directement dans
le scan en cours avant l'émission WebSocket.
"""

import random

DEMO_SSID = "Fibre_MarocTelecom_2.4G"        # doit correspondre à un SSID whitelisté (config.py)
DEMO_LEGIT_BSSID_HINT = "C4:EB:FF:70:94:C2"  # BSSID légitime attendu pour ce SSID


def _fake_rogue_bssid():
    """Génère un BSSID plausible mais différent du BSSID légitime whitelisté."""
    return "DE:AD:BE:%02X:%02X:%02X" % (
        random.randint(0, 255), random.randint(0, 255), random.randint(0, 255)
    )


def inject_evil_twin_demo(networks):
    """
    Ajoute un faux point d'accès jumeau (clone du SSID de confiance) à la
    liste de réseaux du cycle courant, avec l'anomalie déjà positionnée.
    Ne modifie aucune donnée persistée — effet visible uniquement sur ce
    cycle de scan, pour la démonstration.
    """
    rogue = {
        "ssid": DEMO_SSID,
        "bssid": _fake_rogue_bssid(),
        "signal_dbm": -35,
        "signal_percent": 90,
        "frequency_mhz": 2.437,
        "akm": "OPEN",
        "cipher": "NONE",
        "score": 5,
        "anomalies": ["EVIL_TWIN_SIMULATED_DEMO"],
    }
    return networks + [rogue]
