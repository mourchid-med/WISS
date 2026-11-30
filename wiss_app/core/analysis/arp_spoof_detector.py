"""
arp_spoof_detector.py — Détection d'anomalies ARP. Fonction PURE : aucune
dépendance à Flask, à SQL, ni à un état interne. Reçoit un instantané de
situation, renvoie une anomalie ou rien.

Deux règles :
1. USURPATION DE PASSERELLE (CRITICAL) — l'IP de la passerelle répond avec
   une MAC différente de la MAC de confiance (apprise ou configurée).
   C'est le signal le plus fort d'une attaque MITM par empoisonnement ARP.
2. FLAPPING SUSPECT D'UN HÔTE (WARNING) — une IP quelconque change de MAC
   plusieurs fois dans une courte fenêtre de temps. Un changement isolé est
   normal (ex: reconnexion après une randomisation MAC) ; plusieurs
   changements rapprochés sont la signature typique d'un spoofing en cours.

PIÈGE À NE JAMAIS RÉINTRODUIRE : les paquets ARP Probe (RFC 5227) ont pour
IP source 0.0.0.0 — un appareil qui vérifie qu'une IP est libre avant de se
l'attribuer (typique du DHCP). Ce n'est PAS du spoofing. Cette fonction les
ignore explicitement via `is_valid_unicast_ip`.
"""

import time

IGNORED_IPS = {"0.0.0.0", "255.255.255.255"}


def is_valid_unicast_ip(ip):
    """Écarte les IP non pertinentes pour l'analyse (RFC 5227, broadcast, multicast)."""
    if not ip or ip in IGNORED_IPS:
        return False
    if ip.startswith("224.") or ip.startswith("239."):  # plage multicast
        return False
    return True


def analyze_arp_entry(target_ip, observed_mac, gateway_ip, trusted_gateway_mac,
                       recent_mac_changes, flap_window_seconds=60, flap_threshold=2, now=None):
    """
    target_ip / observed_mac : l'observation ARP qui vient d'être capturée.
    gateway_ip / trusted_gateway_mac : la référence de confiance (peut être None si pas encore apprise).
    recent_mac_changes : liste de {"old_mac": str, "timestamp": float} pour cette IP (peut être vide).

    Renvoie un dict d'anomalie, ou None si rien d'anormal.
    """
    now = now if now is not None else time.time()

    if not is_valid_unicast_ip(target_ip):
        return None

    observed_mac = observed_mac.upper()

    # --- Règle 1 : usurpation de la passerelle (le cas le plus critique) ---
    if target_ip == gateway_ip and trusted_gateway_mac:
        if observed_mac != trusted_gateway_mac.upper():
            return {
                "type": "ARP_GATEWAY_SPOOFING",
                "severity": "CRITICAL",
                "ip": target_ip,
                "observed_mac": observed_mac,
                "trusted_mac": trusted_gateway_mac.upper(),
                "message": (
                    f"Usurpation de la passerelle détectée ({target_ip}) : "
                    f"MAC attendue {trusted_gateway_mac.upper()}, MAC reçue {observed_mac}."
                ),
            }
        return None  # passerelle conforme, inutile de vérifier la règle 2 pour elle

    # --- Règle 2 : flapping suspect sur un hôte quelconque ---
    recent_window = [c for c in (recent_mac_changes or []) if now - c.get("timestamp", 0) <= flap_window_seconds]
    if len(recent_window) >= flap_threshold:
        return {
            "type": "ARP_HOST_FLAPPING",
            "severity": "WARNING",
            "ip": target_ip,
            "observed_mac": observed_mac,
            "changes_count": len(recent_window),
            "message": (
                f"Changements d'adresse MAC répétés pour l'hôte {target_ip} "
                f"({len(recent_window)} changements en moins de {flap_window_seconds}s) — "
                f"spoofing possible."
            ),
        }

    return None
