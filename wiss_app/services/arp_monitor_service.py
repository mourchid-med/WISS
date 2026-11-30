"""
arp_monitor_service.py — Orchestration de la surveillance ARP.

Détecte automatiquement l'IP de la passerelle (via la table de routage
système), démarre la capture passive dans un thread dédié (découplé du
thread de scan Wi-Fi — cadences et natures totalement différentes), et
route toute anomalie détectée vers le pipeline d'alertes DÉJÀ EXISTANT du
projet (`alert_manager.log_alert_and_emit`) plutôt que d'en créer un
nouveau : même table `alerts`, même page `/alerts`, même flux SocketIO.
"""

import logging
import threading
import time

import config
from wiss_app.core.scanning.arp_sniffer import ARPSniffer
from wiss_app.core.scanning.network_probe import active_arp_sweep
from wiss_app.core.analysis.arp_spoof_detector import analyze_arp_entry, is_valid_unicast_ip
from wiss_app.core.alerting import alert_manager
from wiss_app.services.state import state

logger = logging.getLogger(__name__)

_ALERT_COOLDOWN_SECONDS = 15  # anti-spam : une même IP+type d'alerte ne se répète pas plus souvent que ça
_cooldowns = {}
_scapy_available = None  # None = pas encore vérifié, True/False ensuite


def _detect_gateway_ip():
    """Détermine l'IP de la passerelle par défaut du système. Repli sur config.GATEWAY_IP si échec."""
    try:
        import scapy.all as scapy
        route = scapy.conf.route.route("0.0.0.0")
        detected_ip = route[2]
        if detected_ip and detected_ip != "0.0.0.0":
            return detected_ip
    except Exception as e:
        logger.warning(f"[ARP Monitor] Détection auto de la passerelle impossible ({e}), repli sur config.GATEWAY_IP.")
    return config.GATEWAY_IP


def _on_packet_received(ip, mac, op_type):
    """Callback appelé par ARPSniffer pour chaque trame ARP valide."""
    state.increment_arp_frames_seen()

    if not is_valid_unicast_ip(ip):
        return  # ex: 0.0.0.0 (RFC 5227) — jamais stocké, jamais analysé

    recent_changes = state.update_arp_entry(ip, mac)
    gateway_ip, trusted_mac = state.get_gateway_info()

    anomaly = analyze_arp_entry(
        target_ip=ip,
        observed_mac=mac,
        gateway_ip=gateway_ip,
        trusted_gateway_mac=trusted_mac,
        recent_mac_changes=recent_changes,
        flap_window_seconds=config.ARP_HOST_FLAP_WINDOW_SECONDS,
        flap_threshold=config.ARP_HOST_FLAP_THRESHOLD,
    )

    if not anomaly:
        return

    cooldown_key = f"{anomaly['type']}:{ip}"
    now = time.time()
    if now - _cooldowns.get(cooldown_key, 0) < _ALERT_COOLDOWN_SECONDS:
        return
    _cooldowns[cooldown_key] = now

    # Routage vers le pipeline d'alertes EXISTANT (table alerts, page /alerts, SocketIO 'new_alert')
    alert_manager.log_alert_and_emit({
        'ssid': f"Passerelle {ip}" if ip == gateway_ip else f"Hôte {ip}",
        'target': anomaly['observed_mac'],
        'type': anomaly['type'],
        'level': anomaly['severity'],
        'message': anomaly['message'],
    })


def is_available():
    """True si Scapy est installé et utilisable — vérifié une seule fois, en amont du thread."""
    global _scapy_available
    if _scapy_available is None:
        try:
            import scapy.all  # noqa: F401
            _scapy_available = True
        except ImportError:
            _scapy_available = False
    return _scapy_available


def _resolve_capture_interface():
    """
    Résout l'interface réseau à utiliser, DEPUIS LE THREAD PRINCIPAL.

    Sous Windows, Scapy énumère les interfaces via WMI/COM. Cette énumération
    est fiable dans le thread principal (c'est pourquoi le script de
    diagnostic autonome fonctionne), mais devient silencieusement défaillante
    quand elle est déclenchée depuis un thread secondaire (COM n'est
    initialisé correctement que dans le thread qui l'appelle). Résultat
    observé sans ce correctif : sniff() tourne, ne plante jamais, mais ne
    capture jamais aucune trame — car l'auto-détection d'interface a
    silencieusement échoué à l'intérieur du thread de capture.

    En résolvant l'interface ICI (thread principal) et en la transmettant
    telle quelle au thread de capture, celui-ci n'a plus besoin de faire
    cette énumération lui-même.
    """
    if config.ARP_SNIFF_INTERFACE:
        return config.ARP_SNIFF_INTERFACE
    try:
        import scapy.all as scapy
        return scapy.conf.iface
    except Exception as e:
        print(f"[ARP] Impossible de résoudre l'interface par défaut ({e}) — Scapy tentera une résolution automatique.")
        return None


def start_arp_monitor():
    """Démarre la surveillance ARP en tâche de fond. Ne bloque jamais le reste de l'application si indisponible."""
    print("[ARP] Initialisation de la surveillance ARP...")

    if not is_available():
        print("[ARP] ÉCHEC : Scapy n'est pas installé (pip install scapy). Surveillance désactivée.")
        state.set_arp_monitor_active(False)
        return

    gateway_ip = _detect_gateway_ip()
    state.set_gateway_info(gateway_ip, config.GATEWAY_MAC_STATIC or None)

    resolved_interface = _resolve_capture_interface()  # résolu ICI, dans le thread principal
    print(f"[ARP] Passerelle surveillée : {gateway_ip} | Interface résolue : {resolved_interface}")
    print(f"[ARP] MAC de confiance : {'auto-apprentissage' if not config.GATEWAY_MAC_STATIC else config.GATEWAY_MAC_STATIC}")

    sniffer = ARPSniffer(interface=resolved_interface)

    def _run():
        state.set_arp_monitor_active(True)
        print("[ARP] Thread de capture démarré — en attente de trames ARP...")
        try:
            sniffer.start_sniffing(_on_packet_received)
        except Exception as e:
            print(f"[ARP] ERREUR FATALE dans le thread de capture : {type(e).__name__}: {e}")
        finally:
            state.set_arp_monitor_active(False)  # la capture s'est arrêtée (erreur, droits, etc.)
            print("[ARP] Thread de capture arrêté (surveillance désormais inactive).")

    threading.Thread(target=_run, daemon=True, name="ARPMonitorThread").start()


_sweep_in_progress = False


def is_sweep_in_progress():
    return _sweep_in_progress


def run_active_sweep_sync():
    """
    Lance une sonde ARP active (bloquant, quelques secondes) et intègre
    chaque réponse via EXACTEMENT le même traitement que la capture passive
    (_on_packet_received) — même détection d'anomalies, même pipeline
    d'alertes, même table. Pensé pour être appelé depuis un thread (jamais
    depuis la requête Flask elle-même, pour ne pas bloquer le serveur).
    """
    global _sweep_in_progress

    if not is_available():
        print("[ARP] Sonde active impossible : Scapy indisponible.")
        return 0

    gateway_ip, _ = state.get_gateway_info()
    gateway_ip = gateway_ip or config.GATEWAY_IP

    _sweep_in_progress = True
    print(f"[ARP] Sonde active démarrée sur le sous-réseau de {gateway_ip}...")
    try:
        results = active_arp_sweep(gateway_ip)
        for ip, mac in results:
            _on_packet_received(ip, mac, "REPLY")
        print(f"[ARP] Sonde active terminée : {len(results)} appareil(s) ont répondu.")
        return len(results)
    finally:
        _sweep_in_progress = False


def start_active_sweep_async():
    """Démarre la sonde active dans un thread séparé (non-bloquant pour Flask)."""
    if _sweep_in_progress:
        return False
    threading.Thread(target=run_active_sweep_sync, daemon=True, name="ARPActiveSweepThread").start()
    return True
