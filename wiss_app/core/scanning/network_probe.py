"""
network_probe.py — Sonde ARP active (arp-scan-like).

Contexte : sur un réseau Wi-Fi chiffré, une carte réseau en mode normal ne
voit que son propre trafic + les diffusions relayées par le point d'accès —
jamais le trafic unicast entre deux AUTRES appareils. La surveillance
passive (arp_sniffer.py) peut donc mettre du temps à "voir" tous les
appareils d'un réseau, surtout si peu de trafic circule.

Ce module envoie directement une requête ARP ("qui a cette IP ?") à chaque
adresse d'un sous-réseau. Toute machine active DOIT répondre pour pouvoir
fonctionner sur le réseau IP — et sa réponse est adressée directement à
nous, donc reçue quel que soit le mode de la carte Wi-Fi. C'est un trafic
réseau parfaitement normal (identique à ce que fait `arp-scan`/`arping`,
ou à ce que votre propre machine fait déjà en permanence) — à ne pas
confondre avec le script de démo d'usurpation (scripts/demo/), qui lui,
ment sur son identité.
"""

import ipaddress
import logging

logger = logging.getLogger(__name__)


def _subnet_from_gateway(gateway_ip, prefix_len=24):
    """Déduit le sous-réseau à sonder depuis l'IP de la passerelle (suppose un /24, cas très largement majoritaire)."""
    network = ipaddress.ip_network(f"{gateway_ip}/{prefix_len}", strict=False)
    return str(network)


def active_arp_sweep(gateway_ip, timeout=3):
    """
    Envoie une requête ARP à chaque IP du sous-réseau de la passerelle.
    Renvoie la liste des (ip, mac) des appareils qui ont répondu.
    Opération synchrone et bloquante (quelques secondes) — à appeler depuis
    un thread, jamais depuis le thread principal de Flask.
    """
    try:
        from scapy.all import ARP, Ether, srp
    except ImportError:
        logger.warning("[Network Probe] Scapy indisponible — sonde active désactivée.")
        return []

    subnet = _subnet_from_gateway(gateway_ip)
    logger.info(f"[Network Probe] Sonde ARP active sur {subnet}...")

    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet)

    try:
        answered, _unanswered = srp(request, timeout=timeout, verbose=0)
    except Exception as e:
        logger.error(f"[Network Probe] Erreur pendant la sonde active : {e}")
        return []

    results = []
    for _sent, received in answered:
        results.append((received.psrc, received.hwsrc.upper()))

    logger.info(f"[Network Probe] {len(results)} appareil(s) ont répondu.")
    return results
