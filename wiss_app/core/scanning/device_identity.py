"""
device_identity.py — Identification d'un appareil réseau à partir de son
IP et de sa MAC : nom d'hôte (résolution réseau) + fabricant (base OUI).

IMPORTANT : ces fonctions font de l'I/O potentiellement lente (DNS, NetBIOS,
sous-processus). Elles ne doivent JAMAIS être appelées depuis le callback
temps réel du sniffer ARP (arp_sniffer.py) — uniquement depuis un thread
d'enrichissement dédié, à cadence lente (voir device_enrichment_service.py).

Le fabricant est résolu via la bibliothèque `manuf` (base OUI de Wireshark,
~45 000 constructeurs, embarquée localement — aucun appel réseau externe).
Si `manuf` n'est pas installé, le fabricant est simplement marqué "Inconnu"
sans jamais faire planter le reste de l'application (même philosophie de
dégradation propre que is_simulation_mode() / is_available() ailleurs dans
le projet).
"""

import logging
import re
import socket
import subprocess

logger = logging.getLogger(__name__)

_IP_PATTERN = re.compile(r'^\d{1,3}(\.\d{1,3}){3}$')

_mac_parser = None
_manuf_available = None


def _get_mac_parser():
    """Charge la base OUI `manuf` une seule fois (fichier ~2 Mo, chargé en mémoire)."""
    global _mac_parser, _manuf_available
    if _manuf_available is None:
        try:
            import manuf
            _mac_parser = manuf.MacParser()
            _manuf_available = True
        except ImportError:
            _manuf_available = False
            logger.warning("[Device Identity] 'manuf' non installé — fabricants non résolus (pip install manuf).")
    return _mac_parser


def resolve_vendor(mac):
    """Renvoie le nom du fabricant pour une adresse MAC, ou None si inconnu/indisponible."""
    parser = _get_mac_parser()
    if parser is None:
        return None
    try:
        result = parser.get_all(mac)
        return result.manuf_long or result.manuf
    except Exception:
        return None


def resolve_hostname(ip, timeout=1.2):
    """
    Tente de résoudre le nom d'un appareil sur le réseau local, dans l'ordre :
    1. DNS inversé (fonctionne si la box/routeur enregistre les baux DHCP en DNS local)
    2. NetBIOS via `nbtstat` (Windows uniquement — machines Windows/SMB, imprimantes...)
    Renvoie None si aucune des deux méthodes n'aboutit (ex: objets connectés IoT
    sans nom NetBIOS ni DNS local).
    """
    hostname = _resolve_via_dns(ip, timeout)
    if hostname:
        return hostname
    return _resolve_via_netbios(ip, timeout)


def _resolve_via_dns(ip, timeout):
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        name, _, _ = socket.gethostbyaddr(ip)

        # Certaines box/routeurs renvoient l'IP elle-même en guise de "nom"
        # quand aucun vrai nom DNS n'est enregistré (ex: "192.168.1.1").
        # Sans ce garde-fou, name.split('.')[0] donnerait "192" — un faux
        # nom trompeur plutôt qu'une absence honnête de résolution.
        if _IP_PATTERN.match(name):
            return None

        short_name = name.split('.')[0]
        if _IP_PATTERN.match(short_name) or short_name.isdigit():
            return None

        return short_name
    except (socket.herror, socket.gaierror, socket.timeout, OSError):
        return None
    finally:
        socket.setdefaulttimeout(old_timeout)


def _resolve_via_netbios(ip, timeout):
    try:
        output = subprocess.check_output(
            ["nbtstat", "-A", ip],
            stderr=subprocess.DEVNULL,
            timeout=timeout + 1,
        ).decode(errors="ignore")

        for line in output.splitlines():
            # Ligne typique : "MONPC           <00>  UNIQUE      Registered"
            if "<00>" in line and "UNIQUE" in line:
                return line.strip().split()[0]
    except Exception:
        return None
    return None
