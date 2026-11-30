"""
device_enrichment_service.py — Résout le nom d'hôte et le fabricant de
chaque appareil observé sur le réseau (table ARP), dans un thread dédié à
cadence lente.

Pourquoi un thread séparé : resolve_hostname()/resolve_vendor() font de
l'I/O potentiellement lente (DNS, NetBIOS, jusqu'à ~1-2s par appareil). Si
on les appelait depuis le callback du sniffer ARP (arp_sniffer.py), on
raterait des trames pendant la résolution — exactement le risque de
cadence identifié lors de la conception du Proximity Meter. Ici, le
sniffer reste rapide et découplé ; ce thread rattrape l'enrichissement en
arrière-plan, un appareil à la fois.
"""

import logging
import threading
import time

from wiss_app.core.scanning.device_identity import resolve_hostname, resolve_vendor
from wiss_app.services.state import state

logger = logging.getLogger(__name__)

_CYCLE_INTERVAL_SECONDS = 0.5   # pause minime entre deux appareils (la latence DNS/NetBIOS elle-même espace déjà les appels)
_STALE_AFTER_SECONDS = 600      # ré-enrichit un appareil déjà résolu au bout de 10 minutes


def _enrichment_loop():
    while True:
        try:
            pending = state.get_ips_needing_enrichment(stale_after_seconds=_STALE_AFTER_SECONDS)
            for ip, mac in pending:
                hostname = resolve_hostname(ip)
                vendor = resolve_vendor(mac)
                state.set_device_info(ip, hostname, vendor)
                time.sleep(_CYCLE_INTERVAL_SECONDS)

            if not pending:
                time.sleep(_CYCLE_INTERVAL_SECONDS)
        except Exception as e:
            logger.error(f"[Device Enrichment] Erreur dans la boucle : {e}")
            time.sleep(_CYCLE_INTERVAL_SECONDS)


def start_device_enrichment():
    """Démarre le thread d'enrichissement en tâche de fond (daemon)."""
    threading.Thread(target=_enrichment_loop, daemon=True, name="DeviceEnrichmentThread").start()
