"""
arp_sniffer.py — Capture passive de trafic ARP via Scapy.

100% passif : on écoute uniquement (sniff), on n'émet jamais de trame.
Zéro risque d'instabilité réseau — voir la discussion d'architecture
préalable à l'implémentation de cette fonctionnalité.

Ce module ne connaît ni `state`, ni Flask, ni la logique de détection —
il capture, et transmet chaque trame via un callback. C'est la seule
responsabilité de cette classe (respect strict de la séparation en couches
du projet : la couche `core` ne fait qu'un seul travail par fichier).
"""

import logging

logger = logging.getLogger(__name__)


class ARPSniffer:
    """Capture passive de trames ARP. Ne modifie jamais l'état de l'application."""

    def __init__(self, interface=None):
        self.interface = interface
        self._is_running = False

    def start_sniffing(self, packet_callback):
        """
        Démarre la capture (BLOQUANT — à lancer dans son propre thread daemon).

        `packet_callback` est appelé pour chaque trame ARP valide, avec la
        signature : packet_callback(ip_source: str, mac_source: str, op_type: str)
        où op_type vaut "REQUEST" ou "REPLY".
        """
        try:
            from scapy.all import sniff, ARP
        except ImportError:
            print("[ARP Sniffer] ÉCHEC IMPORT : Scapy n'est pas installé.")
            logger.error("[ARP Sniffer] Scapy n'est pas installé — surveillance ARP désactivée.")
            return

        self._is_running = True
        logger.info(f"[ARP Sniffer] Démarrage sur l'interface : {self.interface or 'défaut du système'}")

        def _process_packet(pkt):
            if not self._is_running:
                return  # laisse stop_filter arrêter proprement la capture
            try:
                if not pkt.haslayer(ARP):
                    return
                arp_layer = pkt[ARP]
                op_type = "REPLY" if arp_layer.op == 2 else "REQUEST"
                packet_callback(arp_layer.psrc, arp_layer.hwsrc.upper(), op_type)
            except Exception as e:
                # Une trame malformée ou une erreur dans le callback ne doit
                # JAMAIS interrompre toute la capture — on l'ignore et on continue.
                logger.warning(f"[ARP Sniffer] Trame ignorée après erreur : {e}")

        sniff_kwargs = {
            "filter": "arp",
            "prn": _process_packet,
            "store": 0,                                  # crucial : évite toute fuite mémoire Scapy
            "stop_filter": lambda _: not self._is_running,
        }
        if self.interface:
            sniff_kwargs["iface"] = self.interface
        # Si aucune interface n'est précisée, on NE PASSE PAS le paramètre `iface`
        # du tout (plutôt que de passer explicitement `iface=None`), pour un appel
        # rigoureusement identique à celui du script de diagnostic qui fonctionne.

        try:
            print(f"[ARP Sniffer] Appel de scapy.sniff(filter='arp', iface={sniff_kwargs.get('iface', 'défaut')})...")
            sniff(**sniff_kwargs)
            print("[ARP Sniffer] sniff() s'est terminé normalement (stop_filter déclenché).")
        except Exception as e:
            print(f"[ARP Sniffer] EXCEPTION pendant sniff() : {type(e).__name__}: {e}")
            logger.error(f"[ARP Sniffer] Erreur pendant la capture (droits admin/Npcap requis ?) : {e}")
        finally:
            self._is_running = False

    def stop(self):
        """Arrête proprement la boucle de capture au prochain paquet reçu."""
        self._is_running = False
