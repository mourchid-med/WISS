"""
check_monitor_mode.py — Diagnostic de compatibilité "Proximity Meter".

Objectif : répondre en quelques secondes à UNE question — "puis-je capturer
des trames 802.11 en mode monitor sur cette machine ?" — avant d'investir
du temps dans l'implémentation du Détecteur d'Approche.

Ce script ne modifie rien au projet WISS. Il est autonome, à lancer une
seule fois pour valider (ou invalider) la faisabilité.

Usage (Windows, terminal en tant qu'ADMINISTRATEUR — le mode monitor
nécessite des privilèges élevés) :

    pip install scapy --break-system-packages
    python scripts/diagnostics/check_monitor_mode.py

Ce que le script vérifie, dans l'ordre :
  1. Scapy est-il installé et fonctionnel ?
  2. Npcap est-il installé avec le support "raw 802.11" activé ?
     (Sur Windows, Scapy dépend de Npcap ; le mode monitor nécessite
     l'option "Support raw 802.11 traffic" cochée à l'installation
     de Npcap — c'est la cause d'échec la plus fréquente.)
  3. Une interface Wi-Fi est-elle détectée par Scapy ?
  4. Peut-on capturer ne serait-ce qu'UNE trame brute pendant 5 secondes ?
"""

import sys

print("=" * 60)
print("DIAGNOSTIC — Compatibilité mode monitor (Proximity Meter)")
print("=" * 60)

# --- Étape 1 : Scapy est-il disponible ? ---
try:
    from scapy.all import get_if_list
    from scapy.layers.dot11 import Dot11
    print("[OK] Scapy est installé et importable.")
except ImportError:
    print("[ÉCHEC] Scapy n'est pas installé.")
    print("        -> pip install scapy --break-system-packages")
    sys.exit(1)

# --- Étape 2 : lister les interfaces réseau visibles ---
try:
    interfaces = get_if_list()
    print(f"[INFO] {len(interfaces)} interface(s) réseau détectée(s) :")
    for iface in interfaces:
        print(f"        - {iface}")
except Exception as e:
    print(f"[ÉCHEC] Impossible de lister les interfaces : {e}")
    print("        -> Vérifiez que Npcap est installé (https://npcap.com/#download)")
    sys.exit(1)

if not interfaces:
    print("[ÉCHEC] Aucune interface détectée par Scapy.")
    print("        -> Npcap est probablement absent ou mal installé.")
    sys.exit(1)

# --- Étape 3 : tentative de capture brute (le vrai test) ---
print()
print("[TEST] Tentative de capture de trames 802.11 pendant 5 secondes...")
print("       (nécessite une interface DÉJÀ en mode monitor — voir note ci-dessous)")

captured_frames = {'count': 0}


def _on_packet(pkt):
    if pkt.haslayer(Dot11):
        captured_frames['count'] += 1


try:
    from scapy.all import sniff

    # NOTE IMPORTANTE : Scapy ne bascule PAS l'interface en mode monitor
    # à votre place sous Windows. Il faut le faire manuellement AVANT de
    # lancer ce script, ex. avec un adaptateur externe + son utilitaire
    # (ex: Npcap ne gère pas nativement le monitor mode sur la plupart
    # des chipsets Wi-Fi internes de laptop — c'est la limite la plus
    # fréquente, indépendante de ce script).
    sniff(prn=_on_packet, timeout=5, store=False)

    if captured_frames['count'] > 0:
        print(f"[OK] {captured_frames['count']} trame(s) 802.11 brute(s) capturée(s) !")
        print()
        print("=" * 60)
        print("RÉSULTAT : Le mode monitor semble EXPLOITABLE sur cette machine.")
        print("Le Détecteur d'Approche (Proximity Meter) est viable ici.")
        print("=" * 60)
    else:
        print("[ÉCHEC] 0 trame 802.11 capturée en 5 secondes.")
        print()
        print("=" * 60)
        print("RÉSULTAT : Le mode monitor n'est probablement PAS exploitable")
        print("sur cette machine (chipset non supporté, ou interface pas")
        print("réellement en mode monitor).")
        print()
        print("RECOMMANDATION : n'implémentez pas le Proximity Meter en l'état.")
        print("Le mode simulation (comme pour scanner.py) serait alors la")
        print("seule façon fiable de démontrer cette fonctionnalité.")
        print("=" * 60)

except PermissionError:
    print("[ÉCHEC] Permission refusée.")
    print("        -> Relancez ce terminal EN TANT QU'ADMINISTRATEUR.")
except Exception as e:
    print(f"[ÉCHEC] Erreur pendant la capture : {e}")
    print()
    print("=" * 60)
    print("RÉSULTAT : Le mode monitor n'est probablement PAS exploitable")
    print("sur cette machine avec la configuration actuelle.")
    print("=" * 60)
