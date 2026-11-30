"""
check_arp_sniffing.py — Diagnostic de compatibilité "Détecteur ARP Spoofing".

Objectif : vérifier en quelques secondes si Scapy peut capturer du trafic
ARP sur votre interface réseau DÉJÀ connectée (pas besoin de mode monitor,
contrairement au Proximity Meter). Ce script est autonome et ne modifie
rien au projet WISS.

Usage (Windows, terminal en ADMINISTRATEUR recommandé) :

    pip install scapy --break-system-packages
    python scripts/diagnostics/check_arp_sniffing.py

Ce que le script fait :
  1. Vérifie que Scapy est installé.
  2. Écoute le trafic ARP pendant 15 secondes sur toutes les interfaces.
  3. Affiche chaque paire (IP, MAC) observée.
  4. Conclut si la fonctionnalité est viable sur cette machine.

Astuce pour un test plus parlant : pendant les 15 secondes, ouvrez un
navigateur ou faites un `ping` vers un autre appareil du réseau pour
générer un peu de trafic ARP.
"""

import sys

print("=" * 60)
print("DIAGNOSTIC — Compatibilité capture ARP (Détecteur ARP Spoofing)")
print("=" * 60)

try:
    from scapy.all import sniff, ARP
    print("[OK] Scapy est installé et importable.")
except ImportError:
    print("[ÉCHEC] Scapy n'est pas installé.")
    print("        -> pip install scapy --break-system-packages")
    sys.exit(1)

observed = {}  # {ip: set(mac1, mac2, ...)}


def _on_arp_packet(pkt):
    if pkt.haslayer(ARP):
        ip = pkt[ARP].psrc
        mac = pkt[ARP].hwsrc
        observed.setdefault(ip, set()).add(mac)
        print(f"  [ARP] {ip}  ->  {mac}")


print()
print("[TEST] Écoute du trafic ARP pendant 15 secondes...")
print("       (astuce : faites un ping vers un autre appareil du réseau")
print("       dans une autre fenêtre pour générer du trafic pendant ce test)")
print()

try:
    sniff(filter="arp", prn=_on_arp_packet, timeout=15, store=False)

    print()
    print("=" * 60)
    if observed:
        print(f"RÉSULTAT : {len(observed)} adresse(s) IP observée(s) via ARP.")
        multi_mac = {ip: macs for ip, macs in observed.items() if len(macs) > 1}
        if multi_mac:
            print("ATTENTION : IP avec plusieurs MAC détectées pendant le test :")
            for ip, macs in multi_mac.items():
                print(f"   {ip} -> {macs}")
            print("(normal si c'est un test ponctuel avec peu de trafic, mais")
            print(" c'est exactement le signal qu'exploitera le détecteur.)")
        print()
        print("Le Détecteur ARP Spoofing est VIABLE sur cette machine.")
        print("Vous pouvez me demander l'implémentation complète.")
    else:
        print("RÉSULTAT : 0 trame ARP capturée en 15 secondes.")
        print()
        print("Causes possibles :")
        print(" - Aucune activité réseau pendant le test (relancez en générant")
        print("   du trafic : ping, navigation web, etc.)")
        print(" - Npcap n'est pas installé ou mal configuré")
        print(" - Le script n'a pas été lancé avec les droits administrateur")
        print()
        print("Relancez le test en générant du trafic avant de conclure à un échec.")
    print("=" * 60)

except PermissionError:
    print("[ÉCHEC] Permission refusée.")
    print("        -> Relancez ce terminal EN TANT QU'ADMINISTRATEUR.")
except Exception as e:
    print(f"[ÉCHEC] Erreur pendant la capture : {e}")
    print("        -> Vérifiez que Npcap est installé (https://npcap.com/#download)")
