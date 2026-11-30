"""
check_nmap.py — Diagnostic de compatibilité "Audit Passerelle" (Nmap).

Vérifie séparément les DEUX prérequis nécessaires (ce sont deux choses
différentes, et le message d'erreur de WISS ne dit pas laquelle manque) :
  1. Le paquet Python `python-nmap` (pip install python-nmap)
  2. Le binaire `nmap` lui-même, installé séparément depuis nmap.org et
     accessible depuis le PATH système.

Usage :
    python scripts/diagnostics/check_nmap.py
"""

import shutil
import subprocess
import sys

print("=" * 60)
print("DIAGNOSTIC — Compatibilité Audit Passerelle (Nmap)")
print("=" * 60)

# --- Étape 1 : le paquet Python python-nmap ---
try:
    import nmap
    print("[OK] Le paquet Python 'python-nmap' est installé.")
except ImportError:
    print("[ÉCHEC] Le paquet Python 'python-nmap' n'est PAS installé.")
    print("        -> pip install python-nmap")
    sys.exit(1)

# --- Étape 2 : le binaire nmap est-il dans le PATH ? ---
nmap_path = shutil.which("nmap")
if nmap_path:
    print(f"[OK] Binaire 'nmap' trouvé dans le PATH : {nmap_path}")
else:
    print("[ÉCHEC] Le binaire 'nmap' n'est PAS trouvable dans le PATH de ce terminal.")
    print()
    print("Causes les plus fréquentes sous Windows :")
    print(" 1. Nmap n'est pas installé du tout")
    print("    -> Téléchargez-le : https://nmap.org/download.html")
    print("       (le programme d'installation Windows officiel, ex: nmap-7.9x-setup.exe)")
    print(" 2. Nmap EST installé, mais ce terminal a été ouvert AVANT l'installation")
    print("    -> Fermez ce terminal, ouvrez-en un NOUVEAU, puis relancez ce script.")
    print("       (Windows ne recharge le PATH que dans les nouveaux terminaux)")
    print(" 3. L'installateur n'a pas coché l'ajout au PATH")
    print("    -> Réinstallez en acceptant toutes les options par défaut, ou ajoutez")
    print("       manuellement le dossier d'installation (ex: C:\\Program Files (x86)\\Nmap)")
    print("       à la variable d'environnement PATH.")
    sys.exit(1)

# --- Étape 3 : le binaire répond-il vraiment ? ---
try:
    result = subprocess.run(["nmap", "--version"], capture_output=True, text=True, timeout=10)
    print()
    print("[OK] Nmap répond correctement :")
    print("     " + result.stdout.splitlines()[0])
except Exception as e:
    print(f"[ÉCHEC] Le binaire a été trouvé mais ne répond pas correctement : {e}")
    sys.exit(1)

# --- Étape 4 : test réel via python-nmap (ce que fait WISS en interne) ---
try:
    scanner = nmap.PortScanner()
    print("[OK] python-nmap parvient à piloter le binaire nmap.")
    print()
    print("=" * 60)
    print("RÉSULTAT : Tout est en ordre. L'Audit Passerelle devrait")
    print("fonctionner normalement dans WISS après un redémarrage de")
    print("l'application (python run.py) depuis CE MÊME terminal.")
    print("=" * 60)
except Exception as e:
    print(f"[ÉCHEC] python-nmap n'arrive pas à piloter nmap : {e}")
    sys.exit(1)
