"""
port_scan_service.py — Orchestration de l'audit de ports. Un scan Nmap
prend de 10 à 60+ secondes : toujours exécuté dans un thread dédié,
jamais depuis une requête Flask (qui bloquerait le serveur) ni depuis le
thread de scan Wi-Fi (cadences incompatibles).
"""

import threading
import time

import config
from wiss_app.core.scanning.port_scanner import scan_host, is_available
from wiss_app.core.analysis.port_risk_analyzer import analyze_scan_results
from wiss_app.services.state import state


def is_scan_available():
    return is_available()


def _resolve_target():
    gateway_ip, _ = state.get_gateway_info()
    return gateway_ip or config.GATEWAY_IP


def run_port_scan_sync():
    """Exécute un audit complet (bloquant) et stocke le résultat dans state."""
    if state.is_port_scan_in_progress():
        return

    if not is_available():
        print("[Port Scan] Nmap indisponible (python-nmap ou binaire nmap manquant).")
        return

    target = _resolve_target()
    state.set_port_scan_in_progress(True)
    print(f"[Port Scan] Audit de {target} démarré...")

    try:
        raw_results = scan_host(target)
        if not raw_results:
            print(f"[Port Scan] Aucune donnée renvoyée par Nmap pour {target} — "
                  f"vérifiez que la cible est bien joignable (essayez `nmap -Pn {target}` "
                  f"manuellement pour confirmer).")
        analysis = analyze_scan_results(raw_results)
        state.set_port_scan_result(target, analysis)
        print(f"[Port Scan] Terminé : {analysis['open_ports_count']} port(s) ouvert(s), "
              f"score de posture {analysis['posture_score']}/100.")
    except Exception as e:
        print(f"[Port Scan] ERREUR : {type(e).__name__}: {e}")
    finally:
        state.set_port_scan_in_progress(False)


def start_port_scan_async():
    """Démarre l'audit dans un thread séparé. Renvoie False si un scan est déjà en cours."""
    if state.is_port_scan_in_progress():
        return False
    threading.Thread(target=run_port_scan_sync, daemon=True, name="PortScanThread").start()
    return True


def start_initial_scan_delayed(delay_seconds=8):
    """
    Lance un premier audit automatiquement au démarrage (après un court délai
    pour laisser le temps à la détection de passerelle ARP de s'exécuter et
    fournir une cible précise) — pour que la page ne soit pas vide au premier
    chargement, sans bloquer le démarrage du serveur.
    """
    def _delayed():
        time.sleep(delay_seconds)
        if is_available():
            run_port_scan_sync()

    threading.Thread(target=_delayed, daemon=True, name="PortScanInitialThread").start()
