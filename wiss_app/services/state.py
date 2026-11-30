"""
state.py — Remplace les variables globales mutables de l'ancien app.py
(latest_networks, latest_global_score, RSSI_HISTORY, _pending_demo_injection,
table ARP) par un état encapsulé et protégé par un verrou, partagé entre les
threads de fond (scan Wi-Fi, sniffer ARP) et les requêtes Flask.
"""

import threading
import time


class AppState:
    def __init__(self):
        self._lock = threading.Lock()
        self._latest_networks = []
        self._latest_global_score = 100
        self._rssi_history = {}
        self._pending_demo_injection = False

        # --- ARP / Passerelle ---
        self._gateway_ip = None
        self._trusted_gateway_mac = None
        # { "192.168.1.1": {"mac": "AA:BB:...", "history": [{"old_mac":.., "timestamp":..}], "last_seen": ts} }
        self._arp_table = {}
        self._arp_monitor_active = False
        self._arp_frames_seen = 0  # compteur brut, incrémenté même pour les trames filtrées (diagnostic)

        # --- Audit de ports (Nmap) ---
        self._port_scan_result = None      # dernier résultat (analyze_scan_results)
        self._port_scan_in_progress = False
        self._port_scan_timestamp = None
        self._port_scan_target = None

        # --- Honeypot (leurre actif) ---
        self._honeypot_captures = []       # liste des connexions captées (plus récentes en premier)
        self._honeypot_running = {}        # {port: bool} — état par instance (un honeypot peut tourner sur plusieurs ports)
        self._honeypot_max_captures = 500   # borne mémoire : purge les plus anciennes au-delà

    # --- Résultats de scan (pour PDF, dashboard) ---
    def update_scan(self, networks, global_score):
        with self._lock:
            self._latest_networks = networks
            self._latest_global_score = global_score

    def snapshot_scan(self):
        with self._lock:
            return list(self._latest_networks), self._latest_global_score

    # --- Historique RSSI glissant (radar / triangulation) ---
    def push_rssi(self, bssid, raw_rssi, window_size=5):
        with self._lock:
            history = self._rssi_history.setdefault(bssid, [])
            history.append(raw_rssi)
            if len(history) > window_size:
                history.pop(0)
            return list(history)

    def get_rssi_history(self, bssid):
        with self._lock:
            return list(self._rssi_history.get(bssid, []))

    # --- Drapeau démo Evil Twin (consommé une seule fois) ---
    def request_demo_injection(self):
        with self._lock:
            self._pending_demo_injection = True

    def consume_demo_injection(self):
        """Renvoie True une seule fois si une démo a été demandée, puis reset."""
        with self._lock:
            pending = self._pending_demo_injection
            self._pending_demo_injection = False
            return pending

    # --- ARP / Passerelle ---
    def increment_arp_frames_seen(self):
        with self._lock:
            self._arp_frames_seen += 1

    def set_arp_monitor_active(self, active):
        with self._lock:
            self._arp_monitor_active = active

    def is_arp_monitor_active(self):
        with self._lock:
            return self._arp_monitor_active

    def set_gateway_info(self, ip, mac=None):
        """Définit l'IP de la passerelle et, si connue, sa MAC de confiance statique."""
        with self._lock:
            self._gateway_ip = ip
            if mac:
                self._trusted_gateway_mac = mac.upper()

    def get_gateway_info(self):
        with self._lock:
            return self._gateway_ip, self._trusted_gateway_mac

    def update_arp_entry(self, ip, mac, max_history=10, learn_after=3):
        """
        Enregistre une observation ARP. Si l'IP correspond à la passerelle et
        qu'aucune MAC de confiance n'est encore connue, l'apprend automatiquement
        après `learn_after` observations stables (sans changement).
        Renvoie l'historique récent des changements pour cette IP (pour le détecteur).
        """
        mac = mac.upper()
        now = time.time()

        with self._lock:
            entry = self._arp_table.get(ip)

            if entry is None:
                entry = {
                    "mac": mac, "history": [], "count": 1, "last_seen": now,
                    "hostname": None, "vendor": None, "enriched_at": 0,
                }
                self._arp_table[ip] = entry
            else:
                entry["last_seen"] = now
                entry["count"] += 1
                if entry["mac"] != mac:
                    entry["history"].append({"old_mac": entry["mac"], "timestamp": now})
                    if len(entry["history"]) > max_history:
                        entry["history"].pop(0)
                    entry["mac"] = mac

            # Auto-apprentissage de la MAC de la passerelle (si pas de valeur statique)
            if self._gateway_ip and ip == self._gateway_ip and not self._trusted_gateway_mac:
                if entry["count"] >= learn_after and not entry["history"]:
                    self._trusted_gateway_mac = mac

            return list(entry["history"])

    def get_ips_needing_enrichment(self, stale_after_seconds=600):
        """
        Renvoie la liste des (ip, mac) dont le nom/fabricant n'a jamais été résolu,
        ou dont la résolution date de plus de `stale_after_seconds` (un appareil
        peut changer de nom réseau avec le temps). Utilisé par le thread
        d'enrichissement dédié — jamais par le sniffer temps réel.
        """
        with self._lock:
            now = time.time()
            return [
                (ip, data["mac"])
                for ip, data in self._arp_table.items()
                if now - data.get("enriched_at", 0) > stale_after_seconds
            ]

    def set_device_info(self, ip, hostname, vendor):
        """Enregistre le nom/fabricant résolus pour une IP (no-op si l'IP a disparu de la table entre temps)."""
        with self._lock:
            entry = self._arp_table.get(ip)
            if entry is not None:
                entry["hostname"] = hostname
                entry["vendor"] = vendor
                entry["enriched_at"] = time.time()

    def get_arp_snapshot(self):
        """Instantané complet pour l'API/le frontend — jamais de référence directe à l'état interne."""
        with self._lock:
            table_copy = {
                ip: {
                    "mac": data["mac"],
                    "count": data["count"],
                    "last_seen": data["last_seen"],
                    "history": list(data["history"]),
                    "hostname": data.get("hostname"),
                    "vendor": data.get("vendor"),
                    "enrichment_pending": data.get("enriched_at", 0) == 0,
                }
                for ip, data in self._arp_table.items()
            }
            return {
                "gateway_ip": self._gateway_ip,
                "trusted_gateway_mac": self._trusted_gateway_mac,
                "table": table_copy,
                "monitor_active": self._arp_monitor_active,
                "frames_seen": self._arp_frames_seen,
            }

    # --- Audit de ports (Nmap) ---
    def set_port_scan_in_progress(self, in_progress):
        with self._lock:
            self._port_scan_in_progress = in_progress

    def is_port_scan_in_progress(self):
        with self._lock:
            return self._port_scan_in_progress

    def set_port_scan_result(self, target_ip, result):
        with self._lock:
            self._port_scan_result = result
            self._port_scan_target = target_ip
            self._port_scan_timestamp = time.time()

    def get_port_scan_snapshot(self):
        with self._lock:
            return {
                "result": self._port_scan_result,
                "target": self._port_scan_target,
                "timestamp": self._port_scan_timestamp,
                "in_progress": self._port_scan_in_progress,
            }

    # --- Honeypot (leurre actif) ---
    def add_honeypot_capture(self, event: dict):
        """Enregistre une connexion captée par un HoneypotServer (voir honeypot_service.py)."""
        with self._lock:
            self._honeypot_captures.insert(0, event)  # plus récent en premier
            if len(self._honeypot_captures) > self._honeypot_max_captures:
                self._honeypot_captures = self._honeypot_captures[: self._honeypot_max_captures]

    def get_honeypot_captures(self, limit=200):
        with self._lock:
            return list(self._honeypot_captures[:limit])

    def set_honeypot_running(self, port: int, running: bool):
        with self._lock:
            self._honeypot_running[port] = running

    def get_honeypot_status(self):
        with self._lock:
            return dict(self._honeypot_running)


# Instance unique importée partout où les anciens globals étaient utilisés.
state = AppState()
