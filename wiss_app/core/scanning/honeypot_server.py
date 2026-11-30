# honeypot_server.py
"""
honeypot_server.py — Serveur Honeypot HTTP autonome.

Rôle : servir de leurre actif sur le réseau local. Toute connexion reçue
(qu'il s'agisse d'un scan de ports automatisé ou d'une tentative d'accès
manuelle) est considérée comme suspecte par nature : un serveur légitime
n'existe normalement pas à cette adresse/port, donc personne n'a de raison
valide de s'y connecter.

Conçu pour être 100% autonome et réutilisable : ce module ne dépend
d'AUCUN autre fichier du projet WISS. Il peut être importé et exécuté tel
quel dans n'importe quel script Python :

    from honeypot_server import HoneypotServer

    honeypot = HoneypotServer(port=8080)
    honeypot.start()   # bloquant, s'arrête proprement avec Ctrl+C

Pour une intégration dans une application plus large (comme WISS, qui
l'exécute dans un thread d'arrière-plan et veut réagir à chaque capture),
un callback optionnel `on_capture` permet de brancher sa propre logique
(base de données, WebSocket, envoi d'email...) sans toucher à cette classe :

    def ma_reaction(event: dict) -> None:
        ...  # ex: sauvegarder en base, notifier un tableau de bord

    honeypot = HoneypotServer(port=8080, on_capture=ma_reaction)
    honeypot.start()
"""
from __future__ import annotations

import socket
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Optional


class _HoneypotRequestHandler(BaseHTTPRequestHandler):
    """
    Handler HTTP interne. `ThreadingHTTPServer` (voir plus bas) instancie
    une nouvelle exécution de ce handler PAR CONNEXION, dans un thread
    dédié — c'est ce qui permet de gérer plusieurs visiteurs/scanners en
    même temps sans qu'une connexion lente (ou volontairement traînante,
    typique d'un scanner malveillant) ne bloque les suivantes.
    """

    # Réduit au silence les logs par défaut de http.server (une ligne brute
    # par requête sur stderr) : on affiche notre propre format d'alerte à
    # la place, dans `_capture()`.
    def log_message(self, format: str, *args) -> None:  # noqa: A002 (nom imposé par la classe parente)
        return

    def _capture(self) -> None:
        """Construit l'évènement de capture et déclenche l'alerte + le callback."""
        client_ip, client_port = self.client_address
        timestamp = datetime.now()
        user_agent = self.headers.get("User-Agent", "Inconnu")

        event = {
            "ip": client_ip,
            "port": client_port,
            "user_agent": user_agent,
            "method": self.command,
            "path": self.path,
            "timestamp": timestamp.isoformat(timespec="seconds"),
        }

        # --- Format d'alerte imposé, affiché sur CHAQUE connexion captée ---
        print(
            f"🚨 [ALERTE HONEYPOT] Détection d'intrusion depuis "
            f"{client_ip}:{client_port} à {timestamp.strftime('%H:%M:%S')}"
        )

        callback = getattr(self.server, "on_capture", None)
        if callback is not None:
            try:
                callback(event)
            except Exception as e:
                # Le callback de l'appelant ne doit JAMAIS faire planter le
                # serveur honeypot lui-même — une erreur y est simplement
                # signalée, sans interrompre la capture des connexions.
                print(f"[Honeypot] Erreur dans le callback on_capture : {e}")

    def _send_decoy_response(self) -> None:
        """
        Réponse volontairement neutre/plausible : un vrai scanner de ports
        ou un attaquant voit une réponse HTTP générique, sans rien qui
        trahisse la présence d'un honeypot (pas de bannière "HONEYPOT" dans
        le corps de la réponse, qui alerterait un attaquant prudent).
        """
        body = b"<html><body><h1>It works!</h1></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "Apache/2.4.41 (Ubuntu)")
        self.end_headers()
        self.wfile.write(body)

    # --- Toutes les méthodes HTTP courantes sont capturées, pas seulement GET ---
    def do_GET(self) -> None:
        self._capture()
        self._send_decoy_response()

    def do_POST(self) -> None:
        self._capture()
        self._send_decoy_response()

    def do_HEAD(self) -> None:
        self._capture()
        self.send_response(200)
        self.send_header("Server", "Apache/2.4.41 (Ubuntu)")
        self.end_headers()

    def do_PUT(self) -> None:
        self._capture()
        self._send_decoy_response()

    def do_DELETE(self) -> None:
        self._capture()
        self._send_decoy_response()


class HoneypotServer:
    """
    Serveur Honeypot HTTP, actif tant que `start()` tourne.

    Attributs :
        host: interface d'écoute (par défaut "0.0.0.0" = toutes les interfaces).
        port: port d'écoute (par défaut 8080 ; 2222 est un autre choix courant,
              qui imite un service SSH exposé sur un port alternatif).
        on_capture: callback optionnel appelé à chaque connexion captée, avec
              un dict {ip, port, user_agent, method, path, timestamp}.
    """

    def __init__(
        self,
        host: str = "0.0.0.0",
        port: int = 8080,
        on_capture: Optional[Callable[[dict], None]] = None,
    ) -> None:
        self.host: str = host
        self.port: int = port
        self.on_capture: Optional[Callable[[dict], None]] = on_capture
        self._server: Optional[ThreadingHTTPServer] = None
        self._is_running: bool = False
        self._stop_lock = threading.Lock()

    def start(self) -> None:
        """
        Démarre le serveur et BLOQUE (`serve_forever`) jusqu'à Ctrl+C ou
        jusqu'à ce que `stop()` soit appelé depuis un autre thread.

        Pour un usage en arrière-plan (ex: dans une application Flask qui ne
        doit pas être bloquée), lance cette méthode dans un thread :
            threading.Thread(target=honeypot.start, daemon=True).start()
        """
        try:
            self._server = ThreadingHTTPServer((self.host, self.port), _HoneypotRequestHandler)
        except OSError as e:
            print(f"[Honeypot] Impossible de démarrer sur {self.host}:{self.port} : {e}")
            print(f"[Honeypot] Le port {self.port} est peut-être déjà utilisé par un autre programme.")
            return

        # Rendu accessible au handler via `self.server.on_capture` (voir _capture()).
        self._server.on_capture = self.on_capture  # type: ignore[attr-defined]
        self._is_running = True

        print(f"[Honeypot] En écoute sur {self.host}:{self.port} — en attente de connexions...")

        try:
            self._server.serve_forever()
        except KeyboardInterrupt:
            print("\n[Honeypot] Arrêt demandé (Ctrl+C)...")
        finally:
            self.stop()

    def stop(self) -> None:
        """
        Arrêt propre du serveur, appelable depuis n'importe quel thread.
        Protégé par un verrou et idempotent : `stop()` peut être appelé en
        même temps par le code appelant ET par `start()` lui-même (dont le
        `finally` appelle aussi `stop()` quand `serve_forever()` se termine)
        sans déclencher un double arrêt ni un double message dans la console.
        """
        with self._stop_lock:
            if self._server is not None and self._is_running:
                self._is_running = False
                self._server.shutdown()
                self._server.server_close()
                print("[Honeypot] Serveur arrêté proprement.")

    def is_running(self) -> bool:
        return self._is_running


# --- Exécution directe : `python honeypot_server.py` ---
if __name__ == "__main__":
    def _print_capture(event: dict) -> None:
        # Exemple de callback : ici on se contente d'un affichage détaillé
        # supplémentaire : dans une vraie intégration, remplacez ceci par
        # une écriture en base de données, un envoi d'email, etc.
        print(f"    -> User-Agent : {event['user_agent']}")
        print(f"    -> Requête    : {event['method']} {event['path']}")

    server = HoneypotServer(host="0.0.0.0", port=8080, on_capture=_print_capture)
    server.start()