# extensions.py
#
# Instances d'extensions partagées, créées SANS l'app pour éviter les imports
# circulaires (pattern Application Factory). Tout le code — blueprints,
# services, sockets — importe socketio depuis ICI, jamais une nouvelle
# instance créée ailleurs.
#
# IMPORTANT : async_mode='threading' est FORCÉ explicitement. Sans ça,
# Flask-SocketIO choisit automatiquement 'eventlet' ou 'gevent' s'ils sont
# installés sur la machine — ces bibliothèques monkey-patchent les sockets
# Python en profondeur pour du multitâche coopératif, ce qui casse
# silencieusement la capture de trames brutes de Scapy (qui utilise des
# sockets bruts / Npcap directement). Résultat observé sans ce correctif :
# le thread de capture ARP démarre, ne plante pas, mais ne reçoit jamais
# aucune trame. En forçant 'threading', on garantit des threads OS
# classiques partout, identiques à un script Scapy autonome qui fonctionne.

from flask_socketio import SocketIO

socketio = SocketIO(cors_allowed_origins="*", async_mode="threading")
