"""
sockets/events.py — emplacement dédié aux futurs handlers `@socketio.on(...)`
(ex : messages du client vers le serveur). Les émissions serveur -> client
actuelles (wifi_update, system_alert) restent dans scan_service.py et
alert_manager.py, au plus près du code qui produit la donnée.

Ce module est importé (même vide pour l'instant) par create_app() pour
garder un point d'entrée unique où enregistrer ces handlers plus tard,
par exemple :

    from extensions import socketio

    @socketio.on('connect')
    def handle_connect():
        print('[SocketIO] Client connecté')
"""
