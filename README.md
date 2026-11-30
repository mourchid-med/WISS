# WISS — Wireless Intrusion Security System

Version restructurée : Application Factory + Blueprints Flask, accès
SQLite centralisé (WAL), état partagé thread-safe. Voir
`WISS_Architecture_Migration.md` pour le détail du raisonnement.

## Installation

```bash
pip install -r requirements.txt
```

## Pages de la plateforme

| Page | URL | Ce qu'elle fait |
|---|---|---|
| **Dashboard** | `/` | Vue d'ensemble condensée : score global, stats clés, mini-tendance, top réseaux, journal court |
| **Réseaux** | `/networks` | Inventaire complet des réseaux détectés, recherche + filtre par statut |
| **Audit Passerelle** | `/portscan` | Scan de ports réel (Nmap) sur votre routeur — score de posture de sécurité, détail des services exposés |
| **Radar & Heatmap** | `/heatmap` | Radar de localisation en direct, carte de chaleur historique, enregistrement manuel de points de mesure |
| **Alertes** | `/alerts` | Flux d'évènements en temps réel + historique persistant filtrable par sévérité |
| **Tendances** | `/trends` | Analytique historique : évolution du score, anomalies par cycle, statistiques cumulées |
| **Rapports** | `/reports` | Export PDF instantané + rapport comparatif entre deux horodatages |

Un **assistant flottant** (bulle en bas à droite, `/api/ask`) est disponible sur toutes les pages.

Toutes les pages partagent la même sidebar de navigation et la même charte graphique
(`static/css/theme.css`) : fond charbon-bleu, accent menthe phosphorescent pour l'état
sain, corail pour les menaces critiques, ambre pour les avertissements, violet pour
le mode simulation.

## Détection ARP Spoofing / Rogue Gateway (surveillance passive)

En plus de la surveillance Wi-Fi, WISS écoute passivement le trafic ARP de
votre réseau (aucune émission de trame — 100% passif) pour détecter les
attaques de type Man-in-the-Middle par empoisonnement du cache ARP :

- **Détection de l'IP de la passerelle** : automatique (table de routage système), avec repli sur `config.GATEWAY_IP`.
- **MAC de confiance** : apprise automatiquement après 3 observations stables, ou fixée via `WISS_GATEWAY_MAC`.
- **Alerte CRITIQUE** si la passerelle répond soudain avec une MAC différente de celle de confiance.
- **Alerte WARNING** si un hôte quelconque change de MAC plusieurs fois en moins d'une minute (flapping suspect).
- Les alertes ARP passent par le **même pipeline** que les alertes Wi-Fi (`alert_manager.py`, table `alerts`, page `/alerts`, flux SocketIO `new_alert`) — aucune nouvelle page n'a été nécessaire pour les alertes elles-mêmes.
- **Identification des appareils** (page `/devices`) : chaque appareil détecté est enrichi avec son **fabricant** (base OUI Wireshark via `manuf`, ~45 000 constructeurs, 100% hors-ligne — aucun appel réseau externe) et son **nom d'hôte** (DNS inversé, puis NetBIOS sur Windows en secours). Cette résolution se fait dans un thread dédié à cadence lente (5s entre deux appareils) pour ne jamais ralentir la capture ARP en temps réel.
- Nécessite `scapy` (capture) et `manuf` (fabricants) et, sous Windows, des droits administrateur pour la capture. **Se désactive proprement** (sans jamais planter le reste de l'app) si l'un de ces éléments est absent ou les droits insuffisants — un badge sur les pages Alertes/Appareils indique l'état (Active / Inactive).
- **Limite Wi-Fi connue et importante** : sur un réseau chiffré (WPA2/WPA3), une carte Wi-Fi en mode normal ne voit que son propre trafic + les diffusions relayées par le point d'accès — jamais le trafic unicast entre deux *autres* appareils. La capture passive peut donc mettre du temps à "voir" tous les appareils, ou n'en voir qu'une partie. Le bouton **"Scanner tout le réseau"** (page `/devices`, toujours accessible mais retirée du menu principal — voir ci-dessous) contourne cette limite : il envoie une requête ARP directe à chaque IP du sous-réseau, forçant chaque appareil actif à répondre directement à WISS (trafic 100% normal, identique à `arp-scan`/`arping`) — les résultats alimentent la même table que la capture passive.
- **Note sur l'isolation réseau** : si votre routeur a l'option "Isolation AP / Client Isolation" activée (fréquente sur les box FAI), aucun appareil Wi-Fi ne peut voir ou joindre un autre appareil Wi-Fi — la page `/devices` restera alors peu utile, quelle que soit la méthode logicielle employée. La détection d'usurpation de passerelle (ARP spoofing) n'est PAS affectée par cette limite : chaque appareil doit toujours pouvoir joindre la passerelle pour avoir internet.

## Audit de la passerelle (scan de ports Nmap)

Page `/portscan` — scan de ports réel sur votre routeur via le **véritable moteur Nmap** (bibliothèque `python-nmap`, qui pilote le binaire `nmap` en sous-processus). Contrairement à l'inventaire d'appareils, cette fonctionnalité **fonctionne toujours**, quelle que soit l'isolation Wi-Fi de votre réseau — c'est toujours votre machine qui interroge directement la passerelle.

- **Prérequis supplémentaire** : contrairement aux autres dépendances, `nmap` n'est PAS un paquet pip — installez le binaire séparément depuis [nmap.org/download.html](https://nmap.org/download.html), puis `pip install python-nmap`.
- Scan en mode `-sT` (TCP connect), qui ne nécessite **pas** de droits administrateur, contrairement au scan SYN classique.
- Un premier audit se lance automatiquement 8 secondes après le démarrage du serveur ; relancez-le à tout moment avec le bouton "Lancer l'audit".
- **Score de posture** (0-100) : pénalise les ports historiquement à risque (Telnet, TR-069/CWMP — vecteurs d'attaque massifs sur les box FAI type Mirai), les services mal sécurisés par défaut (FTP, UPnP, RDP exposé), et note simplement la présence des services attendus (SSH, interface web d'admin).
- Se désactive proprement (page utilisable, message clair) si Nmap n'est pas installé.

Scripts complémentaires (hors application, à lancer séparément) :
- `scripts/diagnostics/check_arp_sniffing.py` — vérifie que la capture ARP fonctionne sur votre machine.
- `scripts/demo/arp_spoof_demo.py` — génère volontairement une fausse trame ARP pour déclencher l'alerte pendant une démonstration (⚠️ à n'utiliser que sur votre propre réseau).

## Configuration (variables d'environnement, toutes optionnelles)

```bash
export WISS_SECRET_KEY="une-vraie-cle-secrete"
export WISS_BREVO_API_KEY="votre_cle_brevo"       # notifications email — désactivées si absent
export WISS_SENDER_EMAIL="expediteur@example.com"
export WISS_RECIPIENT_EMAIL="destinataire@example.com"
export WISS_CORS_ORIGINS="*"                       # à restreindre en production
export WISS_SCAN_INTERVAL=5                        # secondes entre deux cycles de scan
export WISS_GATEWAY_IP="192.168.1.1"                # repli si la détection auto échoue
export WISS_GATEWAY_MAC=""                          # vide = auto-apprentissage, ou ex: "C4:EB:FF:70:94:C2"
export WISS_ARP_INTERFACE=""                        # vide = interface par défaut du système
```

⚠️ **Important** : l'ancien fichier `email_notifier.py` contenait une vraie
clé API Brevo en clair. Si vous réutilisez cette clé, **régénérez-la**
d'abord dans votre tableau de bord Brevo avant de la mettre dans
`WISS_BREVO_API_KEY`.

## Lancer le serveur

```bash
python run.py
```

Le dashboard est servi sur `http://127.0.0.1:5000`.

## Structure du projet

```
config.py                 # configuration centralisée (env vars)
extensions.py              # instance SocketIO unique
run.py                     # point d'entrée
wiss_app/
├── core/                  # logique métier pure (scanning, analyse, alerting, reporting...)
├── services/              # orchestration (threads, état partagé, connexion DB)
├── repositories/           # seule couche qui parle SQL
├── blueprints/             # routes HTTP (dashboard, heatmap, reporting, assistant)
└── sockets/                # handlers SocketIO côté serveur
templates/                 # dashboard, networks, heatmap, alerts, trends, reports + base.html
static/                    # theme.css, js/ (une logique par page + assistant + statut socket), img/
scripts/maintenance/       # scripts ponctuels (migration schéma, test email)
data/                      # wifi_history.db (généré au premier lancement)
output/                    # PDF générés par l'export
```

## Scripts de maintenance

- `scripts/maintenance/fix_heatmap_db.py` : à lancer une seule fois si vous
  réutilisez une ancienne base `wifi_history.db` qui ne contient pas encore
  les colonnes `rssi` / `pos_x` / `pos_y`. Une base fraîche les a déjà.
- `scripts/maintenance/test_email.py` : test manuel d'envoi d'une alerte email.

## Ce qui a changé par rapport à la version originale

- Mode SQLite WAL + `busy_timeout` partout (`wiss_app/services/db_service.py`)
  → élimine l'essentiel des risques de `database is locked`.
- Bug corrigé : `app.run()` bloquant empêchait `socketio.run()` de jamais
  s'exécuter. `run.py` ne fait plus qu'un seul appel de démarrage.
- Bug corrigé : `wifi_monitor.py` appelait `alert_manager.log_alert_and_emit()`,
  une fonction qui n'existait pas dans l'ancien `alert_manager.py`.
- Bug corrigé : `generate_pdf_report()` était appelée avec un paramètre
  `comparison_data` qu'elle n'acceptait pas.
- Secrets (clé Brevo, `SECRET_KEY`) sortis du code vers des variables
  d'environnement.
- Globals (`latest_networks`, `RSSI_HISTORY`, `_pending_demo_injection`)
  remplacés par `wiss_app/services/state.py`, thread-safe.
