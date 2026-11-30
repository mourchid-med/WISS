"""
config.py — Configuration centrale de l'application WISS.
"""

import os
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "data", "wifi_history.db")
DATABASE_PATH = DB_PATH  # Alias de compatibilité pour le repository d'authentification

# --- Flask / Security (OWASP A02 & A05) ---
SECRET_KEY = os.environ.get("WISS_SECRET_KEY") or os.environ.get("SECRET_KEY")
if not SECRET_KEY:
    raise ValueError(
        "CRITICAL ERROR: 'WISS_SECRET_KEY' (ou 'SECRET_KEY') n'est pas définie dans l'environnement. "
        "Définissez cette variable dans votre fichier .env pour démarrer l'application."
    )

# A05: Origines CORS restreintes (pas de wildcard '*' en production)
_cors_env = os.environ.get("WISS_CORS_ORIGINS") or os.environ.get("CORS_ALLOWED_ORIGINS")
if _cors_env:
    CORS_ALLOWED_ORIGINS = [origin.strip() for origin in _cors_env.split(",") if origin.strip()]
else:
    CORS_ALLOWED_ORIGINS = ["http://localhost:5000", "http://127.0.0.1:5000"]

# A02: Attributs de sécurité des cookies de session
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_SECURE = os.environ.get("FLASK_ENV") == "production"

# --- Scan ---
SCAN_INTERVAL = int(os.environ.get("WISS_SCAN_INTERVAL", 5))

# Whitelist exacte basée sur le matériel réel connu du réseau surveillé.
WHITELIST = {
    #"Fibre_MarocTelecom_2.4G": ["C4:EB:FF:70:94:C2"],
    #"Fibre_MarocTelecom_5G": ["C4:EB:FF:50:94:C3"],
}

# --- Détection d'anomalies ---
Z_SCORE_THRESHOLD = 2.5
MIN_HISTORY_SAMPLES = 20

# Isolation Forest (bonus, PAR SSID uniquement — jamais en mode global)
ML_CONTAMINATION = 0.1
ML_RETRAIN_EVERY = 10  # ré-entraîne le modèle d'un SSID tous les N cycles

# --- Email (Brevo) (OWASP A02) ---
BREVO_API_KEY = os.environ.get("WISS_BREVO_API_KEY")
if not BREVO_API_KEY:
    raise ValueError(
        "CRITICAL ERROR: 'WISS_BREVO_API_KEY' n'est pas définie dans l'environnement. "
        "Veuillez ajouter votre clé d'API Brevo dans le fichier .env."
    )

SENDER_EMAIL = os.environ.get("WISS_SENDER_EMAIL", "mourchidmou80@gmail.com")
RECIPIENT_EMAIL = os.environ.get("WISS_RECIPIENT_EMAIL", "moumourchid3333@gmail.com")
EMAIL_GLOBAL_COOLDOWN_SECONDS = int(os.environ.get("WISS_EMAIL_COOLDOWN", 300))

# --- ARP Spoofing / Rogue Gateway (surveillance passive) ---
GATEWAY_IP = os.environ.get("WISS_GATEWAY_IP", "192.168.1.1")
GATEWAY_MAC_STATIC = os.environ.get("WISS_GATEWAY_MAC", "")  # ex: "C4:EB:FF:70:94:C2", vide = auto-apprentissage

# Nom de l'interface réseau à écouter pour la capture ARP (ex: "Wi-Fi").
# None = laisse Scapy choisir l'interface par défaut du système.
ARP_SNIFF_INTERFACE = os.environ.get("WISS_ARP_INTERFACE") or None

# Fenêtre de temps (secondes) sur laquelle on compte les changements de MAC suspects
ARP_HOST_FLAP_WINDOW_SECONDS = 60
ARP_HOST_FLAP_THRESHOLD = 2

# --- Honeypot (leurre actif) ---
# Note : Le honeypot HTTP/SSH est un leurre conçu pour être scruté sans authentification.
HONEYPOT_ENABLED = os.environ.get("WISS_HONEYPOT_ENABLED", "false").lower() == "true"
HONEYPOT_HOST = os.environ.get("WISS_HONEYPOT_HOST", "0.0.0.0")
HONEYPOT_PORTS = [
    int(p) for p in os.environ.get("WISS_HONEYPOT_PORTS", "8080,2222").split(",") if p.strip()
]