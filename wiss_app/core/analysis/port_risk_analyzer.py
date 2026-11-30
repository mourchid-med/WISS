"""
port_risk_analyzer.py — Moteur d'analyse comportementale, de vulnérabilités et de durcissement.
Inspecte les bannières brutes, détecte les modèles de matériel, évalue les failles et génère
des recommandations d'audit personnalisées.
"""

import re
import html

CRITICAL_PORTS = {
    23: "Telnet — Protocole non chiffré, hautement vulnérable aux attaques par force brute et botnets.",
    135: "RPC Endpoint Mapper — Exposition de services internes Windows/Samba.",
    139: "NetBIOS-SSN — Partage de fichiers non chiffré.",
    2323: "Telnet alternatif — Très ciblé par les malwares IoT.",
    7547: "TR-069/CWMP — Protocole de gestion à distance FAI (vecteur de failles RCE historiques).",
    5555: "Android Debug Bridge (ADB) — Interface de débogage souvent ouverte sans mot de passe.",
}

WARNING_PORTS = {
    21: "FTP — Transfert de fichiers en clair.",
    25: "SMTP — Serveur mail pouvant présenter un risque de relais ouvert (Open Relay).",
    110: "POP3 — Messagerie non chiffrée.",
    143: "IMAP — Accès aux courriels non chiffré.",
    161: "SNMP (UDP) — Protocole de gestion réseau. Les communautés par défaut fuient la topologie réseau.",
    445: "SMB — Partage Windows (vecteur historique EternalBlue/WannaCry).",
    1900: "UPnP/SSDP — Permet la redirection automatique de ports sans authentification.",
    3389: "RDP — Bureau à distance, sujet aux attaques par force brute.",
    5000: "UPnP / Interface web alternative.",
    8291: "Mikrotik Winbox — Interface d'administration.",
}

INFO_PORTS = {
    22: "SSH — Accès distant sécurisé.",
    53: "DNS — Relais DNS local. La récursion doit être fermée vers l'extérieur.",
    80: "Interface Web HTTP — Interface d'administration non chiffrée.",
    443: "Interface Web HTTPS — Interface d'administration chiffrée.",
    993: "IMAPS — IMAP chiffré via TLS.",
    995: "POP3S — POP3 chiffré via TLS.",
    5353: "mDNS (ZeroConf/Bonjour) — Découverte de services locaux.",
    8080: "Interface Web alternative (HTTP).",
    8081: "Flux vidéo / Caméra IP / Proxy web.",
    8443: "Interface Web alternative (HTTPS).",
}

# Base de détection sur bannières/mots-clés sensibles
VULN_KEYWORDS = [
    (r"dropbear 0\.", "Version Dropbear SSH obsolète et vulnérable."),
    (r"httpd 2\.[02]", "Serveur Web Apache HTTPd en fin de vie (EOL)."),
    (r"php/5\.", "Version PHP 5.x obsolète comportant de nombreuses CVEs."),
    (r"openssl/0\.9|openssl/1\.0\.1", "Version OpenSSL vulnérable (ex: Heartbleed)."),
    (r"busybox", "Environnement embarqué BusyBox détecté."),
    (r"debug|test|admin", "Indicateur de mode test/débogage dans la bannière."),
]


def _decode_html_entities(text):
    """Décode les entités HTML (ex: &#70;&#54;&#54;&#48;&#48;&#80; -> F6600P)."""
    try:
        return html.unescape(text)
    except Exception:
        return text


def _extract_device_fingerprint(raw_data):
    """Analyse les bannières brutes pour en extraire le modèle exact d'équipement."""
    decoded = _decode_html_entities(raw_data)
    
    # Recherche du modèle ZTE F6600P ou assimilés
    zte_match = re.search(r"F\d{4}[A-Z]?", decoded, re.IGNORECASE)
    if zte_match:
        return f"Équipement détecté : Routeur/Box ZTE modèle {zte_match.group(0)}"
    
    if "Livebox" in decoded:
        return "Équipement détecté : Orange Livebox"
    if "Freebox" in decoded:
        return "Équipement détecté : Freebox"
    
    return ""


def _classify_port(port):
    if port in CRITICAL_PORTS:
        return "CRITICAL", CRITICAL_PORTS[port]
    if port in WARNING_PORTS:
        return "WARNING", WARNING_PORTS[port]
    if port in INFO_PORTS:
        return "INFO", INFO_PORTS[port]
    return "INFO", f"Port {port} ouvert non répertorié — contrôle manuel recommandé."


def _generate_recommendation(port, severity):
    if port in (23, 2323):
        return "Désactivez Telnet et passez exclusivement sur SSH (port 22) avec clés RSA/Ed25519."
    if port in (21, 25, 110, 143):
        return "Protocole non chiffré. Activez sa déclinaison SSL/TLS (SFTP, IMAPS, POP3S)."
    if port == 1900:
        return "Désactivez l'UPnP dans l'interface de votre box pour empêcher les redirections de ports automatiques."
    if port in (80, 8080):
        return "Forcez la redirection HTTP vers HTTPS et modifiez impérativement le mot de passe d'administration par défaut."
    if port == 53:
        return "Assurez-vous que la récursion DNS n'est pas accessible depuis l'IP publique WAN."
    if severity == "CRITICAL":
        return "Fermez ce port sur votre pare-feu ou restreignez l'accès à votre sous-réseau local."
    return "Assurez-vous que le firmware du périphérique est à jour."


def get_global_recommendations(scan_results):
    """Génère une liste d'actions de durcissement globales basées sur l'ensemble des ports ouverts."""
    recs = []
    open_ports = [r.get("port") for r in scan_results if r.get("state") == "open"]

    if 80 in open_ports and 443 in open_ports:
        recs.append({
            "category": "Administration Web",
            "title": "Redirection HTTPS obligatoire",
            "description": "Les ports 80 (HTTP) et 443 (HTTPS) sont tous deux ouverts. Activez l'option de redirection automatique HTTP -> HTTPS dans l'interface d'administration."
        })
    elif 80 in open_ports and 443 not in open_ports:
        recs.append({
            "category": "Administration Web",
            "title": "Activer le chiffrement TLS",
            "description": "L'interface Web d'administration n'est accessible qu'en clair (HTTP). Les identifiants circulent en texte brut sur le LAN."
        })

    if 53 in open_ports:
        recs.append({
            "category": "Services Réseau",
            "title": "Vérification de la récursion DNS",
            "description": "Le résolveur DNS local est actif. Vérifiez que les requêtes récursives provenant d'interfaces externes (WAN) sont bloquées pour éviter les attaques par amplification DNS."
        })

    if any(p in open_ports for p in [139, 445]):
        recs.append({
            "category": "Partage de Fichiers",
            "title": "Restriction du protocole SMB",
            "description": "Des ports SMB/NetBIOS sont ouverts. Assurez-vous que SMBv1 est désactivé et que l'accès anonyme est interdit."
        })

    if 1900 in open_ports:
        recs.append({
            "category": "Gestion de Port",
            "title": "Désactivation de l'UPnP",
            "description": "Le service UPnP permet aux équipements du LAN de créer des règles de redirection de port automatiques sur le routeur sans contrôle administrateur."
        })

    return recs


def analyze_scan_results(scan_results):
    """
    Prend en entrée les résultats Nmap/Sonde bruts et produit une évaluation de sécurité complète.
    """
    findings = []
    score = 100
    detected_devices = []

    open_ports = [r for r in scan_results if r.get("state") == "open"]

    for entry in open_ports:
        port = entry["port"]
        product = entry.get("product", "")
        version = entry.get("version", "")
        extrainfo = entry.get("extrainfo", "")
        raw_banner = entry.get("raw_banner", "")
        
        severity, reason = _classify_port(port)

        # Inspection approfondie de la bannière globale
        full_context = f"{product} {version} {extrainfo} {raw_banner}"
        
        # Tentative d'identification d'équipement embarqué
        device_id = _extract_device_fingerprint(full_context)
        if device_id and device_id not in detected_devices:
            detected_devices.append(device_id)

        # Recherche de vulnérabilités connues dans la bannière
        version_insights = []
        for pattern, vuln_msg in VULN_KEYWORDS:
            if re.search(pattern, full_context, re.IGNORECASE):
                version_insights.append(vuln_msg)
                if severity == "INFO":
                    severity = "WARNING"

        # Pénalité du score de posture
        if severity == "CRITICAL":
            score -= 30
        elif severity == "WARNING":
            score -= 15
        else:
            score -= 5

        findings.append({
            "port": port,
            "protocol": entry.get("protocol", "tcp"),
            "service": entry.get("service", "inconnu"),
            "product": product or ("Box/Routeur" if port in (80, 443) else "Non identifié"),
            "version": version,
            "extrainfo": extrainfo,
            "raw_banner": raw_banner,
            "severity": severity,
            "reason": reason,
            "version_insights": version_insights,
            "recommendation": _generate_recommendation(port, severity)
        })

    findings.sort(key=lambda f: {"CRITICAL": 0, "WARNING": 1, "INFO": 2}[f["severity"]])

    return {
        "findings": findings,
        "posture_score": max(0, score),
        "open_ports_count": len(open_ports),
        "critical_count": sum(1 for f in findings if f["severity"] == "CRITICAL"),
        "warning_count": sum(1 for f in findings if f["severity"] == "WARNING"),
        "detected_devices": detected_devices,
        "global_recommendations": get_global_recommendations(scan_results)
    }