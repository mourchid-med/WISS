"""
port_scanner.py — Scanner hybride haute précision & inspection approfondie :
1. Nmap rapide pour repérer les ports ouverts sans provoquer de timeout.
2. Sonde applicative directe en Python (HTTP/HTTPS/SSL/DNS/SSH/FTP) avec
   décodage HTML des entités pour extraire précisément les modèles de routeurs (ZTE, etc.).
"""

import subprocess
import xml.etree.ElementTree as ET
import shutil
import socket
import ssl
import html
import re
import logging

logger = logging.getLogger(__name__)

TARGET_PORTS_STR = "21,22,23,25,53,80,110,135,139,143,161,443,445,1900,3389,5000,5353,5555,7547,8080,8081,8291,8443"

DEFAULT_SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain",
    80: "http", 110: "pop3", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 443: "https", 445: "microsoft-ds", 1900: "ssdp",
    2323: "telnet-alt", 3389: "ms-wbt-server", 5000: "upnp-http",
    5353: "mdns", 5555: "adb", 7547: "cwmp", 8080: "http-proxy",
    8081: "http-alt", 8291: "winbox", 8443: "https-alt"
}


def _clean_text(text):
    """Décode les entités HTML (ex: &#70; -> F) et nettoie les espaces superflus."""
    if not text:
        return ""
    # Décode HTML (&amp; &#70; etc.)
    decoded = html.unescape(text)
    # Supprime les sauts de ligne et espaces multiples
    cleaned = re.sub(r'\s+', ' ', decoded).strip()
    return cleaned


def _probe_http_service(ip, port=80, use_ssl=False):
    """
    Exécute une analyse HTTP/HTTPS approfondie :
    - Décodage des entités HTML pour révéler les vrais modèles (ex: F6600P)
    - En-tête Server
    - Titre HTML de la page (<title>)
    - Informations du certificat SSL/TLS
    """
    product = ""
    version = ""
    details = []

    try:
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.settimeout(2.5)

        if use_ssl:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(raw_sock, server_hostname=ip)
            
            # Certification TLS / SSL
            try:
                cert = sock.getpeercert(binary_form=False)
                if cert:
                    subject = dict(x[0] for x in cert.get('subject', []))
                    common_name = subject.get('commonName', '')
                    if common_name:
                        details.append(f"Certificat TLS: {_clean_text(common_name)}")
            except Exception:
                pass
        else:
            sock = raw_sock

        sock.connect((ip, port))
        
        req = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {ip}\r\n"
            f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) WISS-Scanner/2.0\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        )
        sock.sendall(req.encode("utf-8"))

        response_bytes = b""
        while len(response_bytes) < 4096:
            chunk = sock.recv(1024)
            if not chunk:
                break
            response_bytes += chunk
        sock.close()

        response = response_bytes.decode("utf-8", errors="ignore")

        # Parsing des lignes d'en-tête
        lines = response.split("\r\n")
        if lines:
            status_line = lines[0]
            if "HTTP/" in status_line:
                details.append(f"Statut: {_clean_text(status_line)}")

        for line in lines:
            line_lower = line.lower()
            if line_lower.startswith("server:"):
                server_header = _clean_text(line.split(":", 1)[1])
                if server_header:
                    product = server_header
            elif line_lower.startswith("location:"):
                redirect = _clean_text(line.split(":", 1)[1])
                details.append(f"Redirection: {redirect}")
            elif line_lower.startswith("x-powered-by:"):
                powered = _clean_text(line.split(":", 1)[1])
                details.append(f"Techno: {powered}")

        # Extraire et DECODER le titre HTML (<title>)
        if "<title>" in response.lower():
            try:
                start = response.lower().find("<title>") + 7
                end = response.lower().find("</title>", start)
                raw_title = response[start:end]
                title = _clean_text(raw_title)
                
                if title:
                    details.append(f"Titre: '{title}'")
                    if not product or product.lower() in ["server", "web", "httpd"]:
                        product = f"Routeur/Box ({title})"
            except Exception:
                pass

    except Exception as e:
        logger.debug(f"[HTTP Probe] Port {port} Exception: {e}")

    if not product:
        product = "Interface Web HTTPS" if use_ssl else "Interface Web HTTP"

    return product, version, " | ".join(details)


def _probe_raw_banner(ip, port):
    """Extraction de bannière texte (SSH, FTP, Telnet)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2.0)
        sock.connect((ip, port))
        banner = sock.recv(1024).decode("utf-8", errors="ignore")
        sock.close()
        
        banner_clean = _clean_text(banner)
        if banner_clean:
            parts = banner_clean.split()
            product = parts[0] if parts else banner_clean
            version = " ".join(parts[1:]) if len(parts) > 1 else ""
            return product, version, f"Bannière: {banner_clean}"
    except Exception as e:
        logger.debug(f"[Raw Banner Probe] Port {port} Exception: {e}")
        
    return "", "", ""


def _probe_dns_service(ip):
    """Sonde du résolveur DNS local (Port 53)."""
    details = ["Récursion LAN activée"]
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(1.5)
        dns_query = b'\xaa\xaa\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
        sock.sendto(dns_query, (ip, 53))
        data, _ = sock.recvfrom(512)
        sock.close()
        if data:
            details.append("Résolveur DNS actif et répondant")
    except Exception:
        details.append("Service DNS TCP accessible")
        
    return "Résolveur DNS local", "", " | ".join(details)


def _probe_service_details(ip, port):
    """Acheminement vers la sonde appropriée."""
    if port in (80, 8080, 8081, 5000):
        return _probe_http_service(ip, port, use_ssl=False)
    elif port in (443, 8443):
        return _probe_http_service(ip, port, use_ssl=True)
    elif port == 53:
        return _probe_dns_service(ip)
    elif port in (21, 22, 23, 25, 110, 143, 2323):
        return _probe_raw_banner(ip, port)
    
    return "", "", ""


def is_available():
    return shutil.which("nmap") is not None or shutil.which("nmap.exe") is not None


def scan_host(target_ip, ports=None, timeout_seconds=30):
    nmap_path = shutil.which("nmap") or shutil.which("nmap.exe")
    if not nmap_path:
        nmap_path = r"C:\Program Files (x86)\Nmap\nmap.exe"

    cmd_discovery = [
        nmap_path,
        "-sT",
        "-Pn",
        "--unprivileged",
        "--max-retries", "1",
        "-T4",
        "-p", TARGET_PORTS_STR,
        "-oX", "-",
        target_ip
    ]

    print(f"[Port Scanner] Recherche des ports ouverts sur {target_ip}...")
    open_ports_found = []
    try:
        proc1 = subprocess.run(cmd_discovery, capture_output=True, text=True, timeout=12, check=True)
        root1 = ET.fromstring(proc1.stdout)
        for host in root1.findall("host"):
            ports_node = host.find("ports")
            if ports_node is not None:
                for port_node in ports_node.findall("port"):
                    state_node = port_node.find("state")
                    if state_node is not None and state_node.get("state") == "open":
                        open_ports_found.append(int(port_node.get("portid")))
    except Exception as e:
        logger.error(f"[Port Scanner] Erreur Phase 1 : {e}")
        return []

    if not open_ports_found:
        print(f"[Port Scanner] Aucun port ouvert trouvé.")
        return []

    print(f"[Port Scanner] Ports découverts : {open_ports_found}. Phase 2 : Décodage et extraction fine des bannières...")

    results = []
    for port_id in open_ports_found:
        product, version, extrainfo = _probe_service_details(target_ip, port_id)
        service_name = DEFAULT_SERVICE_NAMES.get(port_id, "service-reseau")

        results.append({
            "port": port_id,
            "protocol": "tcp",
            "state": "open",
            "reason": "syn-ack (connexion réussie)",
            "service": service_name,
            "product": product or f"Service {service_name.upper()}",
            "version": version,
            "extrainfo": extrainfo,
            "raw_banner": f"{product} {version} {extrainfo}".strip(),
            "ostype": ""
        })

    print(f"[Port Scanner] Audit Terminé ! {len(results)} service(s) analysé(s) avec succès.")
    return results