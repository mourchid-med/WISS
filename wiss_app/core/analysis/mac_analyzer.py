# mac_analyzer.py
# Module indépendant pour l'analyse des adresses MAC.
# Remplace aussi le is_locally_administered() dupliqué qui existait
# directement dans l'ancien app.py.

class MacAnalyzer:
    @staticmethod
    def is_locally_administered(mac_address):
        """
        Vérifie si une adresse MAC est 'Localement Administrée' (LAA).
        Le bit U/L (2ème bit du premier octet) est à 1.
        """
        try:
            if not mac_address or ':' not in mac_address:
                return False
            first_byte = int(mac_address.split(':')[0], 16)
            return (first_byte & 0x02) != 0
        except Exception:
            return False

    @staticmethod
    def get_mac_details(mac_address):
        """Retourne une analyse complète de l'adresse MAC."""
        return {
            "address": mac_address,
            "is_laa": MacAnalyzer.is_locally_administered(mac_address)
        }
