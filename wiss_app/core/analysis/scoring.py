def calculate_security_score(akm, cipher, signal_percent):
    """
    Scoring pondéré : Sécurité de l'algorithme (70%) + Force du signal (30%)
    """
    sec_points = 0
    akm_upper = akm.upper()

    if "WPA3" in akm_upper:
        sec_points = 100
    elif "WPA2" in akm_upper:
        sec_points = 80
    elif "WPA" in akm_upper:
        sec_points = 40
    elif "WEP" in akm_upper:
        sec_points = 10
    elif "OPEN" in akm_upper or akm_upper == "NONE":
        sec_points = 0
    else:
        sec_points = 50  # Défaut pour types hybrides/inconnus

    # Pénalité si chiffrement obsolète (ex: TKIP)
    if "TKIP" in cipher.upper():
        sec_points = max(0, sec_points - 20)

    # Score combiné : 70% sécurité + 30% qualité du signal
    final_score = int((sec_points * 0.7) + (signal_percent * 0.3))
    return max(0, min(100, final_score))
