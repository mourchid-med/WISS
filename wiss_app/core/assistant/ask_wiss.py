import re
import unicodedata
import ollama
from wiss_app.core.db_service import get_connection


def clean_text(text):
    if not text:
        return ""
    text = text.lower().strip()
    text = unicodedata.normalize('NFD', text).encode('ascii', 'ignore').decode("utf-8")
    return re.sub(r'[^\w\s]', ' ', text).strip()


def get_context_data():
    try:
        with get_connection() as conn:
            # 1. Inspection dynamique des colonnes de la table wifi_scans
            cursor = conn.execute("PRAGMA table_info(wifi_scans)")
            columns = [col[1] for col in cursor.fetchall()]

            time_col = None
            for candidate in ['timestamp', 'created_at', 'scan_time', 'date']:
                if candidate in columns:
                    time_col = candidate
                    break

            # 2. Filtrage strict sur le DERNIER CYCLE
            if time_col:
                query_stats = f"""
                    SELECT AVG(security_score) as score, COUNT(DISTINCT bssid) as total 
                    FROM wifi_scans 
                    WHERE {time_col} = (SELECT MAX({time_col}) FROM wifi_scans)
                """
                query_anomalies = f"""
                    SELECT ssid, bssid, anomaly_type 
                    FROM wifi_scans 
                    WHERE {time_col} = (SELECT MAX({time_col}) FROM wifi_scans) AND is_anomaly = 1
                """
            elif 'scan_id' in columns:
                query_stats = """
                    SELECT AVG(security_score) as score, COUNT(DISTINCT bssid) as total 
                    FROM wifi_scans 
                    WHERE scan_id = (SELECT MAX(scan_id) FROM wifi_scans)
                """
                query_anomalies = """
                    SELECT ssid, bssid, anomaly_type 
                    FROM wifi_scans 
                    WHERE scan_id = (SELECT MAX(scan_id) FROM wifi_scans) AND is_anomaly = 1
                """
            else:
                query_stats = """
                    SELECT AVG(security_score) as score, COUNT(DISTINCT bssid) as total 
                    FROM (SELECT security_score, bssid FROM wifi_scans ORDER BY id DESC LIMIT 20)
                """
                query_anomalies = """
                    SELECT ssid, bssid, anomaly_type 
                    FROM wifi_scans WHERE is_anomaly = 1 ORDER BY id DESC LIMIT 5
                """

            stats = conn.execute(query_stats).fetchone()
            anomalies_rows = conn.execute(query_anomalies).fetchall()

            raw_score = stats[0] if stats else None
            total_val = stats[1] if stats else 0
            score_final = round(raw_score) if raw_score is not None else "N/A"

            # Formatage propre des anomalies en texte lisible pour l'IA
            anomalies_list = []
            if anomalies_rows:
                for row in anomalies_rows:
                    ssid = row[0] or "Réseau masqué"
                    bssid = row[1] or "BSSID inconnu"
                    anom_type = row[2] or "Anomalie détectée"
                    anomalies_list.append(f"- {anom_type} sur {ssid} ({bssid})")

            # 3. Log de contrôle
            print(f"🤖 [CHATBOT CONTEXT] -> Score: {score_final}/100 | Réseaux: {total_val} | Anomalies: {len(anomalies_list)}")

            return {
                "score": score_final,
                "total": total_val or 0,
                "anomalies_count": len(anomalies_list),
                "anomalies_text": "\n".join(anomalies_list) if anomalies_list else "Aucune anomalie détectée",
            }

    except Exception as e:
        print(f"⚠️ Erreur SQL/DB dans get_context_data : {e}")
        return {
            "score": "N/A",
            "total": 0,
            "anomalies_count": 0,
            "anomalies_text": "Aucune",
        }


def ask(question, history=None):
    if not question or not question.strip():
        return "Bonjour ! Posez-moi une question sur votre réseau Wi-Fi."

    q_clean = clean_text(question)

    if q_clean in ["salut", "bonjour", "bonjours", "hello", "hi", "coucou", "allo"]:
        return "Bonjour ! Je suis WISS AI. Comment puis-je vous aider ?"

    ctx = get_context_data()

    # Définition explicite de l'état du réseau pour guidage strict
    if ctx['anomalies_count'] > 0:
        status_str = f"⚠️ CRITIQUE ({ctx['anomalies_count']} anomalie(s) active(s))"
    else:
        status_str = "✅ SAIN (Aucune anomalie)"

    system_prompt = f"""Tu es WISS AI, l'assistant expert en sécurité Wi-Fi du Dashboard WISS.

[DONNÉES TEMPS RÉEL DU DERNIER SCAN]
- Score global de sécurité : {ctx['score']}/100
- Nombre de réseaux détectés : {ctx['total']}
- ÉTAT DU RÉSEAU : {status_str}
- Détails des anomalies ({ctx['anomalies_count']}) :
{ctx['anomalies_text']}

[RÈGLES DE COHÉRENCE ABSOLUES]
1. Donne toujours la valeur exacte de {ctx['score']}/100 si l'utilisateur demande le score.
2. Si l'état est CRITIQUE, ne dis JAMAIS que le réseau est sain ou qu'il n'y a pas de danger.
3. Si l'utilisateur demande "quoi faire", "et maintenant" ou des conseils :
   - Recommande d'examiner l'onglet 'Alertes'.
   - Recommande d'isoler/analyser les APs suspects (Evil Twin / Rogue AP).
   - Propose de relancer un scan.
4. Sois concis (2 phrases max), professionnel et précis."""

    messages = [{'role': 'system', 'content': system_prompt}]

    # Intégration des 6 derniers messages de l'historique
    if history and isinstance(history, list):
        for msg in history[-6:]:
            if isinstance(msg, dict) and 'role' in msg and 'content' in msg:
                messages.append({'role': msg['role'], 'content': msg['content']})

    messages.append({'role': 'user', 'content': question})

    try:
        response = ollama.chat(
            model='qwen2.5:1.5b',
            messages=messages,
            options={
                'num_predict': 150,
                'temperature': 0.1,  # Zéro hallucination sur les chiffres
            },
        )
        return response['message']['content']
    except Exception as e:
        print(f"⚠️ Erreur Ollama : {e}")
        if ctx['anomalies_count'] > 0:
            return f"⚠️ **Attention** : {ctx['anomalies_count']} anomalie(s) active(s). Consulter la rubrique Alertes."
        return f"📊 **Score actuel** : **{ctx['score']}/100** | Réseaux : **{ctx['total']}**."