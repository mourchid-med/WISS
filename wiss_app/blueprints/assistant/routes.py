import re
import unicodedata
import ollama
from flask import Blueprint, jsonify, request
from wiss_app.services.db_service import get_connection

assistant_bp = Blueprint('assistant', __name__)


def clean_text(text):
    if not text:
        return ""
    text = text.lower().strip()
    text = unicodedata.normalize('NFD', text).encode('ascii', 'ignore').decode("utf-8")
    return re.sub(r'[^\w\s]', ' ', text).strip()


def get_context_data():
    """
    Récupère l'état exact du dernier cycle de scan ainsi que le détail des anomalies.
    """
    try:
        with get_connection() as conn:
            cursor = conn.execute("PRAGMA table_info(wifi_scans)")
            columns = [col[1] for col in cursor.fetchall()]

            where_clause = ""
            if 'scan_id' in columns:
                where_clause = "WHERE scan_id = (SELECT MAX(scan_id) FROM wifi_scans)"
            elif 'created_at' in columns or 'timestamp' in columns:
                time_col = 'created_at' if 'created_at' in columns else 'timestamp'
                where_clause = f"WHERE {time_col} = (SELECT MAX({time_col}) FROM wifi_scans)"

            if where_clause:
                query_stats = f"SELECT AVG(security_score), COUNT(DISTINCT bssid) FROM wifi_scans {where_clause}"
                query_anomalies = f"SELECT ssid, anomaly_type FROM wifi_scans {where_clause} AND is_anomaly = 1"
            else:
                query_stats = "SELECT AVG(security_score), COUNT(DISTINCT bssid) FROM wifi_scans ORDER BY id DESC LIMIT 20"
                query_anomalies = "SELECT ssid, anomaly_type FROM wifi_scans WHERE is_anomaly = 1 ORDER BY id DESC LIMIT 10"

            stats = conn.execute(query_stats).fetchone()
            anomalies_rows = conn.execute(query_anomalies).fetchall()

            score_val = round(stats[0]) if (stats and stats[0] is not None) else "N/A"
            total_val = stats[1] if stats else 0

            anomalies_list = [f"{r[0] or 'Réseau masqué'} ({r[1] or 'Anomalie détectée'})" for r in anomalies_rows]

            return {
                "score": score_val,
                "total": total_val,
                "anomalies_count": len(anomalies_list),
                "anomalies_details": anomalies_list
            }

    except Exception as e:
        print(f"⚠️ Erreur DB Assistant: {e}")
        return {"score": "N/A", "total": 0, "anomalies_count": 0, "anomalies_details": []}


@assistant_bp.route('/ask', methods=['POST'])
def handle_ask():
    data = request.get_json() or {}
    question = data.get('question', '')
    history = data.get('history', [])

    if not question or not question.strip():
        msg = "Bonjour ! Posez-moi une question sur votre réseau Wi-Fi."
        return jsonify({'reply': msg, 'answer': msg, 'response': msg, 'message': msg})

    q_clean = clean_text(question)
    ctx = get_context_data()

    # Conversion du score pour conditions numériques
    try:
        score_num = int(ctx['score'])
    except (ValueError, TypeError):
        score_num = 0

    # -------------------------------------------------------------
    # 1. INTERCEPTION DÉTERMINISTE (Règles strictes & gestion des fautes)
    # -------------------------------------------------------------

    # A. Salutations
    if q_clean in ["salut", "bonjour", "bonjours", "hello", "hi", "coucou", "slt"]:
        msg = "Bonjour ! Je suis WISS AI, votre assistant de sécurité Wi-Fi. Comment puis-je vous aider ?"
        return jsonify({'reply': msg, 'answer': msg, 'response': msg, 'message': msg})

    # B. Demande explicite des anomalies ("les annomalie", "les alertes", "des dangers")
    if any(w in q_clean for w in ["anomalie", "anomalies", "annomalie", "annomalies", "alerte", "alertes", "alert", "alerts"]):
        if ctx['anomalies_count'] > 0:
            details_formatted = "\n".join([f"• **{item}**" for item in ctx['anomalies_details']])
            msg = f"⚠️ **{ctx['anomalies_count']} anomalie(s) détectée(s)** :\n{details_formatted}\n\nConsultez l'onglet **Alertes** pour plus de précisions."
        else:
            msg = "✅ Aucune anomalie active n'est actuellement détectée sur le réseau."
        return jsonify({'reply': msg, 'answer': msg, 'response': msg, 'message': msg})

    # C. Nombre de réseaux ("les resaux", "combien de reseaux")
    if any(w in q_clean for w in ["reseau", "reseaux", "resau", "resaux", "nombre"]):
        msg = f"📡 Il y a actuellement **{ctx['total']} réseau(x)** à portée surveillé(s) par le système."
        return jsonify({'reply': msg, 'answer': msg, 'response': msg, 'message': msg})

    # D. Demande d'État ("etat", "status", "sante", "situation")
    if any(w in q_clean for w in ["etat", "status", "sante", "situation"]):
        if ctx['anomalies_count'] > 0:
            msg = f"🚨 **État Critique** : {ctx['anomalies_count']} anomalie(s) active(s). Score : **{ctx['score']}/100**. Vérifiez l'onglet **Alertes**."
        elif score_num < 80:
            msg = f"🟧 **État Moyen** : Aucune anomalie active, mais le score est de **{ctx['score']}/100**. Des optimisations sont recommandées."
        else:
            msg = f"✅ **État Optimal** : Réseau sain avec un score de **{ctx['score']}/100** ({ctx['total']} réseaux surveillés)."
        return jsonify({'reply': msg, 'answer': msg, 'response': msg, 'message': msg})

    # E. Demande de Score ("score", "note")
    if any(w in q_clean for w in ["score", "note"]):
        if ctx['anomalies_count'] > 0:
            msg = f"📊 Le score global de sécurité est de **{ctx['score']}/100**. Le réseau est dégradé par {ctx['anomalies_count']} anomalie(s) active(s)."
        else:
            msg = f"📊 Le score global de sécurité est de **{ctx['score']}/100** (basé sur {ctx['total']} réseaux à portée)."
        return jsonify({'reply': msg, 'answer': msg, 'response': msg, 'message': msg})

    # F. Relances, Avis & Demande d'Actions ("et maintenant", "et mainten", "tu pense quoi", "tu propose quoi", "quoi faire")
    action_keywords = [
        "maintenant", "mainten", "apres", "ensuite", "faire", "action", 
        "conseil", "recommandation", "solution", "pense", "propose", "avis", "suggere", "quoi"
    ]
    if any(w in q_clean for w in action_keywords):
        if ctx['anomalies_count'] > 0:
            details_formatted = "\n".join([f"• {item}" for item in ctx['anomalies_details']])
            msg = (
                f"🚨 **Situation Prioritaire ({ctx['anomalies_count']} anomalie(s) active(s))** :\n"
                f"Anomalie(s) identifiée(s) :\n{details_formatted}\n\n"
                f"**Plan d'action d'urgence** :\n"
                f"1. Accédez à l'onglet **Alertes** pour analyser l'AP suspect.\n"
                f"2. Inspectez ou isolez l'équipement pour neutraliser un potentiel Rogue AP / Evil Twin.\n"
                f"3. Relancez un scan complet pour valider la résolution."
            )
        elif score_num < 80:
            msg = (
                f"🛠️ **Recommandations pour améliorer votre score ({ctx['score']}/100)** :\n"
                f"1. **Chiffrement** : Privilégiez au minimum le **WPA2-AES** ou le **WPA3**.\n"
                f"2. **WPS** : Désactivez la fonctionnalité WPS sur votre routeur.\n"
                f"3. **Clé Wi-Fi** : Utilisez un mot de passe fort d'au moins 12 caractères complexes."
            )
        else:
            msg = f"✅ Le réseau est optimal (Score : **{ctx['score']}/100**). Aucune intervention n'est requise pour le moment."
        return jsonify({'reply': msg, 'answer': msg, 'response': msg, 'message': msg})

    # -------------------------------------------------------------
    # 2. TRAITEMENT PAR LLM (Ollama) POUR LES QUESTIONS THÉORIQUES / LIBRES
    # -------------------------------------------------------------
    if ctx['anomalies_count'] > 0:
        status_str = f"⚠️ DANGER / CRITIQUE ({ctx['anomalies_count']} anomalie(s) active(s))"
        details_str = ", ".join(ctx['anomalies_details']) if ctx['anomalies_details'] else "Type d'anomalie non précisé"
    else:
        status_str = f"✅ SAIN / MOYEN (Score: {ctx['score']}/100)"
        details_str = "Aucune"

    system_prompt = f"""Tu es WISS AI, l'assistant intelligent expert en sécurité Wi-Fi du Dashboard WISS.

[DONNÉES EN TEMPS RÉEL]
- Score global de sécurité : {ctx['score']}/100
- Réseaux à portée : {ctx['total']}
- ÉTAT DU RÉSEAU : {status_str}
- Nombre d'anomalies : {ctx['anomalies_count']}
- Détails des anomalies : {details_str}

[RÈGLES DE RÉPONSE]
1. Sois concis, professionnel et direct (max 2 à 3 phrases).
2. Réponds en Français clair.
3. Si l'utilisateur pose une question théorique sur la sécurité (ex: "C'est quoi un Evil Twin ?"), réponds de façon pédagogique."""

    messages = [{'role': 'system', 'content': system_prompt}]

    if isinstance(history, list):
        for msg in history[-6:]:
            if isinstance(msg, dict) and 'role' in msg and 'content' in msg:
                messages.append({'role': msg['role'], 'content': msg['content']})

    messages.append({'role': 'user', 'content': question})

    try:
        response = ollama.chat(
            model='qwen2.5:1.5b',
            messages=messages,
            options={'num_predict': 150, 'temperature': 0.1},
        )
        reply_text = response['message']['content']
    except Exception as e:
        print(f"⚠️ Erreur Ollama: {e}")
        reply_text = f"📊 **Score actuel** : **{ctx['score']}/100** | Réseaux surveillés : **{ctx['total']}**."

    return jsonify({
        'reply': reply_text,
        'response': reply_text,
        'message': reply_text,
        'answer': reply_text
    })