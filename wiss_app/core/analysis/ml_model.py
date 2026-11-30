"""
ml_model.py — Détection d'anomalies par Isolation Forest, ENTRAÎNÉE PAR SSID.

- Isolation Forest en mode "global" (un seul modèle pour tous les SSID
  mélangés) a été écarté car il ignore l'identité du réseau.
- Un modèle distinct est entraîné pour chaque SSID, uniquement sur
  l'historique de CE réseau.
- Ce détecteur est un COMPLÉMENT au Z-score par SSID, qui reste le
  détecteur principal.

Les modèles sont mis en cache en mémoire et ré-entraînés périodiquement
(tous les ML_RETRAIN_EVERY appels par SSID) pour éviter de ré-entraîner un
Isolation Forest à chaque cycle de scan.
"""

import numpy as np
from sklearn.ensemble import IsolationForest

from config import MIN_HISTORY_SAMPLES, ML_CONTAMINATION, ML_RETRAIN_EVERY
from wiss_app.repositories.scans_repository import get_ssid_signal_history

# Cache mémoire : { ssid: {"model": IsolationForest, "calls_since_train": int} }
_model_cache = {}


def _train_model(history):
    X = np.array(history).reshape(-1, 1)
    model = IsolationForest(
        n_estimators=100,
        contamination=ML_CONTAMINATION,
        random_state=42,
    )
    model.fit(X)
    return model


def _get_model_for_ssid(ssid):
    """Renvoie un modèle Isolation Forest entraîné UNIQUEMENT sur l'historique de ce SSID."""
    history = get_ssid_signal_history(ssid)
    if len(history) < MIN_HISTORY_SAMPLES:
        return None

    cached = _model_cache.get(ssid)
    if cached is None or cached["calls_since_train"] >= ML_RETRAIN_EVERY:
        model = _train_model(history)
        _model_cache[ssid] = {"model": model, "calls_since_train": 0}
        return model

    cached["calls_since_train"] += 1
    return cached["model"]


def detect_ml_anomaly(ssid, signal_dbm):
    """
    Retourne True si le signal actuel est jugé anormal par le modèle
    Isolation Forest propre à ce SSID (per-SSID, jamais global).
    Retourne False si pas assez d'historique pour entraîner un modèle fiable.
    """
    model = _get_model_for_ssid(ssid)
    if model is None:
        return False

    prediction = model.predict([[signal_dbm]])
    return prediction[0] == -1  # -1 = anomalie selon Isolation Forest
