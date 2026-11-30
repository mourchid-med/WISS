"""
Script de maintenance ponctuel : à lancer UNE FOIS si vous migrez une
ancienne base wifi_history.db qui ne contient pas encore les colonnes
rssi / pos_x / pos_y (le nouveau schéma, créé par
wiss_app.repositories.scans_repository.init_db(), les inclut déjà pour
une base fraîche).

Usage : python scripts/maintenance/fix_heatmap_db.py
"""

import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from config import DB_PATH


def fix_db():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute("PRAGMA table_info(wifi_scans)")
    columns = [col[1] for col in cursor.fetchall()]
    print("Colonnes actuelles :", columns)

    if 'rssi' not in columns:
        try:
            cursor.execute("ALTER TABLE wifi_scans ADD COLUMN rssi INTEGER")
            print("✅ Colonne 'rssi' ajoutée !")
        except Exception as e:
            print("Erreur rssi :", e)

    if 'pos_x' not in columns:
        cursor.execute("ALTER TABLE wifi_scans ADD COLUMN pos_x INTEGER")
    if 'pos_y' not in columns:
        cursor.execute("ALTER TABLE wifi_scans ADD COLUMN pos_y INTEGER")

    conn.commit()
    conn.close()


if __name__ == "__main__":
    fix_db()
