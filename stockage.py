"""Sauvegarde des alertes dans SQLite."""
import sqlite3


def enregistrer(alertes, chemin="alertes.db"):
    """Ajoute les alertes (sans doublons) et retourne tout l'historique."""
    con = sqlite3.connect(chemin)
    with con:  # valide la transaction automatiquement
        con.execute("""CREATE TABLE IF NOT EXISTS alertes(
            type TEXT, ip TEXT, date TEXT, detail TEXT,
            UNIQUE(type, ip, date))""")
        # les « ? » protègent contre l'injection SQL
        con.executemany(
            "INSERT OR IGNORE INTO alertes VALUES (?, ?, ?, ?)",
            [(a.type, a.ip, a.date.isoformat(" "), a.detail) for a in alertes])
    lignes = con.execute(
        "SELECT date, type, ip, detail FROM alertes ORDER BY date").fetchall()
    con.close()
    return lignes