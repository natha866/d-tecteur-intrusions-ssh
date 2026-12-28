"""Génère un tableau de bord HTML."""
from html import escape


def generer(lignes, chemin="rapport.html"):
    # escape() empêche le XSS : le journal contient du texte de l'attaquant
    corps = "".join(
        "<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in ligne) + "</tr>"
        for ligne in lignes)
    page = f"""<!doctype html>
<meta charset="utf-8"><title>Alertes SSH</title>
<style>body{{font-family:sans-serif;margin:2rem}}
table{{border-collapse:collapse}}td,th{{border:1px solid #999;padding:.4rem .8rem}}</style>
<h1>Alertes SSH ({len(lignes)})</h1>
<table><tr><th>Date</th><th>Type</th><th>IP</th><th>Détail</th></tr>{corps}</table>
"""
    with open(chemin, "w", encoding="utf-8") as f:
        f.write(page)