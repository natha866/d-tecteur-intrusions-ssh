# Détecteur d'intrusions SSH

Analyse un journal SSH et signale la force brute, le password spraying
et les connexions réussies après plusieurs échecs.

## Utilisation (Python 3.10+, aucune dépendance)

    python main.py exemple.log
    python -m unittest
    python evaluation.py

## Limites
- Les lignes doivent être en ordre chronologique.
- Format syslog classique seulement ; l'année est fixée à 2026.
- Les attaques lentes ou réparties entre plusieurs IP peuvent passer inaperçues.
- L'évaluation utilise des données fictives : elle ne prouve pas la performance réelle.
