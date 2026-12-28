"""Point d'entrée en ligne de commande."""
import argparse

from detecteur import Config, detecter
from rapport import generer
from stockage import enregistrer

def positif(texte):
    n = int(texte)
    if n < 1:
        raise argparse.ArgumentTypeError("doit être au moins 1")
    return n

def main():
    d = Config()
    p = argparse.ArgumentParser(description="Détecteur d'intrusions SSH")
    p.add_argument("journal", help="fichier auth.log à analyser")
    p.add_argument("--seuil", type=positif, default=d.seuil)
    p.add_argument("--fenetre", type=positif, default=d.fenetre)
    p.add_argument("--comptes", type=positif, default=d.comptes)
    p.add_argument("--base", default="alertes.db")
    p.add_argument("--rapport", default="rapport.html")
    args = p.parse_args()

    config = Config(seuil=args.seuil, fenetre=args.fenetre, comptes=args.comptes)
    with open(args.journal, encoding="utf-8", errors="replace") as f:
        alertes = detecter(f, config)
    for a in alertes:
        print(f"[{a.type}] {a.ip} à {a.date:%H:%M:%S} : {a.detail}")
    generer(enregistrer(alertes, args.base), args.rapport)
    print(f"{len(alertes)} alerte(s). Rapport : {args.rapport}")


if __name__ == "__main__":
    main()