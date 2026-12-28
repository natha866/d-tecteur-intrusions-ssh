"""Mesure la précision et le rappel sur un journal fictif étiquété."""
import random
from datetime import datetime, timedelta
from detecteur import detecter

def ligne(t, ip, user, ok=False):
    etat = "Accepted" if ok else "Failed"
    return (t, f"{t:%b %d %H:%M:%S} srv sshd[1]: {etat} password for "
               f"{user} from {ip} port 4000 ssh2")

def generer_journal(graine=42):
    rng = random.Random(graine)
    debut = datetime(2026, 12, 21, 8)
    evenements, attaquants = [], set()
    for i in range(100): #utilisateurs normaux, avec fautes de frappe
        ip = f"10.0.0.{i + 1}"
        t = debut + timedelta(seconds=rng.randrange(3600))
        for _ in range(rng.choice([0, 0, 1, 2, 3])):
            evenements.append(ligne(t, ip, f"user{i}"))
            t += timedelta(seconds=8)
        evenements.append(ligne(t, ip, f"user{i}", ok=True))
        # 10 rapides, 10 spraying, 5 lents (difficiles à détecter)
        for i in range(25):
            ip = f"203.0.113.{i + 1}"
            attaquants.add(ip)
            t = debut + timedelta(seconds=rng.randrange(3600))
            ecart = 3 if i < 10 else 60 if i < 20 else 900
            for j in range(8):
                user = f"compte{j}" if 10 <= i < 20 else "root"
                evenements.append(ligne(t, ip, user))
                t += timedelta(seconds=ecart)
        evenements.sort()
        return [texte for _, texte in evenements], attaquants

if __name__ == "__main__":
    lignes, vrais = generer_journal()
    trouves = {a.ip for a in detecter(lignes)}
    bons = len(trouves & vrais)
    print(f"Precision : {bons / len(trouves):.0%}")
    print(f"Rappel    : {bons / len(vrais):.0%}")
    print(f"Faux positifs  : {len(trouves - vrais)}")