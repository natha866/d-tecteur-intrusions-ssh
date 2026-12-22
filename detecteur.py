"""Analyse d'un journal SSH : lecture des lignes et règles de détection."""
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

#Ancré au debut et à la fin : un nom d'utilisateur piégé n epeut pas
#se faire passer pour l'adresse IP (injection dans les journaux).

MOTIF = re.compile(
    r"^(\w{3} [ \d]\d \d\d:\d\d:\d\d) \S+ sshd(?:-session)?\[\d+\]: "
    r"(Failed|Accepted) (?:password|publickey) for (?:invalid user )?"
    r"(.*) from (\S+) port \d+ ssh2(?:: .*)?$"
)

@dataclass
class Evenement:
    date: datetime
    reussi: bool
    utilisateur: str
    ip: str

@dataclass
class Alerte:
    type: str
    ip: str
    date: datetime
    detail: str

@dataclass
class Config:
    seuil: int = 5     # echecs pour la force brute
    fenetre: int = 60  # en secondes
    comptes: int = 4   # compptes distincts pour le spraying
    fenetre_spray: int = 600 #secondes
    echecs_avant: int = 3 # nombre d'echecs avant de considerer un compte comme cible de spraying(suspect)

def lire_ligne(ligne, annee=2026):
    """"Retourne un evenement, ou None si la ligne ne nous intésse pas."""
    m = MOTIF.match(ligne.rstrip("\r\n"))
    if not m:
        return None
    date = datetime.strptime(f"{annee} {m[1]}", "%Y %b %d %H:%M:%S")
    return Evenement(date, m[2] == "Accepted", m[3], m[4])

def detecter(lignes, config=None):
    """"Lit des lignes en ordre chronologique et retourne les alertes."""
    config = config or Config()
    courte = timedelta(seconds=config.fenetre)
    longue = timedelta(seconds=config.fenetre_spray)
    echecs = defaultdict(deque)  # ip -> (date, utilisateur)
    deja_signale = set()         # (type, ip) : evite les doublons
    alertes = []

    def signaler(type_, e, detail):
        if (type_,e.ip) not in deja_signale:
            deja_signale.add((type_, e.ip))
            alertes.append(Alerte(type_, e.ip, e.date, detail))

    for ligne in lignes:
        e = lire_ligne(ligne)
        if e is None:
            continue
        file = echecs[e.ip]
        #fenetre glissante : on oublie les echecs trop vieux
        while file and e.date - file[0][0] > max(courte, longue):
            file.popleft()

        if e.reussi:
            n = sum(1 for d, _ in file if e.date - d <= longue)
            if n >= config.echecs_avant:
                signaler("compromission", e,
                         f"connexion à {e.utilisateur} après {n} échecs")
            continue

        file.append((e.date, e.utilisateur))
        rapides = sum(1 for d, _ in file if e.date - d <= courte)
        if rapides >= config.seuil:
            signaler("force brute", e, f"{rapides} échecs en {config.fenetre} s")
        vises = {u for d, u in file if e.date - d <= longue}
        if len(vises) >= config.comptes:
            signaler("spraying", e,
                     f"{len(vises)} comptes visés")
    return alertes