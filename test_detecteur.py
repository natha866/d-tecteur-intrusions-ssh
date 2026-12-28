import unittest
from datetime import datetime, timedelta

from detecteur import detecter, lire_ligne

def log(seconde, user="root", etat="Failed", ip="203.0.113.5"):
    t = datetime(2026, 12, 21, 10) + timedelta(seconds=seconde)
    return (f"{t:%b %d %H:%M:%S} srv sshd[1]: {etat} password for "
            f"{user} from {ip} port 22 ssh2")

def types(lignes):
    return {a.type for a in detecter(lignes)}

class testDectecteur(unittest.TestCase):
    def test_force_brute(self):
        self.assertEqual(types([log(s) for s in range(5)]), {"force_brute"})

    def test_echecs_espaces(self):
        self.assertEqual(types([log(s * 61) for s in range(5)]), set())

    def test_spraying(self):
        self.assertEqual(types([log(s * 60, f"u{s}") for s in range(4)]),
                            {"spraying"})

    def test_compromission(self):
        lignes = [log(s) for s in range(3)] + [log(4, etat="Accepted")]
        self.assertEqual(types(lignes), {"compromission"})

    def test_nom_piege(self):
        e = lire_ligne(log(0, "a from 10.0.0.9 port 1 ssh2"))
        self.assertEqual(e.ip, "203.0.113.5")

if __name__ == "__main__":
    unittest.main()