"""Alertes de connexion : Sentinelle elle-même, et les machines qui lui transmettent leurs lignes de connexion
(SSH, interface Proxmox) en UDP sur le port 5515, format « machine|ligne du journal ».

Règle anti-bruit : la PREMIÈRE connexion réussie d'un compte depuis une adresse donne une alerte (bouton « C'est moi ») ;
ensuite la paire (machine, service, compte, adresse) est « connue » et ne déclenche plus rien. Les échecs répétés
(5 en 10 minutes depuis une même adresse) déclenchent toujours une alerte, au plus une fois par heure et par adresse.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time

from . import db

log = logging.getLogger("sentinelle.connexions")

SCHEMA = """
CREATE TABLE IF NOT EXISTS connexions (
  id INTEGER PRIMARY KEY, t INTEGER NOT NULL, machine TEXT NOT NULL, service TEXT NOT NULL,
  compte TEXT, ip TEXT, ok INTEGER NOT NULL, detail TEXT
);
CREATE INDEX IF NOT EXISTS connexions_t ON connexions (t);
CREATE TABLE IF NOT EXISTS appareils_connus (
  machine TEXT NOT NULL, service TEXT NOT NULL, compte TEXT NOT NULL, ip TEXT NOT NULL, depuis INTEGER NOT NULL,
  PRIMARY KEY (machine, service, compte, ip)
);
CREATE TABLE IF NOT EXISTS integrite (
  id INTEGER PRIMARY KEY, t INTEGER NOT NULL, machine TEXT NOT NULL, modifies INTEGER, ajoutes INTEGER, supprimes INTEGER,
  fichiers TEXT, confirme INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS alertes_connexion (
  id INTEGER PRIMARY KEY, t INTEGER NOT NULL, machine TEXT, service TEXT, compte TEXT, ip TEXT, envoyee INTEGER NOT NULL DEFAULT 0, texte TEXT
);
"""

# Lignes reconnues (sshd, Proxmox). Tout le reste est ignoré.
MOTIFS = [
    ("ssh", True, re.compile(r"Accepted (?P<methode>\S+) for (?P<compte>\S+) from (?P<ip>[0-9a-fA-F:.]+)")),
    ("ssh", False, re.compile(r"Failed (?:password|publickey|keyboard-interactive\S*) for (?:invalid user )?(?P<compte>\S+) from (?P<ip>[0-9a-fA-F:.]+)")),
    ("ssh", False, re.compile(r"Invalid user (?P<compte>\S*) from (?P<ip>[0-9a-fA-F:.]+)")),
    # Interface web Proxmox : journal d'accès (donne l'IP ; renouvellements de session compris, l'IP connue reste silencieuse).
    ("proxmox", True, re.compile(r"^(?:::ffff:)?(?P<ip>[0-9a-fA-F:.]+) - \S+ \[[^\]]*\] \"POST /api2/\w+/access/ticket[^\"]*\" 200 ")),
    ("proxmox", False, re.compile(r"authentication failure; rhost=(?:::ffff:)?(?P<ip>[0-9a-fA-F:.]+) user=(?P<compte>\S+)")),
]


def initialiser() -> None:
    with db.connexion() as c:
        c.executescript(SCHEMA)


def analyser(ligne: str) -> tuple[str, bool, str, str | None, str] | None:
    """(service, réussie, compte, ip, détail) ou None."""
    for service, ok, motif in MOTIFS:
        m = motif.search(ligne)
        if m:
            g = m.groupdict()
            detail = f"par {g['methode']}" if g.get("methode") else ""
            compte = g.get("compte") or ("interface web" if service == "proxmox" else "?")
            return service, ok, compte[:64], (g.get("ip") or None), detail
    return None


def enregistrer(machine: str, service: str, ok: bool, compte: str, ip: str | None, detail: str = "", t: int | None = None) -> None:
    t = t or int(time.time())
    if ip:
        ip = ip.removeprefix("::ffff:")
    with db.connexion() as c:
        c.execute("INSERT INTO connexions (t, machine, service, compte, ip, ok, detail) VALUES (?,?,?,?,?,?,?)",
                  (t, machine, service, compte, ip, 1 if ok else 0, detail[:200]))
        if ok:
            cle = (machine, service, compte, ip or "?")
            if not c.execute("SELECT 1 FROM appareils_connus WHERE machine=? AND service=? AND compte=? AND ip=?", cle).fetchone():
                deja = c.execute("SELECT 1 FROM alertes_connexion WHERE machine=? AND service=? AND compte=? AND ip=? AND t > ?",
                                 (*cle, t - 3600)).fetchone()
                if not deja:
                    nom = {"ssh": "SSH", "proxmox": "interface Proxmox", "sentinelle": "Sentinelle"}.get(service, service)
                    texte = f"🔑 Connexion à {machine} ({nom}) : compte {compte}{' ' + detail if detail else ''}\nDepuis {ip or 'adresse non transmise'}, à {time.strftime('%H:%M', time.localtime(t))}\nPremière fois depuis cette adresse. Si ce n’est pas vous : changez le mot de passe et prévenez-moi."
                    c.execute("INSERT INTO alertes_connexion (t, machine, service, compte, ip, texte) VALUES (?,?,?,?,?,?)", (t, *cle, texte))
        elif ip:
            n = c.execute("SELECT COUNT(*) FROM connexions WHERE ip=? AND ok=0 AND t > ?", (ip, t - 600)).fetchone()[0]
            if n >= 5 and not c.execute("SELECT 1 FROM alertes_connexion WHERE ip=? AND compte='*echecs*' AND t > ?", (ip, t - 3600)).fetchone():
                comptes = ", ".join(sorted({l[0] for l in c.execute("SELECT DISTINCT compte FROM connexions WHERE ip=? AND ok=0 AND t > ?", (ip, t - 600))}))[:120]
                texte = f"🚨 {n} échecs de connexion en 10 min sur {machine} ({service})\nDepuis {ip}, comptes essayés : {comptes}\nQuelqu’un essaie de deviner un mot de passe."
                c.execute("INSERT INTO alertes_connexion (t, machine, service, compte, ip, texte) VALUES (?,?,?,?,?,?)", (t, machine, service, "*echecs*", ip, texte))


INTEGRITE = re.compile(r"^INTEGRITE (\d+) (\d+) (\d+) :: (.*)$", re.S)
LIBELLES = {"~": "modifié", "+": "ajouté", "-": "supprimé"}


def enregistrer_integrite(machine: str, ligne: str, t: int | None = None) -> bool:
    """Changement de fichiers sensibles signalé par l'agent d'intégrité : une alerte par signalement."""
    m = INTEGRITE.match(ligne.strip())
    if not m:
        return False
    t = t or int(time.time())
    nm, na, ns = (int(x) for x in m.group(1, 2, 3))
    fichiers = [f.strip() for f in m.group(4).split(";") if len(f.strip()) > 2][:12]
    with db.connexion() as c:
        cur = c.execute("INSERT INTO integrite (t, machine, modifies, ajoutes, supprimes, fichiers) VALUES (?,?,?,?,?,?)",
                        (t, machine, nm, na, ns, "\n".join(fichiers)))
        detail = "\n".join(f"• {LIBELLES.get(f[0], '?')} : {f[2:]}" for f in fichiers)
        reste = nm + na + ns - len(fichiers)
        texte = (f"📝 Fichiers sensibles changés sur {machine} ({time.strftime('%H:%M', time.localtime(t))})\n{detail}"
                 + (f"\n… et {reste} autre(s)" if reste > 0 else "")
                 + "\nSi ce n’est ni vous ni une mise à jour : prévenez-moi, ne touchez à rien.")
        c.execute("INSERT INTO alertes_connexion (t, machine, service, compte, ip, texte) VALUES (?,?,?,?,?,?)",
                  (t, machine, "fichiers", f"*integrite*{cur.lastrowid}", "-", texte))
    return True


def confirmer_integrite(alerte_id: int) -> str | None:
    with db.connexion() as c:
        l = c.execute("SELECT machine, compte FROM alertes_connexion WHERE id = ?", (alerte_id,)).fetchone()
        if not l or not str(l["compte"]).startswith("*integrite*"):
            return None
        c.execute("UPDATE integrite SET confirme = 1 WHERE id = ?", (int(l["compte"].removeprefix("*integrite*")),))
    return l["machine"]


def a_envoyer() -> list[tuple[str, list[tuple[str, str]]]]:
    """Alertes pas encore envoyées, avec un bouton « C'est moi » pour les nouvelles connexions."""
    with db.connexion() as c:
        lignes = [dict(l) for l in c.execute("SELECT * FROM alertes_connexion WHERE envoyee = 0 ORDER BY id")]
        c.executemany("UPDATE alertes_connexion SET envoyee = 1 WHERE id = ?", [(l["id"],) for l in lignes])
    def boutons(l: dict) -> list[tuple[str, str]]:
        if l["compte"] == "*echecs*":
            return []
        if str(l["compte"]).startswith("*integrite*"):
            return [("✅ C’est moi (changement voulu)", f"fichiers:{l['id']}")]
        return [("✅ C’est moi (adresse connue)", f"connu:{l['id']}")]
    return [(l["texte"], boutons(l)) for l in lignes]


def marquer_connu(alerte_id: int) -> str | None:
    with db.connexion() as c:
        l = c.execute("SELECT machine, service, compte, ip FROM alertes_connexion WHERE id = ?", (alerte_id,)).fetchone()
        if not l:
            return None
        c.execute("INSERT OR IGNORE INTO appareils_connus (machine, service, compte, ip, depuis) VALUES (?,?,?,?,?)", (*l, int(time.time())))
    return f"{l['compte']} depuis {l['ip']} sur {l['machine']}"


def recentes(limite: int = 30) -> list[dict]:
    with db.connexion() as c:
        return [dict(l) for l in c.execute("SELECT * FROM connexions ORDER BY t DESC LIMIT ?", (limite,))]


def purger(jours: int = 90) -> None:
    with db.connexion() as c:
        c.execute("DELETE FROM connexions WHERE t < ?", (int(time.time()) - jours * 86400,))


class Recepteur(asyncio.DatagramProtocol):
    """UDP 5515 : « machine|ligne ». Seules les adresses autorisées (SENTINELLE_SOURCES_CONNEXIONS) sont lues."""

    def __init__(self, sources: set[str]) -> None:
        self.sources = sources
        self.file: list[tuple[str, str]] = []

    def datagram_received(self, data: bytes, adresse: tuple) -> None:  # type: ignore[override]
        if adresse[0] not in self.sources or len(self.file) > 5000:
            return
        texte = data.decode("utf-8", errors="replace").strip()
        if "|" in texte:
            machine, ligne = texte.split("|", 1)
            if re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", machine):
                # Les relevés matériels (un objet JSON par disque) dépassent 1 000 caractères dès 7 disques :
                # ils gardent jusqu'à 16 000 caractères, les lignes de journal restent coupées à 1 000.
                limite = 16000 if ligne.startswith(("DISQUES ", "STOCKAGE ", "GPU ", "MAJ ")) else 1000
                self.file.append((machine, ligne[:limite]))

    def vider(self) -> int:
        lot, self.file = self.file, []
        n = 0
        for machine, ligne in lot:
            if ligne.startswith(("STOCKAGE ", "DISQUES ", "MAJ ")):
                from . import serveur
                serveur.noter_materiel(ligne)
                continue
            if ligne.startswith("GPU "):
                from . import serveur
                serveur.noter_gpu(ligne)
                continue
            if ligne.startswith("INTEGRITE "):
                n += enregistrer_integrite(machine, ligne)
                continue
            r = analyser(ligne)
            if r:
                service, ok, compte, ip, detail = r
                enregistrer(machine, service, ok, compte, ip, detail)
                n += 1
        return n


def appareils() -> list[dict]:
    """Adresses déjà reconnues (bouton « C'est moi » de Telegram) : plus d'alerte pour elles."""
    with db.connexion() as c:
        return [dict(l) for l in c.execute("SELECT * FROM appareils_connus ORDER BY depuis DESC")]


def oublier_appareil(machine: str, service: str, compte: str, ip: str) -> None:
    with db.connexion() as c:
        c.execute("DELETE FROM appareils_connus WHERE machine=? AND service=? AND compte=? AND ip=?", (machine, service, compte, ip))
