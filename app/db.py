"""Base SQLite de Sentinelle : sites, requêtes reçues, alertes, liste noire."""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sites (
  id INTEGER PRIMARY KEY,
  cle TEXT NOT NULL UNIQUE,              -- étiquette envoyée par Nginx (tag syslog)
  nom TEXT NOT NULL,
  ip_source TEXT,                         -- IP d'où viennent ses journaux (les autres sont refusés)
  chemin_connexion TEXT,                  -- page de connexion à surveiller (facultatif)
  jeton_hash TEXT NOT NULL,               -- empreinte du jeton de l'agent
  cree_le INTEGER NOT NULL,
  dernier_journal INTEGER,
  derniere_synchro INTEGER
);

CREATE TABLE IF NOT EXISTS requetes (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  t INTEGER NOT NULL,                     -- horodatage (secondes Unix)
  ip TEXT NOT NULL,
  methode TEXT, uri TEXT, statut INTEGER, octets INTEGER,
  ua TEXT, referer TEXT, hote TEXT, duree REAL, pays TEXT
);
CREATE INDEX IF NOT EXISTS requetes_t ON requetes (t);
CREATE INDEX IF NOT EXISTS requetes_ip_t ON requetes (ip, t);
CREATE INDEX IF NOT EXISTS requetes_site_t ON requetes (site_id, t);

CREATE TABLE IF NOT EXISTS alertes (
  id INTEGER PRIMARY KEY,
  site_id INTEGER REFERENCES sites(id) ON DELETE CASCADE,
  ip TEXT NOT NULL,
  type TEXT NOT NULL,
  detail TEXT,
  nb INTEGER NOT NULL DEFAULT 1,
  premiere INTEGER NOT NULL,
  derniere INTEGER NOT NULL,
  statut TEXT NOT NULL DEFAULT 'nouvelle'  -- nouvelle | ignoree | bloquee
);
CREATE INDEX IF NOT EXISTS alertes_cle ON alertes (ip, site_id, type, statut);

CREATE TABLE IF NOT EXISTS liste_noire (
  id INTEGER PRIMARY KEY,
  cible TEXT NOT NULL,                    -- IP ou plage (CIDR)
  site_id INTEGER REFERENCES sites(id) ON DELETE CASCADE,  -- NULL = tous les sites
  note TEXT,
  source TEXT NOT NULL DEFAULT 'manuel',  -- manuel | automatique
  cree_le INTEGER NOT NULL,
  expire_le INTEGER                       -- NULL = définitif
);

CREATE TABLE IF NOT EXISTS controles (
  id INTEGER PRIMARY KEY,
  site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  t INTEGER NOT NULL,
  ok INTEGER NOT NULL,                    -- 1 en ligne, 0 en panne
  code INTEGER,                           -- code HTTP reçu
  duree_ms INTEGER,                       -- temps de réponse
  erreur TEXT
);
CREATE INDEX IF NOT EXISTS controles_site_t ON controles (site_id, t);

CREATE TABLE IF NOT EXISTS pays_bloques (
  id INTEGER PRIMARY KEY,
  code TEXT NOT NULL,                     -- code pays à deux lettres (ISO 3166), tel que donné par Cloudflare
  site_id INTEGER REFERENCES sites(id) ON DELETE CASCADE,  -- NULL = tous les sites
  note TEXT,
  cree_le INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS recidives (
  ip TEXT PRIMARY KEY,                    -- nombre de blocages automatiques de cette IP (90 derniers jours)
  nb INTEGER NOT NULL,
  dernier INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS reputation (
  cible TEXT NOT NULL,                    -- IP ou plage publiée par une liste de réputation
  source TEXT NOT NULL,                   -- spamhaus | abusech
  PRIMARY KEY (cible, source)
);

CREATE TABLE IF NOT EXISTS reglages (
  cle TEXT PRIMARY KEY,
  valeur TEXT NOT NULL
);
"""

# Réentrant : une fonction qui lit la base peut en appeler une autre qui la lit aussi.
_verrou = threading.RLock()
_chemin: Path | None = None


# Colonnes ajoutées après la première version : ajoutées aux bases existantes sans perte.
MIGRATIONS = {
    "sites": {
        "url_controle": "TEXT",          # adresse vérifiée chaque minute (ex. https://roger-fernandez.fr/)
        "ssl_expire": "INTEGER",         # fin de validité du certificat HTTPS
        "ssl_verifie": "INTEGER",
    },
}


def initialiser(chemin: Path) -> None:
    global _chemin
    _chemin = chemin
    chemin.parent.mkdir(parents=True, exist_ok=True)
    with connexion() as c:
        c.executescript(SCHEMA)
        for table, colonnes in MIGRATIONS.items():
            existantes = {l["name"] for l in c.execute(f"PRAGMA table_info({table})")}
            for nom, type_ in colonnes.items():
                if nom not in existantes:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {nom} {type_}")


@contextmanager
def connexion() -> Iterator[sqlite3.Connection]:
    """Connexion courte, en écriture sérialisée (SQLite n'a qu'un écrivain à la fois)."""
    assert _chemin is not None, "base non initialisée"
    with _verrou:
        c = sqlite3.connect(_chemin, timeout=10)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys = ON")
        try:
            yield c
            c.commit()
        finally:
            c.close()


def reglage(cle: str, defaut: str = "") -> str:
    with connexion() as c:
        r = c.execute("SELECT valeur FROM reglages WHERE cle = ?", (cle,)).fetchone()
    return r["valeur"] if r else defaut


def ecrire_reglage(cle: str, valeur: str) -> None:
    with connexion() as c:
        c.execute("INSERT INTO reglages (cle, valeur) VALUES (?, ?) ON CONFLICT(cle) DO UPDATE SET valeur = excluded.valeur", (cle, valeur))
