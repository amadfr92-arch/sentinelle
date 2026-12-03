"""Blocage par pays, d'après l'en-tête CF-IPCountry ajouté par Cloudflare.

L'agent de chaque site reçoit des lignes « XX 1; » qui alimentent une table de correspondance
Nginx ; une règle dans le bloc server du site renvoie 403 aux pays listés. Les visites qui ne
passent pas par Cloudflare (réseau local) n'ont pas de pays : elles ne sont jamais bloquées.
"""

from __future__ import annotations

import time

from . import db

# Noms français des pays les plus courants dans les journaux (les autres s'affichent par leur code).
NOMS = {
    "AE": "Émirats arabes unis", "AZ": "Azerbaïdjan", "NZ": "Nouvelle-Zélande", "PR": "Porto Rico", "UZ": "Ouzbékistan", "GE": "Géorgie", "AM": "Arménie", "RS": "Serbie", "HR": "Croatie", "SK": "Slovaquie", "SI": "Slovénie", "EE": "Estonie", "LV": "Lettonie", "MD": "Moldavie", "PE": "Pérou", "KE": "Kenya", "CI": "Côte d’Ivoire", "CM": "Cameroun", "LB": "Liban", "QA": "Qatar", "KW": "Koweït", "JO": "Jordanie", "IS": "Islande", "MT": "Malte", "CY": "Chypre", "AR": "Argentine", "AT": "Autriche", "AU": "Australie", "BD": "Bangladesh", "BE": "Belgique",
    "BG": "Bulgarie", "BR": "Brésil", "BY": "Biélorussie", "CA": "Canada", "CH": "Suisse", "CL": "Chili", "CN": "Chine",
    "CO": "Colombie", "CZ": "Tchéquie", "DE": "Allemagne", "DK": "Danemark", "DZ": "Algérie", "EG": "Égypte", "ES": "Espagne",
    "FI": "Finlande", "FR": "France", "GB": "Royaume-Uni", "GR": "Grèce", "HK": "Hong Kong", "HU": "Hongrie", "ID": "Indonésie",
    "IE": "Irlande", "IL": "Israël", "IN": "Inde", "IQ": "Irak", "IR": "Iran", "IT": "Italie", "JP": "Japon", "KP": "Corée du Nord",
    "KR": "Corée du Sud", "KZ": "Kazakhstan", "LT": "Lituanie", "LU": "Luxembourg", "MA": "Maroc", "MX": "Mexique", "MY": "Malaisie",
    "NG": "Nigeria", "NL": "Pays-Bas", "NO": "Norvège", "PH": "Philippines", "PK": "Pakistan", "PL": "Pologne", "PT": "Portugal",
    "RO": "Roumanie", "RU": "Russie", "SA": "Arabie saoudite", "SC": "Seychelles", "SE": "Suède", "SG": "Singapour", "SN": "Sénégal",
    "TH": "Thaïlande", "TN": "Tunisie", "TR": "Turquie", "TW": "Taïwan", "UA": "Ukraine", "US": "États-Unis", "VE": "Venezuela",
    "VN": "Viêt Nam", "ZA": "Afrique du Sud",
}

# Pays dont le blocage demande une confirmation explicite, avec la raison.
SENSIBLES = {
    "FR": "vos clients, et vous-même quand vous visitez vos sites depuis chez vous",
    "US": "Google (et la plupart des moteurs de recherche) indexe les sites depuis les États-Unis : vos sites disparaîtraient des recherches",
    "BE": "clients francophones proches", "CH": "clients francophones proches", "LU": "clients francophones proches",
}


class Refus(ValueError):
    pass


def nom(code: str | None) -> str:
    return NOMS.get((code or "").upper(), code or "?")


def bloquer(code: str, site_id: int | None = None, note: str = "", confirme: bool = False) -> None:
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha() or code in ("XX", "T1"):
        raise Refus("Choisissez un pays (code à deux lettres, ex. CN).")
    if code in SENSIBLES and not confirme:
        raise Refus(f"Bloquer {nom(code)} toucherait {SENSIBLES[code]}. Cochez la confirmation si vous êtes sûr.")
    with db.connexion() as c:
        if c.execute("SELECT 1 FROM pays_bloques WHERE code = ? AND site_id IS ?", (code, site_id)).fetchone():
            return
        c.execute("INSERT INTO pays_bloques (code, site_id, note, cree_le) VALUES (?,?,?,?)", (code, site_id, note[:300], int(time.time())))


def debloquer(entree_id: int) -> None:
    with db.connexion() as c:
        c.execute("DELETE FROM pays_bloques WHERE id = ?", (entree_id,))


def liste() -> list[dict]:
    with db.connexion() as c:
        lignes = [dict(l) for l in c.execute(
            "SELECT p.*, s.nom AS site_nom FROM pays_bloques p LEFT JOIN sites s ON s.id = p.site_id ORDER BY p.code")]
    for l in lignes:
        l["nom"] = nom(l["code"])
    return lignes


def pour_nginx(site_id: int) -> str:
    """Lignes de la table de correspondance Nginx : « XX 1; » par pays bloqué pour ce site."""
    with db.connexion() as c:
        codes = sorted({l["code"] for l in c.execute("SELECT code FROM pays_bloques WHERE site_id IS NULL OR site_id = ?", (site_id,))})
    lignes = ["# Pays bloqués par Sentinelle : fichier régénéré automatiquement, ne pas modifier."]
    lignes += [f"{code} 1;" for code in codes if len(code) == 2 and code.isalpha()]
    return "\n".join(lignes) + "\n"


def statistiques(jours: int = 7) -> list[dict]:
    """Visiteurs par pays (pour aider à décider), avec le nombre d'IP et d'alertes."""
    debut = int(time.time()) - jours * 86400
    with db.connexion() as c:
        lignes = [dict(l) for l in c.execute(
            """SELECT r.pays AS code, COUNT(DISTINCT r.ip) AS ips, COUNT(*) AS n,
                      (SELECT COUNT(*) FROM alertes a WHERE a.ip IN (SELECT DISTINCT ip FROM requetes WHERE pays = r.pays AND t > ?)) AS alertes
               FROM requetes r WHERE r.t > ? AND r.pays IS NOT NULL AND r.pays NOT IN ('XX', 'T1') GROUP BY r.pays ORDER BY ips DESC LIMIT 30""",
            (debut, debut),
        )]
    for l in lignes:
        l["nom"] = nom(l["code"])
    return lignes
