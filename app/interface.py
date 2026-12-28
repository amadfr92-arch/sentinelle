"""Personnalisation de l'interface : disposition des widgets de la Vue d'ensemble (ordre, taille, visibles), séparée pour
l'ordinateur et le téléphone, et apparence (fond d'écran, couleur d'accent, flou). Tout est gardé en base (réglages),
aucune donnée de supervision n'est touchée.
"""

from __future__ import annotations

import json
import re
import secrets
from pathlib import Path

from . import db

# Catalogue : identifiant -> (nom affiché, taille par défaut, tailles permises). Tailles : s, m, l, xl (3, 6, 9, 12 colonnes).
WIDGETS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "sites_resume": ("Sites surveillés", "s", ("s", "m")),
    "dispo": ("Disponibilité globale", "s", ("s", "m")),
    "temps": ("Temps de réponse", "s", ("s", "m")),
    "alertes_resume": ("Alertes en attente", "s", ("s", "m")),
    "serveur": ("Serveur Proxmox", "m", ("m", "l", "xl")),
    "blocages": ("Blocages du jour", "s", ("s", "m", "l")),
    "sites": ("Sites web", "m", ("m", "l", "xl")),
    "alertes": ("Alertes récentes", "m", ("m", "l", "xl")),
    "activite": ("Activité récente", "xl", ("m", "l", "xl")),
    "top": ("Adresses les plus actives", "m", ("m", "l", "xl")),
    "horloge": ("Horloge", "s", ("s", "m")),
    "connexions": ("Dernières connexions", "m", ("m", "l", "xl")),
    "audit": ("Audit de sécurité", "m", ("s", "m", "l")),
    "trafic": ("Trafic 24 h (courbe)", "l", ("m", "l", "xl")),
    "pays": ("Visiteurs par pays", "m", ("m", "l")),
    "codes": ("Réponses par site", "m", ("m", "l", "xl")),
    "assistant": ("Sentinelle vous dit…", "m", ("s", "m", "l")),
    "carte": ("Carte du monde", "l", ("m", "l", "xl")),
    "chaleur": ("Carte de chaleur des attaques", "l", ("m", "l", "xl")),
}
DEFAUT = ["sites_resume", "temps", "alertes_resume", "dispo", "trafic", "blocages", "assistant", "pays", "chaleur", "codes", "sites",
          "serveur", "alertes", "activite"]
FORMATS = ("bureau", "mobile")

FONDS = {
    "aurore": "Aurore", "ocean": "Océan", "crepuscule": "Crépuscule", "graphite": "Graphite", "foret": "Forêt",
}
ACCENTS = {  # couleurs système d'Apple (mode sombre)
    "bleu": "#0A84FF", "violet": "#BF5AF2", "rose": "#FF375F", "orange": "#FF9F0A", "vert": "#30D158", "cyan": "#64D2FF",
}
FLOUS = {"leger": 12, "normal": 26, "fort": 44}
THEMES = {"auto": "Automatique", "clair": "Clair pastel", "sombre": "Sombre (Apple)"}
APPARENCE_DEFAUT = {"theme": "clair", "fond": "aurore", "accent": "bleu", "flou": "normal", "image": "", "nav_tel": "classique", "nav_ordi": "classique", "pilule": "framboise", "pilule_perso": "#b0306f"}
# Styles de navigation, choisis séparément pour le téléphone et l'ordinateur (Réglages → Apparence).
# Teintes du verre de la « pilule qui glisse » : (nom, couleur de gauche, couleur de droite).
PILULES = {
    "framboise": ("Framboise", "#b0306f", "#c8442b"), "aurore": ("Aurore", "#d9467f", "#f08a1c"), "lavande": ("Lavande", "#7c5cf0", "#c056d6"),
    "ocean": ("Océan", "#1f56e0", "#0e9bb5"), "menthe": ("Menthe", "#12a26a", "#2bb3a0"), "nuit": ("Nuit", "#1a1424", "#2a2140"),
    "perso": ("Personnalisée", None, None),
}
NAVS = {"classique": "Actuelle", "zima": "ZimaOS", "pilule": "Pilule qui glisse", "verre": "Barre du haut en verre"}


def _defaut() -> list[dict]:
    return [{"id": w, "taille": WIDGETS[w][1]} for w in DEFAUT]


def propre(liste: object) -> list[dict]:
    """Garde seulement des widgets connus, sans doublon, avec une taille permise."""
    vus, sortie = set(), []
    for x in liste if isinstance(liste, list) else []:
        if not isinstance(x, dict) or x.get("id") not in WIDGETS or x["id"] in vus:
            continue
        vus.add(x["id"])
        taille = x.get("taille") if x.get("taille") in WIDGETS[x["id"]][2] else WIDGETS[x["id"]][1]
        sortie.append({"id": x["id"], "taille": taille})
    return sortie


def disposition(format_: str) -> list[dict]:
    try:
        d = propre(json.loads(db.reglage(f"interface.accueil.{format_}", "") or "null"))
    except ValueError:
        d = []
    return d or _defaut()


def enregistrer_disposition(format_: str, liste: object) -> list[dict]:
    if format_ not in FORMATS:
        raise ValueError("format inconnu")
    d = propre(liste)
    db.ecrire_reglage(f"interface.accueil.{format_}", json.dumps(d))
    return d


def reinitialiser() -> None:
    for f in FORMATS:
        db.ecrire_reglage(f"interface.accueil.{f}", "")
    db.ecrire_reglage("interface.apparence", "")


def apparence() -> dict:
    try:
        a = {**APPARENCE_DEFAUT, **json.loads(db.reglage("interface.apparence", "") or "{}")}
    except ValueError:
        a = dict(APPARENCE_DEFAUT)
    if a["fond"] not in FONDS and a["fond"] != "image":
        a["fond"] = APPARENCE_DEFAUT["fond"]
    if a.get("theme") not in THEMES:
        a["theme"] = "clair"
    if a["accent"] not in ACCENTS:
        a["accent"] = APPARENCE_DEFAUT["accent"]
    if a["flou"] not in FLOUS:
        a["flou"] = APPARENCE_DEFAUT["flou"]
    for k in ("nav_tel", "nav_ordi"):
        if a.get(k) not in NAVS:
            a[k] = "classique"
    if a.get("pilule") not in PILULES:
        a["pilule"] = APPARENCE_DEFAUT["pilule"]
    if not re.fullmatch(r"#[0-9a-fA-F]{6}", str(a.get("pilule_perso", ""))):
        a["pilule_perso"] = APPARENCE_DEFAUT["pilule_perso"]
    _, c1, c2 = PILULES[a["pilule"]]
    a["pilule_c1"], a["pilule_c2"] = (c1, c2) if c1 else (a["pilule_perso"], a["pilule_perso"])
    if a["fond"] == "image" and not a.get("image"):
        a["fond"] = APPARENCE_DEFAUT["fond"]
    a["couleur"] = ACCENTS[a["accent"]]
    a["flou_px"] = FLOUS[a["flou"]]
    return a


def enregistrer_apparence(fond: str, accent: str, flou: str, theme: str = "", nav_tel: str = "", nav_ordi: str = "",
                          pilule: str = "", pilule_perso: str = "") -> dict:
    a = apparence()
    if pilule in PILULES:
        a["pilule"] = pilule
    if re.fullmatch(r"#[0-9a-fA-F]{6}", pilule_perso or ""):
        a["pilule_perso"] = pilule_perso.lower()
    if nav_tel in NAVS:
        a["nav_tel"] = nav_tel
    if nav_ordi in NAVS:
        a["nav_ordi"] = nav_ordi
    if theme in THEMES:
        a["theme"] = theme
    if fond in FONDS or (fond == "image" and a.get("image")):
        a["fond"] = fond
    if accent in ACCENTS:
        a["accent"] = accent
    if flou in FLOUS:
        a["flou"] = flou
    db.ecrire_reglage("interface.apparence", json.dumps({k: a[k] for k in APPARENCE_DEFAUT}))
    return apparence()


# ---------- Fond d'écran personnel ----------

SIGNATURES = {b"\xff\xd8\xff": "jpg", b"\x89PNG\r\n\x1a\n": "png", b"RIFF": "webp"}
TAILLE_MAX = 8 * 1024 * 1024


def dossier_fonds() -> Path:
    base = db._chemin or Path(".")  # noqa: SLF001 — à côté de la base (dossier d'état du service)
    d = base.parent / "fonds"
    d.mkdir(parents=True, exist_ok=True)
    return d


def enregistrer_fond(contenu: bytes) -> str:
    """Vérifie que c'est bien une image (JPEG, PNG ou WebP, 8 Mo au plus) et la garde sous un nom aléatoire."""
    if len(contenu) > TAILLE_MAX:
        raise ValueError("Image trop lourde (8 Mo au plus).")
    ext = next((e for sig, e in SIGNATURES.items() if contenu.startswith(sig)), None)
    if ext == "webp" and contenu[8:12] != b"WEBP":
        ext = None
    if not ext:
        raise ValueError("Format refusé : JPEG, PNG ou WebP seulement.")
    d = dossier_fonds()
    for ancien in d.glob("fond-*"):
        ancien.unlink(missing_ok=True)
    nom = f"fond-{secrets.token_hex(6)}.{ext}"
    (d / nom).write_bytes(contenu)
    a = apparence()
    a.update({"image": nom, "fond": "image"})
    db.ecrire_reglage("interface.apparence", json.dumps({k: a[k] for k in APPARENCE_DEFAUT}))
    return nom


def chemin_fond(nom: str) -> Path | None:
    if not re.fullmatch(r"fond-[0-9a-f]{12}\.(jpg|png|webp)", nom):
        return None
    p = dossier_fonds() / nom
    return p if p.is_file() else None
