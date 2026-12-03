"""Reconnaissance des vrais robots des moteurs de recherche (Google, Bing…).

Un robot qui se dit « Googlebot » n'est cru que si son IP a un nom inverse chez Google
(…googlebot.com / …google.com) ET que ce nom renvoie bien la même IP. Les imposteurs
(très courants chez les attaquants) restent traités comme n'importe qui.
"""

from __future__ import annotations

import re
import socket
import time

from . import db

MOTEURS = {
    "google": (re.compile(r"googlebot|google-inspectiontool|googleother|adsbot-google|mediapartners-google", re.I), (".googlebot.com", ".google.com", ".googleusercontent.com")),
    "bing": (re.compile(r"bingbot|msnbot|bingpreview", re.I), (".search.msn.com",)),
    "duckduckgo": (re.compile(r"duckduckbot", re.I), (".duckduckgo.com",)),
    "apple": (re.compile(r"applebot", re.I), (".applebot.apple.com",)),
    "yandex": (re.compile(r"yandexbot", re.I), (".yandex.ru", ".yandex.net", ".yandex.com")),
}
_cache: dict[str, tuple[float, str | None]] = {}


def moteur_annonce(ua: str | None) -> str | None:
    for nom, (motif, _) in MOTEURS.items():
        if ua and motif.search(ua):
            return nom
    return None


def verifier(ip: str, ua: str | None) -> str | None:
    """Nom du moteur si l'IP est un vrai robot de ce moteur, sinon None (résultat gardé 24 h)."""
    nom = moteur_annonce(ua)
    if not nom:
        return None
    deja = _cache.get(ip)
    if deja and time.time() - deja[0] < 86400:
        return deja[1]
    resultat = None
    try:
        hote = socket.gethostbyaddr(ip)[0].lower()
        if hote.endswith(MOTEURS[nom][1]) and ip in socket.gethostbyname_ex(hote)[2]:
            resultat = nom
    except OSError:
        pass
    _cache[ip] = (time.time(), resultat)
    return resultat


def robot_de(ip: str) -> str | None:
    """Vérifie l'IP d'après le dernier navigateur (User-Agent) qu'elle a annoncé."""
    with db.connexion() as c:
        l = c.execute("SELECT ua FROM requetes WHERE ip = ? ORDER BY t DESC LIMIT 1", (ip,)).fetchone()
    return verifier(ip, l["ua"] if l else None)
