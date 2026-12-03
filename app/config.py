"""Réglages de Sentinelle, lus dans les variables d'environnement (/etc/sentinelle/env en production)."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path


def _reseaux(valeur: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    return [ipaddress.ip_network(x.strip(), strict=False) for x in valeur.split(",") if x.strip()]


@dataclass(frozen=True)
class Reglages:
    base: Path = field(default_factory=lambda: Path(os.environ.get("SENTINELLE_BASE", "sentinelle.sqlite3")))
    # Mot de passe de l'interface (généré à l'installation, jamais écrit dans le code).
    mot_de_passe: str = field(default_factory=lambda: os.environ.get("SENTINELLE_MOT_DE_PASSE", ""))
    # Clé de signature des sessions.
    secret: str = field(default_factory=lambda: os.environ.get("SENTINELLE_SECRET", ""))
    # Réseaux autorisés à ouvrir l'interface : réseau local et Tailscale.
    reseaux_interface: list = field(
        default_factory=lambda: _reseaux(os.environ.get("SENTINELLE_RESEAUX", "127.0.0.0/8,::1/128,192.168.1.0/24,100.64.0.0/10,fd7a:115c:a1e0::/48"))
    )
    # Réseaux qu'on ne peut JAMAIS bloquer (pour ne pas s'enfermer dehors).
    reseaux_proteges: list = field(
        default_factory=lambda: _reseaux(os.environ.get("SENTINELLE_PROTEGES", "127.0.0.0/8,::1/128,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,100.64.0.0/10,fd7a:115c:a1e0::/48"))
    )
    # Machines autorisées à transmettre leurs lignes de connexion (UDP 5515) : hôte Proxmox, Portfolio.
    sources_connexions: set = field(default_factory=lambda: {x.strip() for x in os.environ.get("SENTINELLE_SOURCES_CONNEXIONS", "192.168.1.14,192.168.1.8,192.168.1.20,192.168.1.21").split(",") if x.strip()})
    port_connexions: int = field(default_factory=lambda: int(os.environ.get("SENTINELLE_PORT_CONNEXIONS", "5515")))
    port_syslog: int = field(default_factory=lambda: int(os.environ.get("SENTINELLE_PORT_SYSLOG", "5514")))
    retention_jours: int = field(default_factory=lambda: int(os.environ.get("SENTINELLE_RETENTION_JOURS", "30")))
    # Alertes Telegram (facultatif) : jeton du bot et identifiant de la discussion.
    telegram_jeton: str = field(default_factory=lambda: os.environ.get("SENTINELLE_TELEGRAM_JETON", ""))
    telegram_chat: str = field(default_factory=lambda: os.environ.get("SENTINELLE_TELEGRAM_CHAT", ""))
    # API Proxmox en lecture seule (surveillance du serveur) : URL et jeton « utilisateur!nom=secret ».
    proxmox_url: str = field(default_factory=lambda: os.environ.get("SENTINELLE_PROXMOX_URL", ""))
    proxmox_jeton: str = field(default_factory=lambda: os.environ.get("SENTINELLE_PROXMOX_JETON", ""))
    # Cookie « Secure » seulement si l'interface est servie en HTTPS.
    https: bool = field(default_factory=lambda: os.environ.get("SENTINELLE_HTTPS", "") == "1")


def reglages() -> Reglages:
    return Reglages()
