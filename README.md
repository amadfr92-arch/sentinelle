# Sentinelle

Tableau de bord de sécurité pour tous les sites de l'atelier : journal des visites (IP, pays,
pages, codes de réponse), détection des comportements suspects, **liste noire commune**
appliquée à tous les sites en moins d'une minute.

- **Où :** conteneur LXC 109 « sentinelle », **https://sentinelle.roger-fernandez.fr** (enregistrement DNS Cloudflare non proxifié → 192.168.1.21 ; http://192.168.1.21 redirige) (réseau local, VPN WireGuard de la Freebox `192.168.27.64/27` et Tailscale uniquement ; liste réglable par `SENTINELLE_RESEAUX` dans `/etc/sentinelle/env`).
- **Mot de passe :** généré à l'installation, dans `/etc/sentinelle/env` (conteneur) ; copie sur
  claude-box dans `sentinelle/.cache/acces.txt` (droits 600).
- **Sites branchés (2026-11-30) :** Rayane Fernandez (108, 192.168.1.20, connexion `/atelier-rf`),
  Komentrip (103, 192.168.1.10), Portfolio (104, 192.168.1.8).

## Surveillance de disponibilité

Chaque minute, Sentinelle appelle l'**adresse surveillée** de chaque site (page Sites) :
en ligne = réponse 2xx/3xx en moins de 15 s. Une **panne** commence après 2 contrôles ratés
d'affilée (un raté isolé n'est qu'un « contrôle raté »). Page de chaque site : statut, dernier
contrôle, barres des 24 h, disponibilité 24 h / 7 j / 30 j / 90 j, graphique du temps de réponse,
liste des pannes, **date d'expiration du certificat HTTPS** (lue toutes les 6 h), trafic, pages
vues, pays, alertes. Historique des contrôles : 90 jours. Ces contrôles (signature
`Sentinelle/1.0`) ne sont pas comptés comme des visites.

Adresses actuelles : Rayane `http://192.168.1.20/` (pas encore de domaine), Komentrip
`http://192.168.1.10/`, Portfolio `https://roger-fernandez.fr/`.

## Fonctionnement

```
Nginx de chaque site ──(syslog UDP 5514, une ligne JSON par requête)──▶ Sentinelle
Agent de chaque site ──(HTTP, chaque minute, jeton du site)──▶ /api/agent/liste-noire
                     ◀── lignes « deny … ; » ── écrites dans /etc/nginx/sentinelle/liste-noire.conf, Nginx rechargé
```

- **Collecte :** fichier `/etc/nginx/conf.d/sentinelle.conf` sur chaque site (`agent/nginx-sentinelle.conf`).
  Rien d'autre n'est modifié dans la configuration du site. Les journaux venant d'une autre IP
  que celle déclarée pour le site sont ignorés.
- **Vraie IP :** derrière un tunnel Cloudflare, Nginx doit lire `CF-Connecting-IP`
  (`set_real_ip_from 127.0.0.1; real_ip_header CF-Connecting-IP;`) — ajouté sur Portfolio,
  déjà présent sur Komentrip et sur le site de Rayane. Le pays vient de `CF-IPCountry`.
- **Détection (chaque minute) :** recherche de failles (`/wp-admin`, `/.env`, `/.git`…), 20 erreurs 4xx
  en 5 min, 300 requêtes en 5 min, 5 envois sur la page de connexion en 15 min, 10 refus 429 en 5 min.
  Réseau local et Tailscale ne déclenchent jamais d'alerte. Blocage automatique activable par règle
  (24 h), désactivé par défaut.
- **Liste noire :** IP ou plage, tous les sites ou un seul, 1 h / 24 h / 7 j / 30 j / définitif.
  **Impossible de bloquer le réseau local, Tailscale ou la machine elle-même** (pas d'enfermement dehors).
- **Agent** (`agent/sentinelle-agent.sh`, minuteur systemd chaque minute) : n'accepte **que** des lignes
  `deny <adresse>;` et des commentaires (validation stricte en bash) ; vérifie avec `nginx -t` et remet
  l'ancienne liste en cas d'échec ; si Sentinelle est injoignable, garde la liste actuelle.
- **Pays bloqués** (page Liste noire) : d'après `CF-IPCountry` de Cloudflare, tous les sites ou un seul ;
  confirmation exigée pour FR, US, BE, CH, LU. L'agent écrit `/etc/nginx/sentinelle/pays.conf` (lignes `XX 1;` seulement),
  la table `map` est dans `conf.d/sentinelle.conf`, la règle `include /etc/nginx/sentinelle/regle-pays.conf;` dans le bloc
  server du site. Sans Cloudflare (accès local), pas de pays : jamais bloqué. Bloqués le 2026-11-30 : CN, RU, UA.
- **Alertes Telegram** (`app/notifications.py`, bot @roger_alertes_bot) : 🔴 site en panne / 🟢 revenu (avec durée),
  🛡️ IP bloquées automatiquement (regroupées, une fois par minute au plus), 🔒 certificat HTTPS à moins de 14 jours (une fois par jour).
  Réglages `SENTINELLE_TELEGRAM_JETON` et `SENTINELLE_TELEGRAM_CHAT` dans `/etc/sentinelle/env` ; sans eux, rien n'est envoyé.
- **Récidive** : blocage automatique 24 h la 1re fois, 7 jours la 2e, définitif ensuite (90 jours de mémoire, table `recidives`).
  Débloquer à la main efface la récidive.
- **Listes de réputation** (`app/reputation.py`) : Spamhaus DROP + abuse.ch Feodo, chaque jour, ajoutées aux `deny` de tous les
  sites (≈ 1 730 plages). Désactivables dans Liste noire.
- **Vrais robots** (`app/robots.py`) : Google, Bing, DuckDuckGo, Apple, Yandex vérifiés par DNS inverse + direct ; jamais bloqués
  automatiquement. Les imposteurs le sont.
- **Telegram** : bouton « Débloquer » sous chaque alerte de blocage (écoute par appel long sortant, seule la discussion configurée
  est acceptée) ; résumé chaque matin à 8 h.
- **Serveur** (page Serveur, `app/serveur.py`) : API Proxmox avec le jeton `sentinelle@pve!lecture` (rôle PVEAuditor, lecture seule),
  mémoire ≥ 92 %, disque ≥ 90 %, processeur ≥ 85 °C, machine arrêtée/redémarrée → Telegram.
- **Conservation :** 30 jours de journal (`SENTINELLE_RETENTION_JOURS`).

## Connexion, double authentification, application

- **Authenticator (TOTP)** : page « Connexion & 2FA » (`/securite`). Activation par QR code (ou lien `otpauth://` sur le
  téléphone), 8 codes de secours chiffrés à usage unique, un code d'application ne sert qu'une fois. Une fois activée,
  la connexion demande le mot de passe puis le code (`/connexion/code`, étape valable 5 min). Désactivable avec un code.
  Secours si tout est perdu (dans le conteneur) : `sqlite3 /var/lib/sentinelle/sentinelle.sqlite3 "UPDATE reglages SET valeur='' WHERE cle='2fa.actif'"`.
- **Application** : manifeste `/manifest.webmanifest` + icônes `app/static/appli/` ; iPhone : Safari → Partager → « Sur l'écran
  d'accueil ». Plein écran, mêmes restrictions réseau que le site.

## Alertes de connexion (2026-12-01)

`app/connexions.py`. Sources : connexions à Sentinelle (mot de passe, Authenticator) et lignes transmises en UDP 5515
(« machine|ligne ») par le relais `agent/relais-connexions.sh` (service `sentinelle-relais-connexions`), installé sur
l'hôte Proxmox (journal sshd + journal d'accès pveproxy pour l'interface web, qui donne l'IP) et sur Portfolio (104).
Lecture seule ; pare-feu : 5515 n'accepte que 192.168.1.14 et 192.168.1.8 (`SENTINELLE_SOURCES_CONNEXIONS`).
1re connexion réussie d'un compte depuis une adresse → Telegram avec bouton « C'est moi » (adresse connue ensuite) ;
5 échecs en 10 min depuis une adresse → Telegram (1 fois/heure). Historique 90 jours, visible sur /securite.
Retirer un relais : `systemctl disable --now sentinelle-relais-connexions`.

## Alarme d'intégrité des fichiers (2026-12-01)

`agent/integrite.sh` (service + minuteur `sentinelle-integrite`, toutes les 5 min) sur l'hôte Proxmox, 104, 108, 109 :
empreintes SHA-256 des comptes, clés SSH, config SSH/Nginx/PAM, cron, services systemd, `/usr/local/{bin,sbin}`
+ chemins de `/etc/sentinelle-integrite.conf` (104 : /var/www/portfolio ; 108 : /etc/rayane-site, /opt/rayane-site/actuel).
Ignorés : /etc/nginx/sentinelle/ (réécrit par l'agent), node_modules. Chaque changement est signalé une fois (UDP 5515,
« INTEGRITE nm na ns :: liste »), puis devient la référence (/var/lib/sentinelle-integrite/). Telegram, bouton « C'est moi ».
Après une mise à jour volontaire (paquet, déploiement), une alerte est normale.

## Audit automatique (2026-12-01)

`app/audit.py`, chaque nuit à 3 h 30 (et bouton « Lancer maintenant » sur /securite) : en-têtes de sécurité, TLS 1.0/1.1,
fichiers sensibles exposés, ports TCP courants ouverts sur chaque machine, mises à jour en attente de l'hôte Proxmox
(API lecture seule), vulnérabilités OSV des dépendances Python de Sentinelle. Résultat dans le réglage `audit.dernier` ;
seuls les changements (apparu / réglé, port ouvert / fermé) partent sur Telegram.

## Ajouter un site

Interface → **Sites** → « Ajouter un site » : la page affiche une seule fois le jeton et les commandes
exactes (fichier Nginx, configuration et installation de l'agent).

## HTTPS (2026-12-01)

Nginx dans 109 : 443 = interface (certificat Let's Encrypt, validation DNS Cloudflare, renouvelé par `certbot.timer`,
Nginx rechargé par `/etc/letsencrypt/renewal-hooks/deploy/recharger-nginx`) ; 80 = seulement `/api/agent/*` et `/sante`
pour les agents, le reste redirigé. uvicorn n'écoute que 127.0.0.1:8080 (`--proxy-headers`, X-Forwarded-For écrasé par
Nginx). Jeton Cloudflare (Zone DNS:Edit, roger-fernandez.fr seulement) : `/etc/letsencrypt/cloudflare.ini` (600) ; copie
sur claude-box `~/.cloudflare_token` (600). Cookie de session `Secure`. Installation : `deploy/https.sh` (appelé par l'installeur).

## Exploitation (dans le conteneur 109)

| Besoin | Commande |
|---|---|
| État | `systemctl status sentinelle` |
| Journal du service | `journalctl -u sentinelle -f` |
| Changer le mot de passe | éditer `SENTINELLE_MOT_DE_PASSE` dans `/etc/sentinelle/env`, puis `systemctl restart sentinelle` |
| Mise à jour du code | copier le dossier dans `/opt/sentinelle`, puis `bash /opt/sentinelle/deploy/installer.sh` |
| Sur un site : état de l'agent | `systemctl status sentinelle-agent.timer` ; `journalctl -t sentinelle-agent` |
| Sur un site : tout retirer | supprimer `/etc/nginx/conf.d/sentinelle.conf`, `systemctl reload nginx`, `systemctl disable --now sentinelle-agent.timer` |

Snapshots : 109 `vierge`, `installe`, `avant-refonte`, `refonte` ; sur 103, 104, 108 : `avant-sentinelle` ; sur les 4 : `avant-pays` ; 109 : `avant-telegram`, `avant-ameliorations`, `avant-zima`, `zima`, `avant-2fa`, `avant-https`, `avant-alertes-connexion` ; 104 : `avant-relais` ; 104, 108, 109 : `avant-integrite`.

## Développement

Python 3.13, FastAPI, SQLite (WAL), httpx, gabarits Jinja2, aucune étape de construction.
Interface « bureau de supervision » (refonte du 2026-11-30, demandée par l'utilisateur, inspirée de l'esthétique ZimaOS) :
fond profond en dégradés, panneaux en verre dépoli, widgets sur grille de 12 colonnes, jauges circulaires SVG,
barre de navigation en bas sur mobile, tableaux transformés en cartes sous 768 px. Polices auto-hébergées (OFL) :
Inter, Manrope (titres), JetBrains Mono (IP, codes). Drapeaux en SVG locaux (`app/static/drapeaux/`, flag-icons, MIT) : Windows n'affiche pas les drapeaux emoji. Ancienne interface : `app/static/sentinelle.avant-zima.css` et
`app/gabarits/avant-zima/`.

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pytest httpx
.venv/bin/python -m pytest -q tests        # 39 tests
```

Testé le 2026-11-30 : chaîne complète avec un vrai Nginx 1.26 (journaux, détection, blocage → 403),
puis en production sur les 3 sites (blocage d'une IP de test appliqué partout en moins d'une minute,
puis levé).
