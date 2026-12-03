#!/bin/bash
# Installation de Sentinelle dans un conteneur LXC Debian 13 (root).
#   tar -xzf sentinelle.tar.gz -C /opt && bash /opt/sentinelle/deploy/installer.sh
# Relançable : ne régénère pas le mot de passe ni la base s'ils existent.
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "À lancer en root." >&2; exit 1; }
export DEBIAN_FRONTEND=noninteractive
apt-get update -q && apt-get -y -q upgrade
apt-get install -y -q --no-install-recommends python3 python3-venv curl ca-certificates openssl
id sentinelle >/dev/null 2>&1 || useradd --system --home-dir /var/lib/sentinelle --shell /usr/sbin/nologin sentinelle
cd /opt/sentinelle
[ -x .venv/bin/python ] || python3 -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt
chown -R root:root /opt/sentinelle && chmod -R go-w /opt/sentinelle
install -d -m 750 -o root -g sentinelle /etc/sentinelle
if [ ! -f /etc/sentinelle/env ]; then
  mdp="$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-20)"
  umask 027
  cat > /etc/sentinelle/env <<ENV
# Configuration de Sentinelle (secrets : ne pas diffuser). Après modification : systemctl restart sentinelle
SENTINELLE_BASE=/var/lib/sentinelle/sentinelle.sqlite3
SENTINELLE_MOT_DE_PASSE=$mdp
SENTINELLE_SECRET=$(openssl rand -hex 32)
SENTINELLE_PORT_SYSLOG=5514
SENTINELLE_RETENTION_JOURS=30
# Réseaux autorisés à ouvrir l interface (local, VPN WireGuard de la Freebox, Tailscale) :
SENTINELLE_RESEAUX=127.0.0.0/8,::1/128,192.168.1.0/24,192.168.27.64/27,100.64.0.0/10,fd7a:115c:a1e0::/48
ENV
  chown root:sentinelle /etc/sentinelle/env && chmod 640 /etc/sentinelle/env
  echo "MOT DE PASSE DE L'INTERFACE : $mdp"
fi
install -m 644 deploy/sentinelle.service /etc/systemd/system/sentinelle.service
systemctl daemon-reload && systemctl enable sentinelle && systemctl restart sentinelle
# Pare-feu du port des journaux (UDP 5514 : seulement les IP des sites).
command -v nft >/dev/null || apt-get install -y -q nftables >/dev/null
install -m 644 deploy/sentinelle-pare-feu.service deploy/sentinelle-pare-feu.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now sentinelle-pare-feu.timer && systemctl start sentinelle-pare-feu.service
# Nginx + HTTPS (uvicorn n'écoute qu'en local sur 8080) : voir deploy/https.sh.
bash deploy/https.sh
for _ in $(seq 1 20); do curl -fsS http://127.0.0.1:8080/sante >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:8080/sante && echo "  ← Sentinelle répond"
