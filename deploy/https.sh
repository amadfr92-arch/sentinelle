#!/bin/bash
# HTTPS de Sentinelle : Nginx + certificat Let's Encrypt (validation DNS par l'API Cloudflare, rien d'ouvert sur Internet).
# Prérequis : /etc/letsencrypt/cloudflare.ini (600) contenant « dns_cloudflare_api_token = … » (jeton DNS:Edit de la zone),
# et un enregistrement DNS (non proxifié) NOM -> IP locale de Sentinelle. Relançable sans risque.
set -euo pipefail
NOM="${SENTINELLE_NOM:-sentinelle.roger-fernandez.fr}"
cd "$(dirname "$0")/.."
[ -f /etc/letsencrypt/cloudflare.ini ] || { echo "Jeton Cloudflare absent (/etc/letsencrypt/cloudflare.ini) : HTTPS non configuré."; exit 0; }
chmod 600 /etc/letsencrypt/cloudflare.ini
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -q --no-install-recommends nginx certbot python3-certbot-dns-cloudflare >/dev/null
if [ ! -f "/etc/letsencrypt/live/$NOM/fullchain.pem" ]; then
  certbot certonly -n --agree-tos --register-unsafely-without-email --dns-cloudflare \
    --dns-cloudflare-credentials /etc/letsencrypt/cloudflare.ini --dns-cloudflare-propagation-seconds 30 \
    --key-type ecdsa -d "$NOM"
fi
# Recharger Nginx à chaque renouvellement.
install -d /etc/letsencrypt/renewal-hooks/deploy
printf '#!/bin/sh\nsystemctl reload nginx\n' > /etc/letsencrypt/renewal-hooks/deploy/recharger-nginx
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/recharger-nginx
install -m 644 deploy/nginx-proxy-snippet.conf /etc/nginx/snippets/sentinelle-proxy.conf
sed "s/NOM_SENTINELLE/$NOM/g" deploy/nginx-sentinelle.conf > /etc/nginx/sites-available/sentinelle
ln -sf /etc/nginx/sites-available/sentinelle /etc/nginx/sites-enabled/sentinelle
rm -f /etc/nginx/sites-enabled/default
grep -q '^SENTINELLE_HTTPS=' /etc/sentinelle/env && sed -i 's/^SENTINELLE_HTTPS=.*/SENTINELLE_HTTPS=1/' /etc/sentinelle/env || echo 'SENTINELLE_HTTPS=1' >> /etc/sentinelle/env
systemctl daemon-reload
systemctl restart sentinelle
nginx -t   # échec = arrêt du script (set -e)
systemctl enable --now nginx && systemctl reload nginx
systemctl enable --now certbot.timer >/dev/null 2>&1 || true
echo "HTTPS prêt : https://$NOM"
