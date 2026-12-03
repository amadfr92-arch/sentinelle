#!/bin/bash
# Alarme d'intégrité : empreinte (SHA-256) des fichiers sensibles, comparée à la dernière vérification.
# Tout fichier modifié, ajouté ou supprimé est signalé UNE fois à Sentinelle (UDP 5515, « machine|INTEGRITE … »),
# puis l'état actuel devient la nouvelle référence. Lecture seule : ne modifie rien d'autre que sa propre référence.
# Lancé toutes les 5 minutes par sentinelle-integrite.timer. Chemins en plus : /etc/sentinelle-integrite.conf (un par ligne).
set -uo pipefail
SENTINELLE="${SENTINELLE_HOTE:-192.168.1.21}"
MACHINE="${SENTINELLE_MACHINE:-$(hostname -s)}"
ETAT=/var/lib/sentinelle-integrite
mkdir -p "$ETAT"; chmod 700 "$ETAT"
CHEMINS=(/etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d /etc/ssh /root/.ssh /etc/crontab
         /etc/cron.d /etc/cron.hourly /etc/cron.daily /var/spool/cron /etc/systemd/system /etc/nginx /etc/pam.d
         /etc/ld.so.preload /etc/profile.d /root/.bashrc /usr/local/sbin /usr/local/bin)
for h in /home/*/.ssh; do [ -d "$h" ] && CHEMINS+=("$h"); done
[ -f /etc/sentinelle-integrite.conf ] && while IFS= read -r c; do [[ "$c" =~ ^/ ]] && CHEMINS+=("$c"); done < /etc/sentinelle-integrite.conf
# Ignorés : fichiers réécrits automatiquement chaque minute par l'agent Sentinelle.
IGNORER='^/etc/nginx/sentinelle/|/node_modules/|/\.cache/'

nouveau="$ETAT/actuel.txt"
for c in "${CHEMINS[@]}"; do [ -e "$c" ] && find -H "$c" -xdev -type f 2>/dev/null; done | grep -Ev "$IGNORER" | sort -u \
  | while IFS= read -r f; do printf '%s  %s\n' "$(sha256sum < "$f" 2>/dev/null | cut -d' ' -f1)" "$f"; done > "$nouveau"
[ -s "$nouveau" ] || exit 0
ref="$ETAT/reference.txt"
if [ ! -f "$ref" ]; then mv "$nouveau" "$ref"; logger -t sentinelle-integrite "référence créée : $(wc -l < "$ref") fichiers"; exit 0; fi
modifies=$(join -j 2 <(sort -k2 "$ref") <(sort -k2 "$nouveau") | awk '$2 != $3 {print $1}')
ajoutes=$(comm -13 <(awk '{print $2}' "$ref" | sort) <(awk '{print $2}' "$nouveau" | sort))
supprimes=$(comm -23 <(awk '{print $2}' "$ref" | sort) <(awk '{print $2}' "$nouveau" | sort))
nb() { [ -n "$1" ] && echo "$1" | wc -l || echo 0; }
nm=$(nb "$modifies"); na=$(nb "$ajoutes"); ns=$(nb "$supprimes")
if [ "$nm$na$ns" != "000" ]; then
  liste=$( { echo "$modifies" | sed 's/^/~ /'; echo "$ajoutes" | sed 's/^/+ /'; echo "$supprimes" | sed 's/^/- /'; } | grep -v '^[~+-] $' | head -12 | paste -sd';')
  printf '%s|INTEGRITE %s %s %s :: %s' "$MACHINE" "$nm" "$na" "$ns" "${liste:0:800}" > "/dev/udp/$SENTINELLE/5515" 2>/dev/null || true
  logger -t sentinelle-integrite "changements : $nm modifiés, $na ajoutés, $ns supprimés"
fi
mv "$nouveau" "$ref"
