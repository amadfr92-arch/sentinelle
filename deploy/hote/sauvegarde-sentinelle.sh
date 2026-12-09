#!/bin/bash
# Sauvegarde nocturne de la base de Sentinelle (conteneur 109), sur l'hôte Proxmox.
# Copie cohérente (API de sauvegarde SQLite, en lecture seule), compressée, 30 jours gardés.
# Dossier : /var/lib/vz/sauvegardes/sentinelle (même disque que le 109 : à déplacer sur un disque séparé quand il y en aura un).
set -euo pipefail
umask 077
DEST=${DEST:-/var/lib/vz/sauvegardes/sentinelle}
JOUR=$(date +%F)
mkdir -p "$DEST"
pct exec 109 -- python3 -c "
import sqlite3
s = sqlite3.connect('file:/var/lib/sentinelle/sentinelle.sqlite3?mode=ro', uri=True)
d = sqlite3.connect('/tmp/sauvegarde.sqlite3'); s.backup(d); d.close(); s.close()"
pct exec 109 -- gzip -f /tmp/sauvegarde.sqlite3
pct pull 109 /tmp/sauvegarde.sqlite3.gz "$DEST/sentinelle-$JOUR.sqlite3.gz"
pct exec 109 -- rm -f /tmp/sauvegarde.sqlite3.gz
gzip -t "$DEST/sentinelle-$JOUR.sqlite3.gz"
find "$DEST" -name 'sentinelle-*.sqlite3.gz' -mtime +30 -delete
# Prévenir Sentinelle (affiché dans Réglages ; alerte Telegram si plus de 36 h sans sauvegarde)
TAILLE=$(stat -c %s "$DEST/sentinelle-$JOUR.sqlite3.gz")
pct exec 109 -- bash -c "echo '$(date +%s) $TAILLE $DEST' > /var/lib/sentinelle/derniere-sauvegarde && chown sentinelle: /var/lib/sentinelle/derniere-sauvegarde"
echo "sauvegarde OK : $DEST/sentinelle-$JOUR.sqlite3.gz ($TAILLE octets)"
