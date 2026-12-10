#!/bin/bash
# Sauvegarde nocturne de la base de Sentinelle (conteneur 109), sur l'hôte Proxmox.
# Copie cohérente (API de sauvegarde SQLite, en lecture seule), compressée, 30 jours gardés.
# Dossier : /mnt/sauvegardes/sentinelle, sur le disque de sauvegarde (Seagate Z1DCE3M8), séparé du disque du 109.
# Si ce disque n'est pas monté, repli sur /var/lib/vz/sauvegardes/sentinelle (même disque que le 109, mieux que rien).
set -euo pipefail
umask 077
if mountpoint -q /mnt/sauvegardes; then DEST=${DEST:-/mnt/sauvegardes/sentinelle}; else DEST=${DEST:-/var/lib/vz/sauvegardes/sentinelle}; echo "disque de sauvegarde absent : repli sur $DEST" >&2; fi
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
