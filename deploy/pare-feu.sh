#!/bin/bash
# Pare-feu de Sentinelle (conteneur 109) : le port UDP 5514 (journaux Nginx) n'accepte que les IP déclarées des sites.
# Les IP sont lues dans la base (colonne ip_source) ; relancé toutes les 5 minutes par sentinelle-pare-feu.timer,
# donc un site ajouté dans l'interface est pris en compte tout seul. Tout le reste du trafic est inchangé.
set -euo pipefail
BASE="${SENTINELLE_BASE:-/var/lib/sentinelle/sentinelle.sqlite3}"
ips=$(python3 - "$BASE" <<'PY'
import ipaddress, sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
ok = []
for (ip,) in c.execute("SELECT DISTINCT ip_source FROM sites WHERE ip_source IS NOT NULL AND ip_source != ''"):
    try:
        if ipaddress.ip_address(ip.strip()).version == 4:
            ok.append(ip.strip())
    except ValueError:
        pass
print(", ".join(ok))
PY
)
# Lignes de connexion (UDP 5515) : seulement les machines déclarées (hôte Proxmox, Portfolio).
src_cx=$(sed -n 's/^SENTINELLE_SOURCES_CONNEXIONS=//p' /etc/sentinelle/env 2>/dev/null | tr -d ' ')
src_cx=${src_cx:-192.168.1.14,192.168.1.8,192.168.1.20,192.168.1.21}
src_cx=$(echo "$src_cx" | tr ',' '\n' | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | paste -sd, | sed 's/,/, /g')
regles=$(cat <<NFT
table inet sentinelle
delete table inet sentinelle
table inet sentinelle {
  chain entree {
    type filter hook input priority 0; policy accept;
    $( [ -n "$ips" ] && echo "udp dport 5514 ip saddr { $ips } accept" )
    udp dport 5514 drop
    $( [ -n "$src_cx" ] && echo "udp dport 5515 ip saddr { $src_cx } accept" )
    udp dport 5515 drop
  }
}
NFT
)
avant=$( { nft list table inet sentinelle 2>/dev/null || true; } | md5sum)
echo "$regles" | nft -f -
apres=$(nft list table inet sentinelle | md5sum)
[ "$avant" = "$apres" ] || logger -t sentinelle-pare-feu "port 5514 limité à : ${ips:-aucune IP}"
