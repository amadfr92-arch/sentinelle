#!/bin/bash
# Relevé quotidien des mises à jour en attente (LECTURE SEULE : « apt list --upgradable », rien n'est installé ni rafraîchi).
# Hôte Proxmox + chaque conteneur Debian/Ubuntu en marche + VM Linux avec agent invité. Envoi à Sentinelle (UDP 5515).
set -u
SENTINELLE=192.168.1.21
compter() { # lit la sortie d'apt list --upgradable sur l'entrée standard → « total securite »
  awk 'NR>0 && /\[upgradable from/ {t++; if ($0 ~ /-security/) s++} END {printf "%d %d", t+0, s+0}'
}
lignes=()
read -r t s < <(apt list --upgradable 2>/dev/null | compter)
lignes+=("{\"id\":0,\"nom\":\"$(hostname)\",\"type\":\"hôte\",\"total\":$t,\"securite\":$s}")
for id in $(pct list 2>/dev/null | awk 'NR>1 && $2=="running" {print $1}'); do
  nom=$(pct config "$id" 2>/dev/null | awk '/^hostname:/ {print $2}')
  sortie=$(timeout 60 pct exec "$id" -- sh -c 'command -v apt >/dev/null 2>&1 && apt list --upgradable 2>/dev/null' 2>/dev/null) || continue
  read -r t s < <(printf '%s\n' "$sortie" | compter)
  lignes+=("{\"id\":$id,\"nom\":\"$nom\",\"type\":\"conteneur\",\"total\":$t,\"securite\":$s}")
done
for id in $(qm list 2>/dev/null | awk 'NR>1 && $3=="running" {print $1}'); do
  timeout 10 qm agent "$id" ping >/dev/null 2>&1 || continue
  sortie=$(timeout 60 qm guest exec "$id" --timeout 50 -- sh -c 'command -v apt >/dev/null 2>&1 && apt list --upgradable 2>/dev/null' 2>/dev/null \
           | python3 -c 'import json,sys; print(json.load(sys.stdin).get("out-data",""))' 2>/dev/null) || continue
  [ -n "$sortie" ] || continue
  nom=$(qm config "$id" 2>/dev/null | awk '/^name:/ {print $2}')
  read -r t s < <(printf '%s\n' "$sortie" | compter)
  lignes+=("{\"id\":$id,\"nom\":\"$nom\",\"type\":\"VM\",\"total\":$t,\"securite\":$s}")
done
json="[$(IFS=,; echo "${lignes[*]}")]"
printf 'proxmox|MAJ %s' "$json" > "/dev/udp/$SENTINELLE/5515"
echo "$json"
