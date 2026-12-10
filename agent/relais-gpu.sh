#!/bin/bash
# Relais des cartes graphiques vers Sentinelle (lecture seule) : toutes les 3 s, la carte de l'hôte (nvidia-smi) ;
# toutes les ~9 s, la carte passée à la VM de jeux, lue dans Windows par l'agent invité (seulement si la VM tourne).
# Toutes les ~10 min : remplissage des espaces de stockage des VM (LVM thin) et santé SMART des disques.
# Envoi en UDP 5515 : « proxmox|GPU {json} », « proxmox|STOCKAGE [json] », « proxmox|DISQUES [json] ».
# Arrêt : systemctl disable --now sentinelle-relais-gpu
SENTINELLE="${SENTINELLE_HOTE:-192.168.1.21}"
VM="${SENTINELLE_VM_GPU:-107}"
CHAMPS="name,pci.bus_id,temperature.gpu,utilization.gpu,memory.used,memory.total,power.draw,power.limit,fan.speed"
envoyer() { printf 'proxmox|GPU %s' "$1" > "/dev/udp/$SENTINELLE/5515" 2>/dev/null || true; }
json() {  # $1 = où (hote|vm), $2 = ligne CSV de nvidia-smi
  IFS=',' read -r nom bus t u mu mt p pl f <<< "$2"
  printf '{"ou":"%s","nom":"%s","bus":"%s","temp":%s,"charge":%s,"mem":%s,"mem_total":%s,"watts":%s,"watts_max":%s,"ventilo":%s}' \
    "$1" "$(echo $nom)" "$(echo $bus)" "${t// /}" "${u// /}" "${mu// /}" "${mt// /}" "${p// /}" "${pl// /}" "${f// /}" | sed 's/:\[N\/A\]/:null/g; s/:,/:null,/g; s/:}/:null}/g'
}
i=0
while true; do
  nvidia-smi --query-gpu=$CHAMPS --format=csv,noheader,nounits 2>/dev/null | while IFS= read -r l; do envoyer "$(json hote "$l")"; done
  if [ $((i % 3)) -eq 0 ] && qm status "$VM" 2>/dev/null | grep -q running; then
    sortie=$(timeout 8 qm guest exec "$VM" --timeout 6 -- 'C:\Windows\System32\nvidia-smi.exe' --query-gpu=$CHAMPS --format=csv,noheader,nounits 2>/dev/null \
      | python3 -c 'import json,sys; print(json.load(sys.stdin).get("out-data",""))' 2>/dev/null)
    echo "$sortie" | while IFS= read -r l; do [ -n "$l" ] && envoyer "$(json vm "$(echo "$l" | tr -d '\r')")"; done
  fi
  if [ $((i % 200)) -eq 0 ]; then
    envoyer_brut() { printf 'proxmox|%s' "$1" > "/dev/udp/$SENTINELLE/5515" 2>/dev/null || true; }
    envoyer_brut "STOCKAGE $(lvs --noheadings --units g --nosuffix -o vg_name,lv_name,lv_size,data_percent,metadata_percent --select 'lv_attr=~^t' 2>/dev/null \
      | python3 -c 'import json,sys; print(json.dumps([dict(zip(("groupe","nom","taille_go","donnees","meta"), [l.split()[0], l.split()[1]] + [float(x) for x in l.split()[2:5]])) for l in sys.stdin if len(l.split()) == 5]))')"
    disques=$(lsblk -dn -o NAME,TYPE | awk '$2=="disk" && $1 !~ /^(zd|loop|dm-)/ {print "/dev/"$1}')
    envoyer_brut "DISQUES $(for d in $disques; do smartctl -j -a "$d" 2>/dev/null; echo; done | python3 -c '
import json, sys
sortie = []
for ligne in sys.stdin.read().split("\n{"):
    ligne = ligne if ligne.startswith("{") else "{" + ligne
    try:
        j = json.loads(ligne)
    except ValueError:
        continue
    a = {x["id"]: x for x in j.get("ata_smart_attributes", {}).get("table", [])}
    n = j.get("nvme_smart_health_information_log", {})
    sortie.append({"disque": j.get("device", {}).get("name"), "modele": j.get("model_name"), "serie": j.get("serial_number"), "nvme": bool(n),
        "sain": j.get("smart_status", {}).get("passed"), "temp": j.get("temperature", {}).get("current"),
        "heures": j.get("power_on_time", {}).get("hours"),
        "usure": n.get("percentage_used") if n else (100 - a[177]["value"] if 177 in a else None),
        "defauts": (n.get("media_errors") or 0) if n else sum(int(a.get(k, {}).get("raw", {}).get("value") or 0) for k in (5, 197, 198)),
        # Total écrit/lu sur toute la vie du disque, en octets (NVMe : unités de 512 000 octets ; SATA : attributs 241/242 × taille de bloc).
        "ecrit": (n["data_units_written"] * 512000 if n.get("data_units_written") is not None else None) if n
                 else (a[241]["raw"]["value"] * j.get("logical_block_size", 512) if 241 in a else None),
        "lu": (n["data_units_read"] * 512000 if n.get("data_units_read") is not None else None) if n
              else (a[242]["raw"]["value"] * j.get("logical_block_size", 512) if 242 in a else None)})
print(json.dumps(sortie))')"
  fi
  i=$((i + 1)); sleep 3
done
