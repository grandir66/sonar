# Hardware di un nodo, in sola lettura: non installa, non scrive e non sveglia i dischi fermi.
{
export LC_ALL=C PATH=$PATH:/usr/sbin:/sbin
q() { timeout 25 "$@" 2>/dev/null; }
echo "@@nodo $1"
for k in system-manufacturer system-product-name system-serial-number bios-version bios-release-date; do echo "@$k"; q dmidecode -s $k | grep -v '^#'; done
echo "@memoria"; q dmidecode -t 17 | grep -E '^\s*(Size|Speed|Type|Error Correction Type):'
echo "@temperature"
for h in /sys/class/hwmon/hwmon*; do
  for f in "$h"/temp*_input; do
    [ -r "$f" ] || continue
    b=${f%_input}; echo "$(q cat "$h/name")|$(q cat "${b}_label")|$(q cat "$f")|$(q cat "${b}_crit")"
  done
done
echo "@ecc"
for m in /sys/devices/system/edac/mc/mc[0-9]*; do [ -r "$m/ce_count" ] && echo "$(q cat "$m/ce_count") $(q cat "$m/ue_count")"; done
echo "@mdstat"; q cat /proc/mdstat
echo "@schede"
for n in /sys/class/net/*; do i=${n##*/}; case $i in tap*|veth*|fw*|lo) continue;; esac; echo "$i|$(q cat "$n/address")|$(q cat "$n/speed")|$(q cat "$n/operstate")"; done
echo "@controller"; q lspci | grep -iE 'raid|sas|fibre' | cut -d' ' -f2-
echo "@kernel"; q journalctl -k -p err --since -7days --no-pager -o cat | grep -iE 'i/o error|hardware error|machine check|medium error|out of memory|nvme.*(timeout|reset)|ata[0-9.]+: .*(failed|error)' | tail -n 200
for d in $(q lsblk -dno NAME,TYPE | awk '$2=="disk"{print $1}' | grep -vE '^(zd|loop|rbd|nbd|dm-|md)'); do echo "@smart $d"; q smartctl -n standby -j -i -H -A "/dev/$d"; done
echo "@fine"
exit 0; } < /dev/null
