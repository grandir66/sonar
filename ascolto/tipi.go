package main

import "regexp"

type regolaTipo struct {
	nome string
	re   *regexp.Regexp
}

// L'ordine conta: vince la prima che riconosce il produttore.
var regoleTipo = []regolaTipo{
	{"Virtual machines", regexp.MustCompile(`(?i)^VMware|Proxmox|Xensource|^Microsoft Corp|QEMU|Parallels`)},
	{"Printers", regexp.MustCompile(`(?i)Konica|Kyocera|Lexmark|Zebra|Ricoh|Canon|Brother|Epson|Xerox|Toshiba Tec|\bSato\b`)},
	{"Phones", regexp.MustCompile(`(?i)^ALE Int|Yealink|Snom|Polycom|Grandstream|Gigaset|Mitel|Avaya|Fanvil`)},
	{"Access points and radios", regexp.MustCompile(`(?i)Alcatel-Lucent Ent|Cambium|Extreme|Ubiquiti|Ruckus|Aruba|Aerohive|Meraki`)},
	{"Handheld terminals", regexp.MustCompile(`(?i)Honeywell|Datalogic|Intermec|Psion`)},
	{"NAS", regexp.MustCompile(`(?i)Qnap|Synology|Western Digital`)},
	{"Cameras", regexp.MustCompile(`(?i)Tiandy|Uniview|Hikvision|Dahua|Axis Comm|Hanwha|Vivotek|Mobotix`)},
	{"Smartphones", regexp.MustCompile(`(?i)Realme|Xiaomi|\bOppo\b|Huawei Device|OnePlus|Motorola Mob|vivo Mobile`)},
	{"Industrial automation", regexp.MustCompile(`(?i)\bTMC\b|Seneca|Siemens|Telemecan|Schneider|Mitsubishi El|Asem|Advantech|\bHMS\b|SMA Solar|Texas Inst|\btesto\b|TQ ?- |TQ-|Nexcom|Markem|\bDFI\b|Portwell|Omron|Beckhoff|Rockwell|Moxa|\bWago\b|Phoenix Con|Festo|Pilz|Keyence|\bifm\b|Weintek|Lenze|Danfoss|Bizerba|Mettler|Ishida|\bApex\b|Eurotherm|Gefran|\bSick\b|\bABB\b|blocco IEEE`)},
	{"Switches and routers", regexp.MustCompile(`(?i)Zyxel|Routerboard|Mikrotik|Teltonika|Huawei|Tiesse|Check Point|\bICANN\b|Cisco|D-Link|Netgear|Celestica|Juniper|Fortinet|Sophos|WatchGuard|Palo Alto|Stormshield|SonicWall|Arista|Brocade|AVM`)},
	{"Physical servers", regexp.MustCompile(`(?i)Super ?Micro|Inventec|Universal Global`)},
	{"Apple devices", regexp.MustCompile(`(?i)^Apple`)},
	{"PCs and laptops", regexp.MustCompile(`(?i)Hewlett|^HP\b|Hon Hai|LCFC|Micro-Star|ASUS|Intel|Compal|Samsung|TP-Link|ASRock|Belkin|Wistron|Quanta|Dell|AzureWave|Lite-?on|Chongqing|Shenzhen CYX|Giga-Byte|Realtek|Elitegroup|Pegatron|Cloud Network|Lenovo|Microsoft`)},
}

var nomiTipi = []string{"Access points and radios", "Other", "Apple devices", "Industrial automation", "Smartphones", "Virtual machines", "NAS", "PCs and laptops", "Server", "Physical servers", "Printers", "Switches and routers", "Firewalls", "Cameras", "Phones", "TVs", "Handheld terminals", "Unknown"}
