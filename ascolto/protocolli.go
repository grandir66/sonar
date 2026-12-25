package main

import (
	"bytes"
	"strconv"
	"strings"
)

// Catalogo dei protocolli: nome leggibile, famiglia, a cosa serve, e se viaggia in chiaro.

const famigliaAltra = "Unknown"

type voceProto struct {
	famiglia, cosa string
	chiaro         bool
}

var vociProto = map[string]voceProto{
	"ARP":                {"Network", "finds the MAC of an IP address", false},
	"IPv6":               {"Network", "IPv6 is in use", false},
	"IGMP":               {"Network", "joins multicast groups", false},
	"ICMP":               {"Network", "ping and error messages", false},
	"STP":                {"Network", "prevents loops between switches", false},
	"LLC":                {"Network", "service messages between devices", false},
	"VRRP":               {"Network", "two routers sharing one address", false},
	"HSRP":               {"Network", "two Cisco routers sharing one address", false},
	"OSPF":               {"Network", "routers exchange routes", false},
	"EIGRP":              {"Network", "Cisco routers exchange routes", false},
	"RIP":                {"Network", "routers exchange routes", false},
	"BGP":                {"Network", "routes between different networks", false},
	"PIM":                {"Network", "routes multicast", false},
	"DHCP":               {"Network", "assigns addresses", false},
	"DHCPv6":             {"Network", "assigns IPv6 addresses", false},
	"GRE":                {"Network", "tunnel", false},
	"IPsec":              {"Network", "encrypted VPN", false},
	"OpenVPN":            {"Network", "encrypted VPN", false},
	"WireGuard":          {"Network", "encrypted VPN", false},
	"Loop detection":     {"Network", "the switch checks for loops", false},
	"802.1X":             {"Network", "network access with credentials", false},
	"IEEE 1905":          {"Network", "Wi-Fi with several access points", false},
	"PPPoE":              {"Network", "link to the provider", false},
	"PGM":                {"Network", "reliable multicast", false},
	"DNS":                {"Names and discovery", "turns names into addresses", false},
	"mDNS":               {"Names and discovery", "announces names and services on the local network", false},
	"LLMNR":              {"Names and discovery", "names between Windows PCs", false},
	"NetBIOS":            {"Names and discovery", "legacy Windows names", false},
	"SSDP":               {"Names and discovery", "announces UPnP devices", false},
	"WS-Discovery":       {"Names and discovery", "announces printers and Windows PCs", false},
	"LLDP":               {"Names and discovery", "switches say who they are and on which port", false},
	"CDP":                {"Names and discovery", "like LLDP, for Cisco", false},
	"MNDP":               {"Names and discovery", "MikroTik device announcements", false},
	"SLP":                {"Names and discovery", "announces services, printers and servers", false},
	"Sentinel licensing": {"Management", "network license keys", false},
	"SMA":                {"Industrial", "SMA solar inverters", false},
	"BitTorrent":         {"Files and printing", "file sharing between PCs", false},
	"Ubiquiti":           {"Names and discovery", "Ubiquiti device announcements", false},
	"Dropbox":            {"Names and discovery", "PCs with Dropbox on the same network", false},
	"Spotify":            {"Names and discovery", "Spotify devices", false},
	"Steam":              {"Names and discovery", "PCs with Steam", false},
	"SMB":                {"Files and printing", "Windows shared folders", false},
	"NFS":                {"Files and printing", "Linux shared folders", false},
	"FTP":                {"Files and printing", "file transfer", true},
	"TFTP":               {"Files and printing", "configuration files and firmware", true},
	"AFP":                {"Files and printing", "Mac shared folders", false},
	"iSCSI":              {"Files and printing", "network disks", false},
	"rsync":              {"Files and printing", "file copy", false},
	"Printing":           {"Files and printing", "sends print jobs", false},
	"IPP":                {"Files and printing", "sends print jobs", false},
	"Canon scanning":     {"Files and printing", "Canon scanners and printers", false},
	"Epson scanning":     {"Files and printing", "Epson scanners and printers", false},
	"HTTP":               {"Web", "unencrypted web pages", true},
	"HTTPS":              {"Web", "encrypted web pages", false},
	"QUIC":               {"Web", "fast encrypted web", false},
	"Proxy":              {"Web", "browsing through a proxy", false},
	"SSH":                {"Remote access", "remote commands, encrypted", false},
	"Telnet":             {"Remote access", "remote commands, readable passwords", true},
	"RDP":                {"Remote access", "Windows remote desktop", false},
	"VNC":                {"Remote access", "remote screen", true},
	"WinRM":              {"Remote access", "Windows remote management", false},
	"Windows RPC":        {"Remote access", "Windows remote management", false},
	"TeamViewer":         {"Remote access", "remote support", false},
	"AnyDesk":            {"Remote access", "remote support", false},
	"WinBox":             {"Remote access", "MikroTik management", false},
	"SMTP":               {"Mail", "sends mail", false},
	"IMAP":               {"Mail", "reads mail", true},
	"IMAPS":              {"Mail", "reads mail, encrypted", false},
	"POP3":               {"Mail", "reads mail", true},
	"POP3S":              {"Mail", "reads mail, encrypted", false},
	"LDAP":               {"Users and directory", "domain user directory", false},
	"LDAPS":              {"Users and directory", "domain user directory, encrypted", false},
	"Kerberos":           {"Users and directory", "Windows domain sign-in", false},
	"Global Catalog":     {"Users and directory", "Windows domain search", false},
	"RADIUS":             {"Users and directory", "Wi-Fi and VPN sign-in", false},
	"TACACS+":            {"Users and directory", "sign-in to network devices", false},
	"SQL Server":         {"Database", "Microsoft database", false},
	"MySQL":              {"Database", "database", false},
	"PostgreSQL":         {"Database", "database", false},
	"Oracle":             {"Database", "database", false},
	"MongoDB":            {"Database", "database", false},
	"Redis":              {"Database", "in-memory database", false},
	"Elasticsearch":      {"Database", "search and logs", false},
	"SIP":                {"Voice and video", "phone calls", false},
	"RTSP":               {"Voice and video", "camera video", false},
	"H.323":              {"Voice and video", "calls and video conferences", false},
	"MGCP":               {"Voice and video", "phone calls", false},
	"Sonos":              {"Voice and video", "speakers", false},
	"Chromecast":         {"Voice and video", "video on TV", false},
	"STUN":               {"Voice and video", "calls through a firewall", false},
	"Modbus":             {"Industrial", "reads and controls machines", true},
	"Siemens S7":         {"Industrial", "talks to Siemens PLCs", true},
	"PROFINET":           {"Industrial", "PLCs talking to machines", false},
	"EtherNet/IP":        {"Industrial", "talks to Rockwell PLCs", true},
	"EtherCAT":           {"Industrial", "drive control", false},
	"OPC UA":             {"Industrial", "production data", false},
	"BACnet":             {"Industrial", "building systems", true},
	"KNX":                {"Industrial", "building systems", false},
	"MQTT":               {"Industrial", "sensor messages", true},
	"MQTT encrypted":     {"Industrial", "sensor messages", false},
	"Omron FINS":         {"Industrial", "talks to Omron PLCs", true},
	"Mitsubishi MELSEC":  {"Industrial", "talks to Mitsubishi PLCs", true},
	"Beckhoff ADS":       {"Industrial", "talks to Beckhoff PLCs", true},
	"CODESYS":            {"Industrial", "PLC programming", false},
	"SNMP":               {"Management", "device monitoring", false},
	"Syslog":             {"Management", "sends logs", false},
	"NTP":                {"Management", "time sync", false},
	"PTP":                {"Management", "precision time sync", false},
	"Zabbix":             {"Management", "monitoring", false},
	"Wazuh":              {"Management", "endpoint security", false},
	"Veeam":              {"Management", "backups", false},
	"VMware":             {"Management", "VMware management", false},
	"Proxmox":            {"Management", "Proxmox management", false},
	"Corosync":           {"Management", "cluster nodes watch each other", false},
	"IPMI":               {"Management", "out-of-band server management", false},
	"NetFlow":            {"Management", "traffic statistics", false},
	"sFlow":              {"Management", "traffic statistics", false},
	"Wake-on-LAN":        {"Management", "turns PCs on remotely", false},
	"Kaspersky":          {"Management", "antivirus", false},
	"Windows updates":    {"Management", "PCs sharing updates", false},
	"CAPWAP":             {"Management", "access points and controller", false},
	"UniFi":              {"Management", "UniFi devices and controller", false},
	"SQL Server Browser": {"Database", "announces Microsoft databases", false},
}

var porteTCP = map[int]string{
	20:    "FTP",
	21:    "FTP",
	22:    "SSH",
	23:    "Telnet",
	25:    "SMTP",
	49:    "TACACS+",
	80:    "HTTP",
	88:    "Kerberos",
	102:   "Siemens S7",
	110:   "POP3",
	111:   "NFS",
	135:   "Windows RPC",
	139:   "SMB",
	143:   "IMAP",
	179:   "BGP",
	389:   "LDAP",
	443:   "HTTPS",
	445:   "SMB",
	464:   "Kerberos",
	465:   "SMTP",
	502:   "Modbus",
	515:   "Printing",
	548:   "AFP",
	554:   "RTSP",
	587:   "SMTP",
	631:   "IPP",
	636:   "LDAPS",
	873:   "rsync",
	902:   "VMware",
	993:   "IMAPS",
	995:   "POP3S",
	1194:  "OpenVPN",
	1433:  "SQL Server",
	1514:  "Wazuh",
	1515:  "Wazuh",
	1521:  "Oracle",
	1720:  "H.323",
	1883:  "MQTT",
	2049:  "NFS",
	3128:  "Proxy",
	3260:  "iSCSI",
	3268:  "Global Catalog",
	3269:  "Global Catalog",
	3306:  "MySQL",
	3389:  "RDP",
	4840:  "OPC UA",
	5007:  "Mitsubishi MELSEC",
	5060:  "SIP",
	5061:  "SIP",
	5432:  "PostgreSQL",
	5900:  "VNC",
	5938:  "TeamViewer",
	5985:  "WinRM",
	5986:  "WinRM",
	6160:  "Veeam",
	6162:  "Veeam",
	6379:  "Redis",
	7070:  "AnyDesk",
	7680:  "Windows updates",
	8006:  "Proxmox",
	8007:  "Proxmox",
	8009:  "Chromecast",
	8080:  "HTTP",
	8291:  "WinBox",
	8443:  "HTTPS",
	8883:  "MQTT encrypted",
	9100:  "Printing",
	9200:  "Elasticsearch",
	9392:  "Veeam",
	9600:  "Omron FINS",
	10006: "Veeam",
	10050: "Zabbix",
	10051: "Zabbix",
	11740: "CODESYS",
	13000: "Kaspersky",
	14000: "Kaspersky",
	27017: "MongoDB",
	44818: "EtherNet/IP",
	48898: "Beckhoff ADS",
}

var porteUDP = map[int]string{
	7:     "Wake-on-LAN",
	9:     "Wake-on-LAN",
	53:    "DNS",
	67:    "DHCP",
	68:    "DHCP",
	69:    "TFTP",
	88:    "Kerberos",
	123:   "NTP",
	137:   "NetBIOS",
	138:   "NetBIOS",
	161:   "SNMP",
	162:   "SNMP",
	319:   "PTP",
	320:   "PTP",
	389:   "LDAP",
	427:   "SLP",
	443:   "QUIC",
	464:   "Kerberos",
	500:   "IPsec",
	514:   "Syslog",
	520:   "RIP",
	546:   "DHCPv6",
	547:   "DHCPv6",
	623:   "IPMI",
	1194:  "OpenVPN",
	1434:  "SQL Server Browser",
	1812:  "RADIUS",
	1813:  "RADIUS",
	1900:  "SSDP",
	1947:  "Sentinel licensing",
	1985:  "HSRP",
	2055:  "NetFlow",
	2222:  "EtherNet/IP",
	2427:  "MGCP",
	3289:  "Epson scanning",
	3478:  "STUN",
	3671:  "KNX",
	3702:  "WS-Discovery",
	4500:  "IPsec",
	5060:  "SIP",
	5246:  "CAPWAP",
	5247:  "CAPWAP",
	5353:  "mDNS",
	5355:  "LLMNR",
	5405:  "Corosync",
	5678:  "MNDP",
	6343:  "sFlow",
	6771:  "BitTorrent",
	6969:  "Sonos",
	8612:  "Canon scanning",
	9522:  "SMA",
	9600:  "Omron FINS",
	10001: "Ubiquiti",
	15000: "Kaspersky",
	17500: "Dropbox",
	27036: "Steam",
	34964: "PROFINET",
	44818: "EtherNet/IP",
	47808: "BACnet",
	48899: "Beckhoff ADS",
	51820: "WireGuard",
	57621: "Spotify",
}

var numeriIP = map[int]string{
	1:   "ICMP",
	2:   "IGMP",
	47:  "GRE",
	50:  "IPsec",
	51:  "IPsec",
	58:  "ICMP",
	88:  "EIGRP",
	89:  "OSPF",
	103: "PIM",
	112: "VRRP",
	113: "PGM",
}

var tipiEth = map[string]string{
	"8899": "Loop detection",
	"9000": "Loop detection",
	"888e": "802.1X",
	"8892": "PROFINET",
	"88a4": "EtherCAT",
	"893a": "IEEE 1905",
	"8863": "PPPoE",
	"8864": "PPPoE",
	"88f7": "PTP",
	"0842": "Wake-on-LAN",
	"88e3": "Loop detection",
}

var serviziMDNS = map[string]string{
	"_ipp":            "IPP",
	"_ipps":           "IPP",
	"_printer":        "Printing",
	"_pdl-datastream": "Printing",
	"_smb":            "SMB",
	"_afpovertcp":     "AFP",
	"_ssh":            "SSH",
	"_sftp-ssh":       "SSH",
	"_http":           "HTTP",
	"_https":          "HTTPS",
	"_rfb":            "VNC",
	"_googlecast":     "Chromecast",
	"_rtsp":           "RTSP",
	"_mqtt":           "MQTT",
	"_nfs":            "NFS",
	"_ftp":            "FTP",
}

var numeriProto = map[string]map[int]string{"tcp": porteTCP, "udp": porteUDP, "ip": numeriIP}

// nomeProto: da «udp/47808», «ip/89», «eth/8892» al nome leggibile; ciò che non si conosce resta com'è.
func nomeProto(grezzo string) string {
	if _, ok := vociProto[grezzo]; ok {
		return grezzo
	}
	t, resto, _ := strings.Cut(grezzo, "/")
	if t == "eth" {
		if x, ok := tipiEth[resto]; ok {
			return x
		}
		return "Ethernet " + resto
	}
	n, err := strconv.Atoi(resto)
	if err != nil {
		return grezzo
	}
	porta := t == "tcp" || t == "udp"
	if t == "ip" && (n == 6 || n == 17) {
		return "Fragmented packets"
	}
	if porta && n == 0 {
		return strings.ToUpper(t) + " high ports"
	}
	if x, ok := numeriProto[t][n]; ok {
		return x
	}
	if porta && n >= portaAlta {
		return strings.ToUpper(t) + " high ports"
	}
	return strings.ToUpper(t) + " " + resto
}

func voceDi(n string) voceProto {
	if v, ok := vociProto[n]; ok {
		return v
	}
	return voceProto{famiglia: famigliaAltra}
}

// firma riconosce il protocollo dai primi byte, per i servizi su porte insolite. Del contenuto non resta niente.
func firma(proto byte, d []byte) string {
	inizia := func(s ...string) bool {
		for _, x := range s {
			if bytes.HasPrefix(d, []byte(x)) {
				return true
			}
		}
		return false
	}
	if proto == 6 {
		smb := string(fetta(d, 4, 8))
		switch {
		case inizia("SSH-"):
			return "SSH"
		case inizia("\x16\x03") && len(d) > 5 && (d[5] == 1 || d[5] == 2):
			return "HTTPS"
		case inizia("GET /", "POST ", "HEAD ", "HTTP/", "PUT /"):
			return "HTTP"
		case smb == "\xfeSMB" || smb == "\xffSMB":
			return "SMB"
		case inizia("RFB "):
			return "VNC"
		case inizia("RTSP/"):
			return "RTSP"
		}
	}
	if inizia("SIP/2.0 ", "REGISTER", "INVITE ", "OPTIONS ") {
		return "SIP"
	}
	return ""
}
