package main

// Inventario: chi ha fatto un apparato, modello, numero di serie, firmware. I dati arrivano da strade diverse (SNMP, hypervisor, annunci,
// servizi che rispondono senza password): si tiene ogni lettura per conto suo e si riuniscono mentre si disegna, la più sicura davanti.

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type moduloP struct {
	Nome     string `json:"nome"`
	Tipo     string `json:"tipo"`
	Marca    string `json:"marca,omitempty"`
	Modello  string `json:"modello,omitempty"`
	Seriale  string `json:"seriale"`
	Firmware string `json:"firmware,omitempty"`
}

type prodotto struct {
	Marca    string    `json:"marca,omitempty"`
	Modello  string    `json:"modello,omitempty"`
	Seriale  string    `json:"seriale,omitempty"`
	Firmware string    `json:"firmware,omitempty"`
	Hardware string    `json:"hardware,omitempty"`
	Moduli   []moduloP `json:"moduli,omitempty"`
	Da       string    `json:"da,omitempty"`
	Ora      float64   `json:"ora,omitempty"`
	Forse    bool      `json:"forse,omitempty"` // la marca viene solo dall'indirizzo fisico
}

const (
	daMano  = "entered by you"
	daSNMP  = "SNMP"
	daIPP   = "printer service (IPP)"
	daMed   = "told to the switch (LLDP-MED)"
	daUPnP  = "UPnP"
	daDescr = "system description"
	daAnn   = "announcements"
	daMAC   = "MAC address only"
)

// fiducia: più basso, più sicuro.
func (p *prodotto) fiducia() int {
	l := []string{daMano, daSNMP, "Proxmox", "VMware", daDescr, "iLO", "Redfish", daIPP, "ONVIF", daMed, daUPnP, daAnn, daMAC}
	if i := slices.Index(l, p.Da); i >= 0 {
		return i
	}
	return len(l)
}

func (p *prodotto) vuoto() bool {
	return p == nil || p.Marca+p.Modello+p.Seriale+p.Firmware+p.Hardware == "" && len(p.Moduli) == 0
}

var marche = map[string]string{"cisco": "Cisco", "mikrotik": "MikroTik", "ubiquiti": "Ubiquiti", "ubnt": "Ubiquiti", "hp": "HP", "hewlett-packard": "HP", "hewlett packard": "HP", "hpe": "HPE",
	"aruba": "Aruba", "dell": "Dell", "dell inc.": "Dell", "lenovo": "Lenovo", "fortinet": "Fortinet", "synology": "Synology", "qnap": "QNAP", "apc": "APC", "netgear": "Netgear", "zyxel": "Zyxel",
	"d-link": "D-Link", "tp-link": "TP-Link", "brother": "Brother", "canon": "Canon", "epson": "Epson", "kyocera": "Kyocera", "ricoh": "Ricoh", "xerox": "Xerox", "lexmark": "Lexmark", "samsung": "Samsung",
	"konica minolta": "Konica Minolta", "zebra": "Zebra", "yealink": "Yealink", "snom": "Snom", "grandstream": "Grandstream", "hikvision": "Hikvision", "dahua": "Dahua", "axis": "Axis", "sonos": "Sonos",
	"juniper": "Juniper", "supermicro": "Supermicro", "fujitsu": "Fujitsu", "ibm": "IBM", "eaton": "Eaton", "allied telesis": "Allied Telesis", "ruckus": "Ruckus", "oki": "OKI", "sharp": "Sharp", "toshiba": "Toshiba"}

// staccaMarca: «HP LaserJet M404» → HP, LaserJet M404.
func staccaMarca(t string) (string, string) {
	b := strings.ToLower(t)
	casa, n := "", 0
	for k, v := range marche {
		if len(k) > n && strings.HasPrefix(b, k) && (len(b) == len(k) || strings.ContainsRune(" _-,", rune(b[len(k)]))) {
			casa, n = v, len(k)
		}
	}
	return casa, strings.Trim(t[n:], " _-,")
}

var reFalso = regexp.MustCompile(`(?i)^(0+|1234567\d*|x+|f+|n/?a|none|null|unknown|not |to be filled|default|system serial|serial ?n|chassis serial|no serial|unavailable|-+$)`)

func (p *prodotto) pulito() *prodotto {
	for _, c := range []*string{&p.Marca, &p.Modello, &p.Seriale, &p.Firmware, &p.Hardware} {
		*c = taglia(strings.Join(strings.Fields(pulisci([]byte(*c))), " "), 90)
	}
	if reFalso.MatchString(p.Seriale) || len(p.Seriale) < 4 {
		p.Seriale = ""
	}
	if reFalso.MatchString(p.Modello) {
		p.Modello = ""
	}
	if m := marche[strings.ToLower(p.Marca)]; m != "" {
		p.Marca = m
	}
	if m, r := staccaMarca(p.Modello); m != "" && (p.Marca == "" || strings.EqualFold(m, p.Marca) || m == "HP" && p.Marca == "HPE") {
		p.Marca, p.Modello = cmp.Or(p.Marca, m), r
	}
	if p.Marca != "" && len(p.Modello) > len(p.Marca) && strings.EqualFold(p.Modello[:len(p.Marca)+1], p.Marca+" ") {
		p.Modello = p.Modello[len(p.Marca)+1:]
	}
	return p
}

// --- dai testi liberi ---

var regoleDescr = []struct {
	re                       *regexp.Regexp
	marca                    string
	modello, firmware, sigla int // quale gruppo
}{
	{regexp.MustCompile(`^(?:MikroTik )?RouterOS (\d\S+)(?: \([\w-]+\))?(?: \d{4}-\d\d-\d\d [\d:]+)? ([A-Za-z]\S+)$`), "MikroTik", 2, 1, 0},
	{regexp.MustCompile(`^RouterOS (\S+)(?: (\d\S+))?`), "MikroTik", 1, 2, 0},
	{regexp.MustCompile(`^Ubiquiti UniFi\s+(?:([A-Z][\w-]*)\s+)?(\d\S+)`), "Ubiquiti", 1, 2, 0},
	{regexp.MustCompile(`^(?:UBNT-)?((?:USW|USM|USPM|US|UAP|UCG|UDM|UDR|UDW|UXG|USG|U[67])[-\d][\w-]*)(?: - [^,]*)?(?:,\s*(\d[\d.]*)?|$)`), "Ubiquiti", 1, 2, 0},
	{regexp.MustCompile(`^(?:UBNT-)(USPM\w+)`), "Ubiquiti", 1, 0, 0},
	{regexp.MustCompile(`^(\d[\d.]+), (US\w+)$`), "Ubiquiti", 2, 1, 0},
	{regexp.MustCompile(`(?s)Cisco IOS.*?, (\S+) Software.*?Version ([^,\s]+)`), "Cisco", 1, 2, 0},
	{regexp.MustCompile(`(?s)Cisco NX-OS\S* ([^,\s]+),.*?Version ([^,\s]+)`), "Cisco", 1, 2, 0},
	{regexp.MustCompile(`(?i)^Cisco (S[FG]\S+) .*PID:`), "Cisco", 1, 0, 0},
	{regexp.MustCompile(`^(?:HPE?|ProCurve) (J\w{4,6}) (?:ProCurve )?(.+?)(?: Switch)?, revision ([\w.]+)`), "HP", 2, 3, 1},
	{regexp.MustCompile(`^Aruba (J\w{4,6}) (.+?)(?: Switch)?, revision ([\w.]+)`), "Aruba", 2, 3, 1},
	{regexp.MustCompile(`PID:(HP [^,;]+)`), "HP", 1, 0, 0},
	{regexp.MustCompile(`^(Forti(?:Gate|Switch|AP|WiFi)[- ]\S+)`), "Fortinet", 1, 0, 0},
}

var (
	reSistema  = regexp.MustCompile(`(?i)linux|debian|ubuntu|windows|darwin|freebsd|\bunix\b|hardware:|upnp|dlna|media (?:server|player|renderer)|\bplex\b|kodi|emby|jellyfin|https?:|\.local\b|internet gateway`)
	reSoloNum  = regexp.MustCompile(`^[\d.\s:-]+$`)
	reVersione = regexp.MustCompile(`(?i)(?:version|revision|firmware)[ :]+v?(\d[^,\s]*)`)
)

// capisci ricava marca, modello e versione da come un apparato si descrive. Ciò che non si riconosce resta vuoto, mai indovinato.
func capisci(t string) *prodotto {
	t = strings.TrimSpace(t)
	p := &prodotto{}
	for _, r := range regoleDescr {
		m := r.re.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		p.Marca, p.Modello = r.marca, m[r.modello]
		if r.firmware > 0 {
			p.Firmware = m[r.firmware]
		}
		if r.sigla > 0 {
			p.Modello += " (" + m[r.sigla] + ")"
		}
		return p.pulito()
	}
	if reSistema.MatchString(t) || reSoloNum.MatchString(t) || len(t) > 60 || t == "" {
		return p
	}
	if m := reVersione.FindStringSubmatchIndex(t); m != nil {
		p.Firmware, t = t[m[2]:m[3]], strings.Trim(t[:m[0]], " ,;-(")
	}
	p.Modello = strings.Trim(t, " ,;")
	return p.pulito()
}

// versioneDa: «7.25.3 2026-12-07 12:09:26» → 7.25.3.
func versioneDa(t string) string {
	if m := reVersione.FindStringSubmatch(t); m != nil {
		return m[1]
	}
	if f := strings.Fields(t); len(f) > 0 && len(f) < 4 && f[0][0] >= '0' && f[0][0] <= '9' {
		return f[0]
	}
	return ""
}

// --- SNMP ---

// aziende: il numero che lo IANA dà a ogni costruttore, dentro sysObjectID.
var aziende = map[int]string{9: "Cisco", 11: "HP", 43: "3Com", 171: "D-Link", 207: "Allied Telesis", 232: "HP", 253: "Xerox", 318: "APC", 367: "Ricoh", 368: "Axis", 476: "Vertiv", 534: "Eaton",
	641: "Lexmark", 674: "Dell", 890: "Zyxel", 1248: "Epson", 1347: "Kyocera", 1602: "Canon", 1916: "Extreme Networks", 1991: "Brocade", 2011: "Huawei", 2435: "Brother", 2604: "Sophos", 2620: "Check Point",
	2636: "Juniper", 3097: "WatchGuard", 4526: "Netgear", 6574: "Synology", 8741: "SonicWall", 10642: "Zebra", 11863: "TP-Link", 12356: "Fortinet", 14823: "Aruba", 14988: "MikroTik", 18334: "Konica Minolta",
	24681: "QNAP", 25053: "Ruckus", 25461: "Palo Alto Networks", 25506: "HPE", 39165: "Hikvision", 41112: "Ubiquiti", 47196: "Aruba"}

// proprie: dove ogni marca tiene i suoi dati. c: M modello, S seriale, F firmware, B marca.
var proprie = []struct {
	chi int // 0: si chiede a tutti
	c   byte
	oid string
}{
	{9, 'S', "1.3.6.1.4.1.9.3.6.3.0"},
	{11, 'S', "1.3.6.1.4.1.11.2.36.1.1.2.9.0"}, {11, 'F', "1.3.6.1.4.1.11.2.14.11.5.1.1.3.0"},
	{11, 'M', "1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.2.0"}, {11, 'S', "1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.3.0"}, {11, 'F', "1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.5.0"},
	{232, 'M', "1.3.6.1.4.1.232.2.2.4.2.0"}, {232, 'S', "1.3.6.1.4.1.232.2.2.2.1.0"}, {232, 'F', "1.3.6.1.4.1.232.1.2.6.1.0"},
	{318, 'M', "1.3.6.1.4.1.318.1.1.1.1.1.1.0"}, {318, 'F', "1.3.6.1.4.1.318.1.1.1.1.2.1.0"}, {318, 'S', "1.3.6.1.4.1.318.1.1.1.1.2.3.0"},
	{674, 'M', "1.3.6.1.4.1.674.10892.5.1.3.12.0"}, {674, 'S', "1.3.6.1.4.1.674.10892.5.1.3.2.0"}, {674, 'F', "1.3.6.1.4.1.674.10892.5.1.1.8.0"},
	{2636, 'M', "1.3.6.1.4.1.2636.3.1.2.0"}, {2636, 'S', "1.3.6.1.4.1.2636.3.1.3.0"},
	{4413, 'M', "1.3.6.1.4.1.4413.1.1.1.1.1.3.0"}, {4413, 'S', "1.3.6.1.4.1.4413.1.1.1.1.1.4.0"}, {4413, 'F', "1.3.6.1.4.1.4413.1.1.1.1.1.13.0"},
	{4526, 'M', "1.3.6.1.4.1.4526.10.1.1.1.3.0"}, {4526, 'S', "1.3.6.1.4.1.4526.10.1.1.1.4.0"}, {4526, 'F', "1.3.6.1.4.1.4526.10.1.1.1.13.0"},
	{6574, 'M', "1.3.6.1.4.1.6574.1.5.1.0"}, {6574, 'S', "1.3.6.1.4.1.6574.1.5.2.0"}, {6574, 'F', "1.3.6.1.4.1.6574.1.5.3.0"},
	{12356, 'S', "1.3.6.1.4.1.12356.100.1.1.1.0"}, {12356, 'F', "1.3.6.1.4.1.12356.101.4.1.1.0"},
	{14988, 'M', "1.3.6.1.4.1.14988.1.1.7.8.0"}, {14988, 'S', "1.3.6.1.4.1.14988.1.1.7.3.0"}, {14988, 'F', "1.3.6.1.4.1.14988.1.1.4.4.0"},
	{24681, 'M', "1.3.6.1.4.1.24681.1.2.12.0"},
	{25461, 'F', "1.3.6.1.4.1.25461.2.1.2.1.1.0"}, {25461, 'S', "1.3.6.1.4.1.25461.2.1.2.1.3.0"},
	{41112, 'M', "1.3.6.1.4.1.41112.1.6.3.3.0"}, {41112, 'F', "1.3.6.1.4.1.41112.1.6.3.6.0"},
	{0, 'S', "1.3.6.1.2.1.43.5.1.1.17.1"},                                                                      // stampanti
	{0, 'B', "1.3.6.1.2.1.33.1.1.1.0"}, {0, 'M', "1.3.6.1.2.1.33.1.1.2.0"}, {0, 'F', "1.3.6.1.2.1.33.1.1.3.0"}, // gruppi di continuità
}

var classiP = map[uint64]string{3: "stack member", 6: "power supply", 7: "fan", 9: "module", 10: "port module", 12: "processor"}

// leggiProdotto chiede a un apparato i dati della sua etichetta. Un pezzo che non risponde non toglie gli altri.
func leggiProdotto(ctx context.Context, s *snmp, descr string) *prodotto {
	muto := false
	uno := func(oid string) voce {
		if muto {
			return voce{}
		}
		v, err := s.uno(ctx, oid)
		muto = err != nil
		return v
	}
	per := func(oid string) map[string]voce {
		m := map[string]voce{}
		if !muto {
			l, err := s.colonna(ctx, oid)
			muto = err != nil
			for _, q := range l {
				m[q.idx] = q
			}
		}
		return m
	}
	p := &prodotto{Da: daSNMP, Ora: float64(time.Now().Unix())}
	azienda := 0
	if v := uno("1.3.6.1.2.1.1.2.0"); v.tipo == 6 {
		if t, ok := strings.CutPrefix(testoOID(v.b), "1.3.6.1.4.1."); ok {
			azienda, _ = strconv.Atoi(strings.Split(t, ".")[0])
		}
	}
	p.Marca = aziende[azienda]
	// le tabelle proprie della marca, e quelle di tutti se chi risponde è un programma generico (gli UniFi)
	for _, q := range proprie {
		generico := aziende[azienda] == "" && (q.chi == 4413 || q.chi == 41112 || q.chi == 6574)
		if q.chi != 0 && q.chi != azienda && !generico {
			continue
		}
		c := map[byte]*string{'M': &p.Modello, 'S': &p.Seriale, 'F': &p.Firmware, 'B': &p.Marca}[q.c]
		if *c != "" {
			continue
		}
		if *c = strings.TrimSpace(uno(q.oid).testo()); *c != "" && p.Marca == "" {
			p.Marca = map[int]string{41112: "Ubiquiti", 6574: "Synology"}[q.chi]
		}
	}
	const ent = "1.3.6.1.2.1.47.1.1.1.1."
	if classe := per(ent + "5"); len(classe) > 0 && !muto {
		nome, hw, fw, sw, ser, casa, mod, des := per(ent+"7"), per(ent+"8"), per(ent+"9"), per(ent+"10"), per(ent+"11"), per(ent+"12"), per(ent+"13"), per(ent+"2")
		k := []string{}
		for i := range classe {
			k = append(k, i)
		}
		slices.SortFunc(k, func(a, b string) int { return cmp.Or(numPorta(a)-numPorta(b), strings.Compare(a, b)) })
		primo, visti := true, map[string]bool{}
		for _, i := range k {
			q := (&prodotto{Marca: casa[i].testo(), Modello: cmp.Or(mod[i].testo(), des[i].testo()), Seriale: ser[i].testo(), Firmware: cmp.Or(sw[i].testo(), fw[i].testo()), Hardware: hw[i].testo()}).pulito()
			cl := classe[i].numero()
			if cl == 3 && primo {
				primo = false
				p.Marca, p.Modello, p.Seriale = cmp.Or(q.Marca, p.Marca), cmp.Or(p.Modello, mod[i].testo()), cmp.Or(q.Seriale, p.Seriale)
				p.Firmware, p.Hardware = cmp.Or(p.Firmware, q.Firmware), q.Hardware
				visti[q.Seriale] = true
				continue
			}
			if t := classiP[cl]; t != "" && q.Seriale != "" && !visti[q.Seriale] && len(p.Moduli) < 100 {
				visti[q.Seriale] = true
				p.Moduli = append(p.Moduli, moduloP{cmp.Or(nome[i].testo(), des[i].testo(), t), t, q.Marca, q.Modello, q.Seriale, q.Firmware})
			}
		}
		p.Moduli = slices.DeleteFunc(p.Moduli, func(m moduloP) bool { return m.Seriale == p.Seriale })
	}
	// la stampante si chiama come il suo primo dispositivo
	if p.Modello == "" && p.Seriale != "" {
		p.Modello = uno("1.3.6.1.2.1.25.3.2.1.3.1").testo()
	}
	d := capisci(descr)
	if d.Marca != "" && (p.Marca == "" || aziende[azienda] == "") {
		p.Marca = d.Marca
	}
	p.Modello, p.Firmware = cmp.Or(p.Modello, d.Modello), cmp.Or(p.Firmware, d.Firmware)
	if p.Firmware == "" {
		p.Firmware = versioneDa(descr)
	}
	if p.pulito().vuoto() {
		return nil
	}
	return p
}

// vicini che dicono allo switch la loro etichetta: quasi solo i telefoni.
const oMed = "1.0.8802.1.1.2.1.5.4795.1.3.3.1."

func leggiMed(per func(string) map[string]voce) map[string]*prodotto {
	m := map[string]*prodotto{}
	di := func(k string) *prodotto {
		if m[k] == nil {
			m[k] = &prodotto{Da: daMed}
		}
		return m[k]
	}
	for i, f := range []func(*prodotto, string){func(p *prodotto, t string) { p.Hardware = t }, func(p *prodotto, t string) { p.Firmware = t }, func(p *prodotto, t string) { p.Firmware = cmp.Or(t, p.Firmware) },
		func(p *prodotto, t string) { p.Seriale = t }, func(p *prodotto, t string) { p.Marca = t }, func(p *prodotto, t string) { p.Modello = t }} {
		for k, v := range per(oMed + strconv.Itoa(i+1)) {
			if t := v.testo(); t != "" {
				f(di(k), t)
			}
		}
	}
	for k, p := range m {
		if p.pulito().vuoto() {
			delete(m, k)
		}
	}
	return m
}

// --- senza credenziali: solo ciò che l'apparato dice a chiunque ---

func chiediIPP(ctx context.Context, ip string) *prodotto {
	for _, via := range []string{"/ipp/print", "/ipp"} {
		b, h := scaricaCon(ctx, "http://"+ip+":631"+via, "application/ipp", domandaIPP("ipp://"+ip+via))
		if h == nil {
			return nil
		}
		if p := leggiIPP(b); p != nil {
			return p
		}
	}
	return nil
}

func domandaIPP(uri string) []byte {
	b := []byte{1, 1, 0, 0x0b, 0, 0, 0, 1, 1}
	metti := func(tipo byte, nome, v string) {
		b = binary.BigEndian.AppendUint16(append(b, tipo), uint16(len(nome)))
		b = binary.BigEndian.AppendUint16(append(b, nome...), uint16(len(v)))
		b = append(b, v...)
	}
	metti(0x47, "attributes-charset", "utf-8")
	metti(0x48, "attributes-natural-language", "en")
	metti(0x45, "printer-uri", uri)
	for i, v := range []string{"printer-make-and-model", "printer-device-id", "printer-firmware-string-version", "printer-serial-number"} {
		metti(0x44, map[bool]string{true: "requested-attributes"}[i == 0], v)
	}
	return append(b, 3)
}

func leggiIPP(b []byte) (p *prodotto) {
	defer func() {
		if recover() != nil {
			p = nil
		}
	}()
	if len(b) < 9 || b[0] > 2 || b[0] == 0 || b[2] > 1 {
		return nil
	}
	v, nome := map[string]string{}, ""
	for o := 8; o < len(b) && b[o] != 3; {
		if b[o] < 0x10 {
			o++
			continue
		}
		n := u16(b, o+1)
		if n > 0 {
			nome = string(fetta(b, o+3, o+3+n))
		}
		o += 3 + n
		n = u16(b, o)
		if v[nome] == "" {
			v[nome] = string(fetta(b, o+2, o+2+n))
		}
		o += 2 + n
	}
	id := map[string]string{}
	for _, t := range strings.Split(v["printer-device-id"], ";") {
		if k, x, ok := strings.Cut(t, ":"); ok {
			id[strings.ToUpper(strings.TrimSpace(k))] = strings.TrimSpace(x)
		}
	}
	p = &prodotto{Da: daIPP, Marca: cmp.Or(id["MFG"], id["MANUFACTURER"]), Modello: cmp.Or(v["printer-make-and-model"], id["MDL"], id["MODEL"]),
		Seriale: cmp.Or(v["printer-serial-number"], id["SN"], id["SERN"], id["SERIALNUMBER"]), Firmware: v["printer-firmware-string-version"]}
	if p.pulito(); p.Modello == "" {
		return nil
	}
	return p
}

func chiediGestione(ctx context.Context, ip string) *prodotto {
	b, h := scarica(ctx, "https://"+ip+"/xmldata?item=all")
	if h == nil {
		return nil
	}
	if p := leggiILO(b); p != nil {
		return p
	}
	b, _ = scarica(ctx, "https://"+ip+"/redfish/v1/")
	return leggiRedfish(b)
}

func leggiILO(b []byte) *prodotto {
	var r struct {
		XMLName xml.Name `xml:"RIMP"`
		Ser     string   `xml:"HSI>SBSN"`
		Mod     string   `xml:"HSI>SPN"`
		Fw      string   `xml:"MP>FWRI"`
	}
	if xml.Unmarshal(b, &r) != nil || r.Mod == "" {
		return nil
	}
	p := &prodotto{Da: "iLO", Marca: "HPE", Modello: r.Mod, Seriale: r.Ser}
	if r.Fw != "" {
		p.Firmware = "iLO " + r.Fw
	}
	return p.pulito()
}

func leggiRedfish(b []byte) *prodotto {
	var r struct {
		RedfishVersion, Vendor, Product string
		Oem                             struct{ Dell struct{ ServiceTag string } }
	}
	if json.Unmarshal(b, &r) != nil || r.RedfishVersion == "" {
		return nil
	}
	p := &prodotto{Da: "Redfish", Marca: r.Vendor, Modello: r.Product, Seriale: r.Oem.Dell.ServiceTag}
	if p.Seriale != "" {
		p.Marca = cmp.Or(p.Marca, "Dell")
	}
	if p.pulito().vuoto() {
		return nil
	}
	return p
}

const domandaONVIF = `<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/></s:Body></s:Envelope>`

func chiediONVIF(ctx context.Context, ip string) *prodotto {
	b, _ := scaricaCon(ctx, "http://"+ip+"/onvif/device_service", "application/soap+xml; charset=utf-8", []byte(domandaONVIF))
	return leggiONVIF(b)
}

func leggiONVIF(b []byte) *prodotto {
	var r struct {
		D struct {
			Manufacturer, Model, FirmwareVersion, SerialNumber, HardwareId string
		} `xml:"Body>GetDeviceInformationResponse"`
	}
	if xml.Unmarshal(b, &r) != nil || r.D.Model == "" {
		return nil
	}
	return (&prodotto{Da: "ONVIF", Marca: r.D.Manufacturer, Modello: r.D.Model, Firmware: r.D.FirmwareVersion, Seriale: r.D.SerialNumber, Hardware: r.D.HardwareId}).pulito()
}

// --- la lettura, a richiesta ---

func (s *stato) mettiProdotti(mac string, l ...*prodotto) {
	for _, p := range l {
		if p.vuoto() || mac == "" {
			continue
		}
		p.Ora = cmp.Or(p.Ora, float64(time.Now().Unix()))
		m := s.S.Prodotti.di(mac)
		if m == nil {
			m = map[string]*prodotto{}
			s.S.Prodotti.metti(mac, m)
		}
		m[p.Da] = p
	}
}

func (s *sessione) leggiProdotti(id []string, com string, senza bool) error {
	com = pulisciCom(com)
	if com == "" && !senza {
		return errors.New("enter the read-only SNMP community, or tick “Without credentials”")
	}
	s.Lock()
	defer s.Unlock()
	if err := s.stessoPosto(""); err != nil {
		return err
	}
	s.stato.Lock()
	per := perID(vista(s.stato.S))
	s.stato.Unlock()
	type chi struct{ mac, ip string }
	var l []chi
	var ip []string
	for _, i := range id {
		d := per[i]
		if d == nil || d.Mac == "" || d.produzione() {
			continue
		}
		n := slices.IndexFunc(d.IP, interno)
		if n < 0 || slices.Contains(ip, d.IP[n]) {
			continue
		}
		l, ip = append(l, chi{d.Mac, d.IP[n]}), append(ip, d.IP[n])
	}
	if len(l) == 0 {
		return errors.New("no device with an address to ask. Industrial devices are left out")
	}
	if len(l) > bersagliMax {
		return errors.New("too many devices: untick some")
	}
	var con []string
	if com != "" {
		con = append(con, "SNMP")
	}
	if senza {
		con = append(con, "IPP, UPnP, iLO, iDRAC, ONVIF")
	}
	s.comincia(controllo{Cosa: "Read product data", Dove: elencoCorto(ip), Con: strings.Join(con, ", "), Quanti: len(l)}, func(ctx context.Context, a *attivita, st *stato) error {
		var g squadra
		var m sync.Mutex
		fatti, buoni, snmpSi, rifiuti := 0, 0, 0, 0
		posti := make(chan struct{}, 24)
		for _, c := range l {
			g.Go(func() {
				posti <- struct{}{}
				defer func() { <-posti }()
				if ctx.Err() != nil {
					return
				}
				var trovati [5]*prodotto
				var errS error
				var h squadra
				if com != "" {
					h.Go(func() { trovati[0], errS = prodottoSNMP(ctx, c.ip, com) })
				}
				if senza {
					c12, basta := context.WithTimeout(ctx, 12*time.Second)
					defer basta()
					for i, f := range []func(context.Context, string) *prodotto{chiediIPP, chiediGestione, chiediONVIF, func(ctx context.Context, ip string) *prodotto {
						x := &scoperta{}
						chiediSSDP(ctx, ip, x)
						return x.prodotto
					}} {
						h.Go(func() {
							defer func() { recover() }() // una risposta storta si butta
							trovati[i+1] = f(c12, c.ip)
						})
					}
				}
				h.Wait()
				st.Lock()
				st.segna(float64(time.Now().Unix()))
				st.mettiProdotti(c.mac, trovati[:]...)
				st.Unlock()
				m.Lock()
				defer m.Unlock()
				if fatti++; slices.ContainsFunc(trovati[:], func(p *prodotto) bool { return !p.vuoto() }) {
					buoni++
				}
				if com != "" && errS == nil {
					snmpSi++
				}
				if errors.Is(errS, errRifiuta) {
					rifiuti++
				}
				s.avanza(a, fatti, buoni)
				s.Lock()
				s.giro++
				s.Unlock()
			})
		}
		g.Wait()
		s.Lock()
		defer s.Unlock()
		a.nota = fmt.Sprintf("%d of %d gave product data", buoni, len(l))
		if com != "" {
			a.nota += fmt.Sprintf("; %d answered SNMP", snmpSi)
		}
		if rifiuti > 0 {
			a.nota += fmt.Sprintf("; %d have SNMP on but did not answer this community", rifiuti)
		}
		return nil
	})
	return nil
}

func prodottoSNMP(ctx context.Context, indirizzo, com string) (*prodotto, error) {
	breve, basta := context.WithTimeout(ctx, 6*time.Second) // chi tace non deve tenere fermi gli altri
	defer basta()
	s, err := trovaStrada(breve, indirizzo, com)
	if err != nil {
		return nil, err
	}
	defer s.c.Close()
	ctx, ferma := context.WithTimeout(ctx, time.Minute)
	defer ferma()
	v, err := s.uno(ctx, "1.3.6.1.2.1.1.1.0")
	if err != nil {
		return nil, err
	}
	return leggiProdotto(ctx, s, v.testo()), nil
}

// prodottoMio: ciò che si legge sull'etichetta e si scrive a mano. Tutto vuoto: si torna a ciò che si è trovato.
func (s *sessione) prodottoMio(mac string, p prodotto) error {
	if mac == "" {
		return errors.New("the device is missing")
	}
	s.Lock()
	defer s.Unlock()
	s.stato.Lock()
	defer s.stato.Unlock()
	q := &prodotto{Da: daMano, Ora: float64(time.Now().Unix())}
	for _, c := range []struct {
		a  *string
		da string
	}{{&q.Marca, p.Marca}, {&q.Modello, p.Modello}, {&q.Seriale, p.Seriale}, {&q.Firmware, p.Firmware}} {
		*c.a = taglia(strings.TrimSpace(pulisci([]byte(c.da))), 90) // di ciò che scrive una persona non si scarta niente
	}
	if m := s.stato.S.Prodotti.di(mac); m != nil {
		delete(m, daMano)
	}
	s.stato.mettiProdotti(mac, q)
	s.giro++
	return nil
}

// --- riunire ---

type voceInventario struct {
	ID       string   `json:"id,omitempty"` // l'apparato sulla mappa, se c'è
	Tutti    []string `json:"tutti,omitempty"`
	Nome     string   `json:"nome"`
	Tipo     string   `json:"tipo"`
	IP       []string `json:"ip"`
	Mac      string   `json:"mac"`
	Dove     string   `json:"dove,omitempty"`
	Prodotto prodotto `json:"prodotto"`
	Stato    string   `json:"stato"` // completo, senza (il seriale), ignoto
}

func riunisci(l []*prodotto) prodotto {
	l = slices.DeleteFunc(slices.Clone(l), (*prodotto).vuoto)
	slices.SortStableFunc(l, func(a, b *prodotto) int { return cmp.Or(a.fiducia()-b.fiducia(), cmp.Compare(b.Ora, a.Ora)) })
	out := prodotto{}
	var da []string
	prima := func(t string) string {
		return strings.ToLower(strings.FieldsFunc(t+" ", func(r rune) bool { return r == ' ' || r == ',' })[0])
	}
	for _, p := range l {
		// un'altra marca vuol dire un altro oggetto, o un programma che gira lì sopra. A mano vince sempre
		if out.Marca != "" && p.Marca != "" && !slices.Contains(da, daMano) && prima(out.Marca) != prima(p.Marca) && !(strings.HasPrefix(prima(out.Marca), "hp") && strings.HasPrefix(prima(p.Marca), "hp")) {
			continue
		}
		usato := false
		for _, c := range []struct {
			a  *string
			da string
		}{{&out.Marca, p.Marca}, {&out.Modello, p.Modello}, {&out.Seriale, p.Seriale}, {&out.Firmware, p.Firmware}, {&out.Hardware, p.Hardware}} {
			if *c.a == "" && c.da != "" {
				*c.a, usato = c.da, true
			}
		}
		if len(out.Moduli) == 0 && len(p.Moduli) > 0 {
			out.Moduli, usato = p.Moduli, true
		}
		if usato {
			out.Ora = max(out.Ora, p.Ora)
			if !slices.Contains(da, p.Da) {
				da = append(da, p.Da)
			}
		}
	}
	out.Forse = out.Marca != "" && !slices.ContainsFunc(l, func(p *prodotto) bool { return p.Marca != "" && p.Da != daMAC })
	out.Da = strings.Join(da, " + ")
	return out
}

func (d *dispositivo) virtuale() bool {
	return d.Px != nil && d.Px.Vm != 0 || d.Tipo == "Virtual machines" || strings.HasPrefix(d.Mac, "00:00:5e:00:0")
}

// fonti: tutto ciò che un apparato ha detto di sé, o gli altri di lui.
func (a *analisi) fonti(d *dispositivo) (l []*prodotto) {
	for _, p := range a.S.Prodotti.di(d.Mac) {
		l = append(l, p)
	}
	for _, t := range d.Info.di("modello") {
		p := capisci(t)
		p.Da = daAnn
		l = append(l, p)
	}
	for _, t := range d.Info.di("versione") {
		l = append(l, &prodotto{Da: daAnn, Firmware: versioneDa(t)})
	}
	med := &prodotto{Da: daMed}
	uno := func(k string) string {
		return strings.Join(d.Info.di("med_" + k)[:min(1, len(d.Info.di("med_"+k)))], "")
	}
	med.Hardware, med.Firmware, med.Seriale, med.Marca, med.Modello = uno("hardware"), cmp.Or(uno("software"), uno("firmware")), uno("seriale"), uno("marca"), uno("modello")
	l = append(l, med.pulito())
	if v, ok := a.detto(d.Mac, d.IP); ok {
		l = append(l, v.Med)
	}
	if d.Prod != "" && d.Prod != "local or random MAC" {
		m, _ := staccaMarca(d.Prod)
		l = append(l, &prodotto{Da: daMAC, Marca: cmp.Or(m, d.Prod)})
	}
	return
}

// inventario: una riga per oggetto vero. Più schede dello stesso oggetto contano una volta; le macchine virtuali non sono prodotti.
func (a *analisi) inventario(px []*proxmoxLetto) (righe []voceInventario, casuali int) {
	type gruppo struct {
		d    []*dispositivo
		f    []*prodotto
		nome string
		tipo string
	}
	di := padroniDiSchede(a.S)
	stessoNome(di, &vistaRete{Dispositivi: a.disp})
	gruppi, ordine := map[string]*gruppo{}, []string{}
	g := func(k string) *gruppo {
		if gruppi[k] == nil {
			gruppi[k] = &gruppo{}
			ordine = append(ordine, k)
		}
		return gruppi[k]
	}
	nodo := func(i int, n string) string { return "nodo " + strconv.Itoa(i) + "|" + n }
	chiave := map[string]string{} // apparato → gruppo
	// righe riunite a mano dall'inventario: stanno nel disegno della sessione, come elenchi di apparati
	var dis struct {
		Inv [][]string `json:"inv"`
	}
	_ = json.Unmarshal(a.S.Disegno, &dis)
	mano := map[string]string{}
	for _, u := range dis.Inv {
		if len(u) > 1 && len(u) <= 200 {
			for _, id := range u {
				mano[id] = "mano " + u[0]
			}
		}
	}
	for _, d := range a.disp {
		if d.Mac == "" || d.virtuale() {
			continue
		}
		k := cmp.Or(di[d.Mac], d.Mac)
		if d.Px != nil && d.Px.Nodo != "" {
			k = nodo(d.Px.Px, d.Px.Nodo)
		}
		if m := mano[d.ID]; m != "" {
			k = m
		}
		f := a.fonti(d)
		if d.Prod == "local or random MAC" && di[d.Mac] == "" && riunisci(f).Modello == "" {
			casuali++
			continue
		}
		x := g(k)
		x.d, x.f, chiave[d.ID] = append(x.d, d), append(x.f, f...), k
	}
	for _, k := range a.S.Switch.tutte() {
		x := a.S.Switch.m[k]
		descr := capisci(x.Modello)
		descr.Da, descr.Ora = daDescr, x.Ora
		i := slices.IndexFunc(a.disp, func(d *dispositivo) bool {
			return chiave[d.ID] != "" && (d.Mac == x.Mac || slices.Contains(d.IP, x.IP))
		})
		if i < 0 && slices.ContainsFunc(a.disp, func(d *dispositivo) bool { return d.virtuale() && (d.Mac == x.Mac || slices.Contains(d.IP, x.IP)) }) {
			continue
		}
		y := g("switch solo " + cmp.Or(di[x.Mac], x.IP))
		if i >= 0 {
			y = g(chiave[a.disp[i].ID])
		}
		y.nome, y.tipo = cmp.Or(y.nome, x.Nome, x.IP), cmp.Or(y.tipo, tipoSwitch)
		y.f = append(y.f, x.Prodotto, descr)
	}
	for i, p := range px {
		da := map[bool]string{true: "VMware", false: "Proxmox"}[p.Prodotto == prodVMware]
		for _, n := range p.Nodi {
			if n.Modello+n.Seriale == "" && gruppi[nodo(i, n.Nome)] == nil {
				continue
			}
			q := &prodotto{Da: da, Ora: p.Ora, Modello: n.Modello, Seriale: n.Seriale}
			if n.Bios != "" {
				q.Firmware = "BIOS " + n.Bios
			}
			if q.pulito(); q.Marca == "" { // «Micro-Star B550M»: senza una marca nota non si sa dove finisce il nome
				q.Modello = n.Modello
			}
			y := g(nodo(i, n.Nome))
			y.nome, y.tipo, y.f = cmp.Or(y.nome, n.Nome), "Physical servers", append(y.f, q)
		}
	}
	// lo stesso numero di serie è lo stesso oggetto: il server e la sua scheda di gestione
	perSerie := map[string]string{}
	for _, k := range slices.Clone(ordine) {
		x := gruppi[k]
		s := strings.ToLower(riunisci(x.f).Seriale)
		if s == "" {
			continue
		}
		if h := perSerie[s]; h != "" {
			y := gruppi[h]
			if x.tipo == "Physical servers" && y.tipo != x.tipo { // il server davanti alla sua scheda di gestione
				y.d, y.nome, y.tipo = append(slices.Clone(x.d), y.d...), cmp.Or(x.nome, y.nome), x.tipo
			} else {
				y.d = append(y.d, x.d...)
			}
			y.f = append(y.f, x.f...)
			delete(gruppi, k)
			continue
		}
		perSerie[s] = k
	}
	for _, k := range ordine {
		x := gruppi[k]
		if x == nil {
			continue
		}
		v := voceInventario{Nome: x.nome, Tipo: x.tipo, IP: []string{}, Prodotto: riunisci(x.f)}
		var capo *dispositivo
		for _, d := range x.d {
			v.Tutti = append(v.Tutti, d.ID)
			d.Prodotto = &v.Prodotto
			if capo == nil || capo.Nome == "" && d.Nome != "" || len(capo.IP) == 0 && len(d.IP) > 0 {
				capo = d
			}
			for _, ip := range d.IP {
				if !slices.Contains(v.IP, ip) && len(v.IP) < 12 {
					v.IP = append(v.IP, ip)
				}
			}
		}
		if capo != nil {
			v.ID, v.Mac, v.Nome = capo.ID, capo.Mac, cmp.Or(capo.Nome, v.Nome, capo.chi())
			if v.Tipo != "Physical servers" {
				v.Tipo = capo.Tipo
			}
			if capo.dove(0) != "" {
				v.Dove = capo.dove(0) + ", port " + capo.dove(1)
			}
		}
		switch p := v.Prodotto; {
		case p.Modello == "":
			v.Stato = "ignoto"
		case p.Seriale == "":
			v.Stato = "senza"
		default:
			v.Stato = "completo"
		}
		righe = append(righe, v)
	}
	peso := map[string]int{"completo": 0, "senza": 1, "ignoto": 2}
	tipo := func(t string) int {
		if i := slices.Index([]string{tipoSwitch, "Physical servers", "Server", "NAS", tipoRadio, "Printers", "Phones"}, t); i >= 0 {
			return i
		}
		return 9
	}
	slices.SortStableFunc(righe, func(x, y voceInventario) int {
		return cmp.Or(tipo(x.Tipo)-tipo(y.Tipo), strings.Compare(x.Tipo, y.Tipo), peso[x.Stato]-peso[y.Stato], strings.Compare(strings.ToLower(x.Nome), strings.ToLower(y.Nome)))
	})
	return
}

// --- fuori ---

var titoliProdotti = []string{"Device", "Type", "Manufacturer", "Model", "Serial", "Firmware", "Hardware revision", "IP", "MAC", "Connected to", "How we know", "Read on", "Location", "Asset tag", "Warranty end", "Notes"}

func righeProdotti(l []voceInventario) [][]string {
	r := [][]string{titoliProdotti}
	for _, v := range l {
		p := v.Prodotto
		marca, ora := p.Marca, ""
		if p.Forse {
			marca += " (likely)"
		}
		if p.Ora > 0 {
			ora = quando(p.Ora, "02/01/2006 15:04")
		}
		r = append(r, []string{v.Nome, v.Tipo, marca, p.Modello, p.Seriale, p.Firmware, p.Hardware, strings.Join(v.IP, ", "), v.Mac, v.Dove, p.Da, ora, "", "", "", ""})
		for _, m := range p.Moduli {
			r = append(r, []string{v.Nome + ", " + m.Nome, m.Tipo, m.Marca, m.Modello, m.Seriale, m.Firmware, "", "", "", v.Nome, p.Da, ora, "", "", "", ""})
		}
	}
	return r
}

func (s *sessione) excelProdotti() (map[string]string, error) {
	s.Lock()
	defer s.Unlock()
	s.stato.Lock()
	v := vista(s.stato.S)
	s.stato.Unlock()
	if len(v.Inventario) == 0 {
		return nil, errors.New("there is nothing in the inventory yet")
	}
	b, err := excel([]foglio{{"Inventory", righeProdotti(v.Inventario), []int{26, 20, 18, 26, 22, 20, 14, 26, 19, 26, 26, 17, 18, 14, 14, 30}}})
	if err != nil {
		return nil, err
	}
	if _, err := s.scrivi(); err != nil {
		return nil, err
	}
	f := filepath.Join(s.dir, "inventory "+time.Now().Format("2006-01-02 15.04.05")+".xlsx")
	return map[string]string{"file": f}, os.WriteFile(f, b, 0o600)
}
