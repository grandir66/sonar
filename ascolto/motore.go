package main

// Legge i pacchetti (flusso pcap di tcpdump) e tiene lo stato della rete.
//
// Di serie guarda solo broadcast e multicast; su una porta in copia (mirror) anche il
// traffico diretto, di cui tiene chi parla con chi e su quale servizio. Non trasmette e
// non conserva il contenuto dei pacchetti.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

const (
	massimo   = 20000
	coppieMax = 40000             // (client, server, servizio) tenuti: una scansione non deve finire la memoria
	portaAlta = 32768             // da qui in su sono porte di passaggio
	filtro    = "ether multicast" // comprende il broadcast; vale anche per i pacchetti con VLAN
)

type vistoIP struct {
	Primo  float64 `json:"primo"`
	Via    string  `json:"via"`
	Ultimo float64 `json:"ultimo"`
}

type record struct {
	Primo   float64             `json:"primo"`
	Ultimo  float64             `json:"ultimo"`
	N       int                 `json:"n"`
	IP      *ordinata[*vistoIP] `json:"ip"`
	Info    *ordinata[[]string] `json:"info"`
	Proto   *ordinata[int]      `json:"proto"`
	Diretti []string            `json:"diretti,omitempty"`
	Cercato float64             `json:"cercato,omitempty"` // quando ha risposto a «Cerca apparati»
	Tabella float64             `json:"tabella,omitempty"` // noto solo dalla tabella di uno switch
}

type cercato struct {
	N  int      `json:"n"`
	Da []string `json:"da"`
}

// Nei primi file «cercati» era un numero, senza chi cercava.
func (c *cercato) UnmarshalJSON(d []byte) error {
	c.Da = []string{}
	if json.Unmarshal(d, &c.N) == nil {
		return nil
	}
	type semplice cercato
	return json.Unmarshal(d, (*semplice)(c))
}

type evento struct {
	Ora    float64 `json:"ora"`
	Testo  string  `json:"testo"`
	Chiave *string `json:"chiave"`
}

type alberoSTP struct {
	Radice string `json:"radice"`
	Costo  uint32 `json:"costo"`
	Porta  int    `json:"porta"`
}

type correzione struct {
	Nome string `json:"nome"`
	Tipo string `json:"tipo"`
}

type salto struct {
	N       int    `json:"n"`
	IP      string `json:"ip"`
	Interno bool   `json:"interno"`
}

type coppia struct {
	Primo  float64 `json:"primo"`
	N      int     `json:"n"`
	Byte   int64   `json:"byte"`
	Nuove  int     `json:"nuove"`
	Ultimo float64 `json:"ultimo"`
	App    string  `json:"app,omitempty"`
}

// etichetta: di chi è la rete. Due testi liberi dentro la sessione, nessuna anagrafica.
type etichetta struct {
	Cliente string `json:"cliente,omitempty"`
	Sede    string `json:"sede,omitempty"`
}

func (e etichetta) pulita() etichetta {
	return etichetta{taglia(strings.TrimSpace(e.Cliente), 80), taglia(strings.TrimSpace(e.Sede), 80)}
}

// chiamata: come chiamare la sessione in cartelle, disegni e report.
func (s *dati) chiamata() string {
	if s.etichetta == (etichetta{}) {
		return s.Titolo
	}
	return strings.Trim(s.Cliente+", "+s.Sede, ", ")
}

// dati è ciò che si salva nel file della sessione.
type dati struct {
	etichetta
	Versione   int                          `json:"versione_file"`
	Titolo     string                       `json:"titolo"`
	Inizio     *float64                     `json:"inizio"`
	Fine       *float64                     `json:"fine"`
	Mac        *ordinata[*record]           `json:"mac"`
	Cercati    *ordinata[*cercato]          `json:"cercati"`
	Vlan       *ordinata[int]               `json:"vlan"`
	Eventi     []evento                     `json:"eventi"`
	Vicini     *ordinata[*ordinata[string]] `json:"vicini"`
	Stp        *ordinata[*alberoSTP]        `json:"stp"`
	Correzioni *ordinata[correzione]        `json:"correzioni"`
	// la mappa sistemata a mano (nascosti, posti, host): la scrive e la legge solo la pagina
	Disegno     json.RawMessage                 `json:"disegno,omitempty"`
	Prodotti    *ordinata[map[string]*prodotto] `json:"prodotti,omitempty"` // MAC → da dove viene → etichetta
	NomiReti    *ordinata[string]               `json:"nomi_reti"`
	Percorso    []salto                         `json:"percorso"`
	Illeggibili int                             `json:"illeggibili"`
	Pacchetti   int                             `json:"pacchetti"`
	Coppie      *ordinata[*coppia]              `json:"coppie"`
	CoppiePerse int                             `json:"coppie_perse"`
	Persi       int                             `json:"persi"`
	Tutto       bool                            `json:"tutto"`
	Gateway     []string                        `json:"gateway_locale,omitempty"`
	Mio         string                          `json:"questo_computer,omitempty"` // indirizzo fisico di chi ascolta
	Porte       *ordinata[*esitoPorte]          `json:"porte,omitempty"`           // VLAN|IP → porte aperte
	AFondo      *ordinata[*esitoAFondo]         `json:"a_fondo,omitempty"`         // VLAN|IP → Deep scan
	Proxmox     *ordinata[*proxmoxLetto]        `json:"proxmox,omitempty"`         // primo nodo|nome → ultima lettura
	Dominio     *ordinata[*dominioLetto]        `json:"dominio,omitempty"`         // nome del dominio → ultima lettura
	Controlli   []controllo                     `json:"controlli,omitempty"`
	Agenti      []esitoAgente                   `json:"agenti,omitempty"` // installazioni fatte sui computer
	Switch      *ordinata[*switchLetto]         `json:"switch,omitempty"`
}

// esitoAgente: che cosa è successo su un computer quando gli si sono installati gli agenti.
type esitoAgente struct {
	Ora      float64 `json:"ora"`
	Id       string  `json:"id"`
	Nome     string  `json:"nome"`
	Ip       string  `json:"ip"`
	Sistema  string  `json:"sistema,omitempty"`
	Via      string  `json:"via,omitempty"`
	Wazuh    string  `json:"wazuh,omitempty"`
	Eset     string  `json:"eset,omitempty"`
	Sysmon   string  `json:"sysmon,omitempty"`
	Errore   string  `json:"errore,omitempty"`
	Impronta string  `json:"impronta,omitempty"` // di ssh: chi ha risposto
}

// completa mette al loro posto le parti che un file vecchio non ha.
func (s *dati) completa() {
	s.Versione = 1
	metti(&s.Mac)
	metti(&s.Cercati)
	metti(&s.Vlan)
	metti(&s.Vicini)
	metti(&s.Stp)
	metti(&s.Correzioni)
	metti(&s.Prodotti)
	metti(&s.NomiReti)
	metti(&s.Coppie)
	metti(&s.Porte)
	metti(&s.AFondo)
	metti(&s.Proxmox)
	metti(&s.Dominio)
	metti(&s.Switch)
	if s.Eventi == nil {
		s.Eventi = []evento{}
	}
	if s.Percorso == nil {
		s.Percorso = []salto{}
	}
}

func metti[V any](o **ordinata[V]) {
	if *o == nil {
		*o = nuova[V]()
	}
}

type stato struct {
	sync.Mutex
	mio   string // il MAC di questo computer, e quanti controlli attivi ha in corso
	zitto int
	ora   float64
	S     *dati
	mac   map[[6]byte]string
}

func nuovoStato(titolo string) *stato {
	s := &stato{S: &dati{Titolo: titolo}, mac: map[[6]byte]string{}}
	s.S.completa()
	return s
}

func caricaStato(b []byte) (*stato, error) {
	s := nuovoStato("")
	if err := json.Unmarshal(b, s.S); err != nil {
		return nil, err
	}
	if s.S.Mac == nil {
		return nil, errors.New("this is not a saved session")
	}
	var prova struct{ Mac json.RawMessage }
	if json.Unmarshal(b, &prova) != nil || prova.Mac == nil {
		return nil, errors.New("this is not a saved session")
	}
	s.S.completa()
	tot := 0
	for _, k := range s.S.Mac.chiavi {
		r := s.S.Mac.m[k]
		if r == nil {
			return nil, errors.New("device without data")
		}
		metti(&r.IP)
		metti(&r.Info)
		metti(&r.Proto)
		if r.Ultimo == 0 {
			r.Ultimo = r.Primo
		}
		s.ora = max(s.ora, r.Ultimo)
		tot += r.N
	}
	for _, k := range s.S.Switch.chiavi {
		x := s.S.Switch.m[k]
		if x == nil {
			return nil, errors.New("switch without data")
		}
		slices.SortFunc(x.Porte, func(a, b portaSwitch) int { return a.I - b.I })
	}
	s.S.traduci()
	if f := s.S.Fine; f != nil && *f != 0 {
		s.ora = *f
	}
	f := s.ora
	s.S.Fine = &f
	if s.S.Pacchetti == 0 {
		s.S.Pacchetti = tot
	}
	s.riordinaReti(true)
	return s, nil
}

func (s *stato) json() ([]byte, error) {
	s.Lock()
	defer s.Unlock()
	return json.Marshal(s.S)
}

// --- byte ---

// fetta taglia senza lamentarsi se i byte non bastano.
func fetta(d []byte, a, b int) []byte {
	a, b = min(a, len(d)), min(b, len(d))
	if a >= b {
		return nil
	}
	return d[a:b]
}

func u16(d []byte, i int) int { return int(binary.BigEndian.Uint16(d[i : i+2 : len(d)])) }

func testoMac(b []byte) string {
	p := make([]byte, 0, 18)
	for i, x := range b {
		if i > 0 {
			p = append(p, ':')
		}
		p = hex.AppendEncode(p, []byte{x})
	}
	return string(p)
}

// ip4 va in panico se i byte non sono quattro: il pacchetto si conta fra gli illeggibili.
func ip4(b []byte) string {
	_ = b[3]
	p := make([]byte, 0, 15)
	for i := range 4 {
		if i > 0 {
			p = append(p, '.')
		}
		p = strconv.AppendUint(p, uint64(b[i]), 10)
	}
	return string(p)
}

func pulisci(b []byte) string {
	var t []rune
	for len(b) > 0 {
		r, n := utf8.DecodeRune(b)
		b = b[n:]
		if !(r == utf8.RuneError && n == 1) && unicode.IsPrint(r) {
			t = append(t, r)
		}
	}
	return taglia(strings.TrimSpace(string(t)), 80)
}

func taglia(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func nomeDNS(d []byte, o int) (string, int) {
	var parti []string
	fine := -1
	for range 40 {
		n := int(d[o])
		if n == 0 {
			o++
			break
		}
		if n&0xc0 != 0 {
			if fine < 0 {
				fine = o + 2
			}
			o = (n&63)<<8 | int(d[o+1])
			continue
		}
		parti = append(parti, pulisci(fetta(d, o+1, o+1+n)))
		o += n + 1
	}
	if fine < 0 {
		fine = o
	}
	return strings.Join(parti, "."), fine
}

func nomeNetbios(e []byte) string {
	n := make([]byte, 16)
	_ = e[31]
	for i := range n {
		n[i] = ((e[2*i]-65)&15)<<4 | (e[2*i+1]-65)&15
	}
	return pulisci(n[:15])
}

// --- registrazione ---

func (s *stato) evento(testo, chiave string) {
	e := evento{Ora: s.ora, Testo: testo}
	if chiave != "" {
		e.Chiave = &chiave
	}
	s.S.Eventi = append(s.S.Eventi, e)
	if n := len(s.S.Eventi); n > 400 {
		s.S.Eventi = slices.Delete(s.S.Eventi, 0, n-400)
	}
}

func (s *stato) rec(v int, m string) (r *record, nuovo bool) {
	k := strconv.Itoa(v) + "|" + m
	if r, ok := s.S.Mac.prendi(k); ok {
		return r, false
	}
	// uno switch ne parlava senza dire la VLAN: eccola
	if q := strconv.Itoa(vlanIgnota) + "|" + m; v != vlanIgnota {
		if r, ok := s.S.Mac.prendi(q); ok && r.IP.n() == 0 {
			s.sposta(q, k)
			return r, true
		}
	}
	r = &record{Primo: s.ora, Ultimo: s.ora, IP: nuova[*vistoIP](), Info: nuova[[]string](), Proto: nuova[int]()}
	if s.S.Mac.n() >= massimo { // non si tiene, quindi non è una novità: altrimenti lo sarebbe a ogni pacchetto
		return r, false
	}
	s.S.Mac.metti(k, r)
	return r, true
}

func (s *stato) addIP(r *record, b []byte, via string) {
	ip := ip4(b)
	if b[0] == 0 || b[0] == 127 || b[0] >= 224 {
		return
	}
	e, ok := r.IP.prendi(ip)
	if !ok {
		if r.IP.n() >= 64 {
			return
		}
		e = &vistoIP{Primo: s.ora, Via: via}
		r.IP.metti(ip, e)
	}
	e.Ultimo = s.ora
	if via == "arp" {
		e.Via = "arp"
	}
}

func (s *stato) info(r *record, k, val string) {
	if val == "" {
		return
	}
	l := r.Info.di(k)
	if slices.Contains(l, val) || len(l) >= 12 {
		return
	}
	r.Info.metti(k, append(l, val))
	if k == "ruolo" {
		s.evento("Identified: "+val, "")
	} else if k == "nome" && len(l) == 0 {
		s.evento("Name found: "+val, "")
	}
}

func (r *record) proto(p string) {
	if n, ok := r.Proto.prendi(p); ok || r.Proto.n() < 60 {
		r.Proto.metti(p, n+1)
	}
}

// --- protocolli ---

func (s *stato) mdns(r *record, d []byte) {
	q, altri := u16(d, 4), u16(d, 6)+u16(d, 8)+u16(d, 10)
	o := 12
	if d[2]&0x80 == 0 {
		return
	}
	for range min(q, 60) {
		_, o = nomeDNS(d, o)
		o += 4
	}
	for range min(altri, 60) {
		var n string
		n, o = nomeDNS(d, o)
		ty, ln := u16(d, o), u16(d, o+8)
		o += 10
		if (ty == 1 || ty == 28) && strings.HasSuffix(n, ".local") {
			s.info(r, "nome", n)
		} else if ty == 12 && strings.HasSuffix(n, ".local") && !strings.HasPrefix(n, "_services") {
			x, _ := nomeDNS(d, o)
			s.info(r, "servizio", x)
		}
		o += ln
	}
}

func (s *stato) dhcp(r *record, d []byte) {
	t := map[byte][]byte{}
	for o := 240; o < len(d) && d[o] != 255; {
		if d[o] == 0 {
			o++
			continue
		}
		n := int(d[o+1])
		t[d[o]] = fetta(d, o+2, o+2+n)
		o += 2 + n
	}
	ty := byte(0)
	if x, ok := t[53]; ok {
		ty = x[0]
	}
	switch ty {
	case 1, 3, 8:
		s.info(r, "nome", pulisci(t[12]))
		s.info(r, "dhcp_tipo", pulisci(t[60]))
	case 2, 5:
		s.info(r, "ruolo", "DHCP server")
		for _, x := range []struct {
			k byte
			l string
		}{{3, "dhcp_gateway"}, {6, "dhcp_dns"}} {
			for v := t[x.k]; len(v) >= 4; v = v[4:] {
				s.info(r, x.l, ip4(v[:4]))
			}
		}
		s.info(r, "dhcp_dominio", pulisci(t[15]))
		if x, ok := t[1]; ok {
			if len(x) != 4 {
				panic(errCorto)
			}
			s.info(r, "dhcp_maschera", ip4(x))
		}
	}
}

var (
	errCorto  = errors.New("indirizzo corto")
	reServer  = regexp.MustCompile(`(?im)^server: *(.+?)\r`)
	campiMNDP = map[int]string{5: "nome", 7: "versione", 8: "modello", 16: "interfaccia"}
	campiCDP  = map[int]string{1: "nome", 3: "porta", 5: "versione", 6: "modello"}
	campiMed  = map[byte]string{5: "med_hardware", 6: "med_firmware", 7: "med_software", 8: "med_seriale", 9: "med_marca", 10: "med_modello"}
	nomiUDP   = map[int]string{10001: "Ubiquiti", 5355: "LLMNR", 3702: "WS-Discovery"}
	nomiIP    = map[byte]string{2: "IGMP", 89: "OSPF", 112: "VRRP", 103: "PIM", 1: "ICMP"}
)

func (s *stato) udp(r *record, dp int, d []byte) {
	switch dp {
	case 67, 68:
		r.proto("DHCP")
		s.dhcp(r, d)
	case 5353:
		r.proto("mDNS")
		s.mdns(r, d)
	case 137:
		r.proto("NetBIOS")
		switch d[2] >> 3 & 15 {
		case 5, 6, 8, 9:
			s.info(r, "nome", nomeNetbios(fetta(d, 13, 45)))
		}
	case 138:
		r.proto("NetBIOS")
		if len(d) > 48 {
			s.info(r, "nome", nomeNetbios(d[15:47]))
		}
	case 1900:
		r.proto("SSDP")
		if m := reServer.FindSubmatch(d); m != nil {
			s.info(r, "ssdp", pulisci(m[1]))
		}
	case 5678:
		r.proto("MNDP")
		for o := 4; o+4 <= len(d); {
			ty, ln := u16(d, o), u16(d, o+2)
			if l, ok := campiMNDP[ty]; ok {
				s.info(r, l, pulisci(fetta(d, o+4, o+4+ln)))
			}
			o += 4 + ln
		}
	case 1985:
		r.proto("HSRP")
		s.info(r, "ruolo", "router (HSRP)")
		if len(d) >= 20 {
			s.info(r, "ip_virtuale", ip4(d[16:20]))
		}
	default:
		if n, ok := nomiUDP[dp]; ok {
			r.proto(n)
		} else {
			r.proto("udp/" + strconv.Itoa(dp))
		}
	}
}

// vicino: LLDP e CDP non attraversano gli switch, chi li manda è all'altro capo del nostro cavo.
func (s *stato) vicino(r *record, v int, m string, x *ordinata[string]) {
	for _, k := range slices.Clone(x.chiavi) {
		if x.m[k] == "" {
			delete(x.m, k)
			x.chiavi = slices.DeleteFunc(x.chiavi, func(q string) bool { return q == k })
		}
	}
	for _, k := range x.chiavi {
		s.info(r, k, x.m[k])
	}
	k := strconv.Itoa(v) + "|" + m
	gia, ok := s.S.Vicini.prendi(k)
	if !ok {
		if s.S.Vicini.n() >= 50 {
			return
		}
		chi := x.di("nome")
		if chi == "" {
			chi = m
		}
		s.evento("Connected to: "+chi, k)
		gia = nuova[string]()
		s.S.Vicini.metti(k, gia)
	}
	for _, q := range x.chiavi {
		gia.metti(q, x.m[q])
	}
}

func (s *stato) lldp(r *record, v int, m string, d []byte) {
	x := nuova[string]()
	for o := 0; o+2 <= len(d); {
		h := u16(d, o)
		ty, ln := h>>9, h&511
		c := fetta(d, o+2, o+2+ln)
		o += 2 + ln
		if ty == 0 {
			break
		}
		switch {
		case ty == 2 && len(c) > 0:
			if c[0] == 3 {
				x.metti("porta", testoMac(c[1:]))
			} else {
				x.metti("porta", pulisci(c[1:]))
			}
		case ty == 4:
			x.metti("porta_descr", pulisci(c))
		case ty == 5:
			x.metti("nome", pulisci(c))
		case ty == 6:
			x.metti("modello", pulisci(c))
		case ty == 8 && len(c) >= 6 && c[0] == 5:
			x.metti("gestione", ip4(c[2:6]))
		case ty == 127 && len(c) > 4 && string(c[:3]) == "\x00\x12\xbb": // LLDP-MED: l'etichetta
			if k := campiMed[c[3]]; k != "" {
				x.metti(k, pulisci(c[4:]))
			}
		}
	}
	s.vicino(r, v, m, x)
}

func (s *stato) cdp(r *record, v int, m string, d []byte) {
	x := nuova[string]()
	for o := 4; o+4 <= len(d); {
		ty, ln := u16(d, o), u16(d, o+2)
		if ln < 4 {
			break
		}
		if l, ok := campiCDP[ty]; ok {
			x.metti(l, pulisci(fetta(d, o+4, o+ln)))
		}
		o += ln
	}
	s.vicino(r, v, m, x)
}

// stp dice chi è lo switch radice e quale switch ci parla.
func (s *stato) stp(v int, d []byte) {
	if string(fetta(d, 0, 3)) != "\x42\x42\x03" || len(d) < 30 || (d[6] != 0 && d[6] != 2) {
		return
	}
	k := strconv.Itoa(v) + "|" + testoMac(d[22:28])
	if s.S.Stp.ha(k) || s.S.Stp.n() < 100 {
		s.S.Stp.metti(k, &alberoSTP{testoMac(d[10:16]), binary.BigEndian.Uint32(d[16:20]), u16(d, 28) & 0xfff})
	}
}

// --- un pacchetto ---

// pacchetto smista multicast e traffico diretto. Un pacchetto tronco o storto si conta e basta.
func (s *stato) pacchetto(p []byte, ora float64, lung int) {
	s.Lock()
	defer s.Unlock()
	s.ora = max(ora, s.ora)
	if s.S.Inizio == nil {
		s.S.Inizio = &ora
	}
	f := s.ora
	s.S.Fine = &f
	s.S.Pacchetti++
	defer func() {
		if recover() != nil {
			s.S.Illeggibili++
		}
	}()
	if s.zitto > 0 && u16(p, 12) == 0x8100 && (s.nomeMac(p[6:12]) == s.mio || s.nomeMac(p[:6]) == s.mio) {
		return // i nostri controlli nelle VLAN: là questo computer non c'è
	}
	if p[0]&1 != 0 {
		s.annuncio(p)
	} else {
		s.diretto(p, lung)
	}
}

// arrivo registra chi manda; l'ordine degli avvisi (VLAN, poi apparato) è quello che si legge a schermo.
func (s *stato) arrivo(v int, m string) *record {
	r, nuovo := s.rec(v, m)
	r.N++
	r.Ultimo = s.ora
	q := strconv.Itoa(v)
	n, gia := s.S.Vlan.prendi(q)
	if !gia && v != 0 {
		s.evento("New VLAN: "+q, "")
	}
	s.S.Vlan.metti(q, n+1)
	if nuovo {
		s.evento("New device", q+"|"+m)
	}
	return r
}

func (s *stato) nomeMac(b []byte) string {
	k := [6]byte(b)
	m, ok := s.mac[k]
	if !ok {
		if len(s.mac) > massimo {
			clear(s.mac)
		}
		m = testoMac(b)
		s.mac[k] = m
	}
	return m
}

func (s *stato) annuncio(p []byte) {
	dst, src, et := p[:6], p[6:12], u16(p, 12)
	o, v := 14, 0
	if et == 0x8100 {
		v, et, o = u16(p, 14)&4095, u16(p, 16), 18
	}
	if et == 0x8100 || et == 0x88a8 {
		return
	}
	m := s.nomeMac(src)
	r := s.arrivo(v, m)
	d := p[min(o, len(p)):]
	switch {
	case et == 0x0806:
		r.proto("ARP")
		if len(d) < 28 || d[2] != 8 || d[3] != 0 {
			return
		}
		a := r
		if string(d[8:14]) != string(src) {
			a, _ = s.rec(v, s.nomeMac(d[8:14]))
		}
		a.Ultimo = s.ora
		s.addIP(a, d[14:18], "arp")
		if s.zitto > 0 && m == s.mio { // le domande le stiamo facendo noi: non dicono chi parla con chi
			return
		}
		if d[7] == 1 && string(d[14:18]) != string(d[24:28]) {
			k := strconv.Itoa(v) + "|" + ip4(d[24:28])
			c, ok := s.S.Cercati.prendi(k)
			if !ok {
				if s.S.Cercati.n() >= massimo {
					return
				}
				c = &cercato{Da: []string{}}
				s.S.Cercati.metti(k, c)
			}
			c.N++
			if len(c.Da) < 200 && !slices.Contains(c.Da, m) {
				c.Da = append(c.Da, m)
			}
		}
	case et == 0x0800:
		h := int(d[0]&15) * 4
		s.addIP(r, d[12:16], "ip")
		if d[9] == 17 && u16(d, 6)&0x1fff == 0 {
			s.udp(r, u16(d, h+2), fetta(d, h+8, len(d)))
			return
		}
		if n, ok := nomiIP[d[9]]; ok {
			r.proto(n)
		} else {
			r.proto("ip/" + strconv.Itoa(int(d[9])))
		}
		if d[9] == 89 {
			s.info(r, "ruolo", "router (OSPF)")
		}
		if d[9] == 112 && (d[h]>>4 == 2 || d[h]>>4 == 3) {
			s.info(r, "ruolo", "router (VRRP)")
			for i := range min(int(d[h+3]), 8) {
				s.info(r, "ip_virtuale", ip4(d[h+8+i*4:h+12+i*4:len(d)]))
			}
		}
	case et == 0x86dd:
		r.proto("IPv6")
		if d[6] == 17 {
			s.udp(r, u16(d, 42), fetta(d, 48, len(d)))
		} else if d[6] == 58 && d[40] == 134 {
			s.info(r, "ruolo", "router (IPv6)")
		}
	case et == 0x88cc:
		r.proto("LLDP")
		s.lldp(r, v, m, d)
	case et < 1501:
		switch {
		case string(dst) == "\x01\x00\x0c\xcc\xcc\xcc" && string(fetta(d, 6, 8)) == "\x20\x00":
			r.proto("CDP")
			s.cdp(r, v, m, d[8:])
		case string(dst[:3]) == "\x01\x80\xc2":
			r.proto("STP")
			s.stp(v, d)
		case string(dst) == "\x01\x00\x0c\xcc\xcc\xcd":
			r.proto("STP")
		default:
			r.proto("LLC")
		}
	default:
		r.proto(fmt.Sprintf("eth/%04x", et))
	}
}

// diretto: traffico fra due apparati, visibile solo da una porta in copia o da una cattura.
func (s *stato) diretto(p []byte, lung int) {
	et, o, v := u16(p, 12), 14, 0
	if et == 0x8100 {
		v, et, o = u16(p, 14)&4095, u16(p, 16), 18
	}
	if et == 0x0806 {
		s.annuncio(p)
		return
	}
	r := s.arrivo(v, s.nomeMac(p[6:12]))
	s.S.Tutto = true
	if et != 0x0800 {
		if et == 0x86dd {
			r.proto("IPv6")
		} else {
			r.proto(fmt.Sprintf("eth/%04x", et))
		}
		return
	}
	_ = p[o+19]
	a, z, pr := ip4(p[o+12:o+16]), ip4(p[o+16:o+20]), p[o+9]
	// l'IP di chi manda: un router ne mostra tanti, e allora non è suo
	if len(r.Diretti) < 8 && !slices.Contains(r.Diretti, a) {
		r.Diretti = append(r.Diretti, a)
	}
	if u16(p, o+6)&0x1fff != 0 { // pezzi successivi: senza porte
		return
	}
	h, porta, nuove, avanti, app, serv := o+int(p[o]&15)*4, 0, 0, true, "", ""
	if pr == 6 || pr == 17 {
		sp, dp := u16(p, h), u16(p, h+2)
		c, note, nome := h+8, porteUDP, "udp/"
		if pr == 6 {
			note, nome = porteTCP, "tcp/"
			fl := p[h+13]
			c = h + int(p[h+12]>>4)*4
			if fl&0x12 == 0x02 { // SYN: chi lo riceve è il server
				nuove, porta = 1, dp
			} else if fl&0x12 == 0x12 {
				porta, avanti = sp, false
			}
		}
		if porta == 0 {
			// una porta nota vince, anche alta (BACnet 47808, EtherNet/IP 44818); altrimenti la più bassa
			_, ns := note[sp]
			_, nd := note[dp]
			switch {
			case nd && !ns:
				porta = dp
			case ns && !nd:
				porta = sp
			default:
				porta = min(sp, dp)
			}
			avanti = dp == porta
		}
		if len(p) > c {
			app = firma(pr, fetta(p, c, c+12))
		}
		if _, nota := note[porta]; porta >= portaAlta && !nota {
			porta = 0
		}
		serv = nome + strconv.Itoa(porta)
	} else {
		serv = "ip/" + strconv.Itoa(int(pr))
	}
	cl, se := a, z
	if !avanti {
		cl, se = z, a
	}
	if porta == 0 && cl > se { // senza un servizio i due lati sono pari
		cl, se = se, cl
	}
	k := strconv.Itoa(v) + "|" + cl + "|" + se + "|" + serv
	x, ok := s.S.Coppie.prendi(k)
	if !ok {
		if s.S.Coppie.n() >= coppieMax {
			s.S.CoppiePerse++
			return
		}
		x = &coppia{Primo: s.ora}
		s.S.Coppie.metti(k, x)
	}
	x.Ultimo = s.ora
	x.N++
	x.Byte += int64(lung)
	x.Nuove += nuove
	if x.App == "" {
		x.App = app
	}
}

// leggiPcap consuma un flusso pcap finché c'è e finché continua() è vero.
func leggiPcap(f io.Reader, s *stato, continua func() bool) (int, error) {
	b := bufio.NewReaderSize(f, 1<<16)
	var g [24]byte
	if _, err := io.ReadFull(b, g[:]); err != nil {
		return 0, errors.New("the capture did not start")
	}
	var e binary.ByteOrder
	switch string(g[:4]) {
	case "\xd4\xc3\xb2\xa1", "\x4d\x3c\xb2\xa1":
		e = binary.LittleEndian
	case "\xa1\xb2\xc3\xd4", "\xa1\xb2\x3c\x4d":
		e = binary.BigEndian
	default:
		return 0, errors.New("unknown capture format")
	}
	if e.Uint32(g[20:])&0xffff != 1 {
		return 0, errors.New("this interface is not Ethernet: pick another one")
	}
	n := 0
	var tutto []byte
	for continua() {
		var h [16]byte
		if _, err := io.ReadFull(b, h[:]); err != nil {
			break
		}
		lung := int(e.Uint32(h[8:]))
		if lung > 262144 {
			return n, errors.New("damaged capture")
		}
		tutto = slices.Grow(tutto[:0], lung)
		p := tutto[:lung:lung] // il terzo limite: leggere oltre il pacchetto è un errore, non i byte di prima
		if _, err := io.ReadFull(b, p); err != nil {
			break
		}
		if lung >= 14 {
			s.pacchetto(p, float64(e.Uint32(h[:])), int(e.Uint32(h[12:])))
		}
		n++
	}
	return n, nil
}
