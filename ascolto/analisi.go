package main

// Dallo stato grezzo a quello che si disegna: tipi, reti, router, anomalie.
//
// Tutto ciò che qui è un'ipotesi (tipo, uso della rete) esce marcato come tale.

import (
	"bufio"
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

const (
	tipoIgnoto  = "Unknown"
	correttoDaT = "corrected by you"
	tipoRadio   = "Access points and radios"
	tipoSwitch  = "Switches and routers"
)

//go:embed produttori.txt
var produttoriIEEE string

// elencoProduttori: l'elenco IEEE, e sopra quello di nmap se c'è, più preciso.
var elencoProduttori = sync.OnceValue(func() map[string]string {
	d := make(map[string]string, 60000)
	leggi := func(s *bufio.Scanner) {
		for s.Scan() {
			if k, v, ok := strings.Cut(s.Text(), " "); ok && k[:min(1, len(k))] != "#" {
				d[strings.ToLower(k)] = strings.TrimSpace(v)
			}
		}
	}
	leggi(bufio.NewScanner(strings.NewReader(produttoriIEEE)))
	for _, n := range []string{"/opt/homebrew/share/nmap/nmap-mac-prefixes", "/usr/local/share/nmap/nmap-mac-prefixes", "/usr/share/nmap/nmap-mac-prefixes"} {
		if f, err := os.Open(n); err == nil {
			leggi(bufio.NewScanner(f))
			f.Close()
		}
	}
	return d
})

func produttore(m string) string {
	x, d := strings.ReplaceAll(m, ":", ""), elencoProduttori()
	for _, n := range []int{9, 7, 6} {
		if v, ok := d[x[:n]]; ok && !(n == 6 && strings.Contains(strings.ToLower(v), "ieee regis")) {
			return v
		}
	}
	for _, q := range [][2]string{{"0050c2", "Small vendor (IEEE block)"}, {"bc2411", "Proxmox"}, {"525400", "QEMU"}, {"00005e0001", "VRRP virtual address"}} {
		if strings.HasPrefix(x, q[0]) {
			return q[1]
		}
	}
	if n, _ := strconv.ParseUint(x[1:2], 16, 8); n&2 != 0 {
		return "local or random MAC"
	}
	return "unknown"
}

var (
	cacheTipo  sync.Map // produttore → tipo: la mappa si ridisegna ogni secondo
	reStampa   = regexp.MustCompile(`_ipp|_printer|_pdl-datastream`)
	reVideo    = regexp.MustCompile(`_airplay|_googlecast|MediaRenderer`)
	reMarcheTV = regexp.MustCompile(`Samsung|LG Elec|Sony|TCL|Hisense`)
)

func tipoDaProduttore(prod string) string {
	if t, ok := cacheTipo.Load(prod); ok {
		return t.(string)
	}
	t := ""
	for _, r := range regoleTipo {
		if r.re.MatchString(prod) {
			t = r.nome
			break
		}
	}
	cacheTipo.Store(prod, t)
	return t
}

var radio = sync.OnceValue(func() *regexp.Regexp {
	return regoleTipo[slices.IndexFunc(regoleTipo, func(r regolaTipo) bool { return r.nome == tipoRadio })].re
})

// tipoDi: il tipo e da cosa lo si deduce.
func tipoDi(m string, r *record, prod string) (string, string) {
	ser := strings.Join(slices.Concat(r.Info.di("servizio"), r.Info.di("ssdp")), " ")
	// chi cerca i MikroTik (WinBox su un PC) usa lo stesso protocollo senza annunciare niente di sé
	mndp := r.Proto.ha("MNDP") && (r.Info.ha("interfaccia") || r.Info.ha("versione")) || r.Info.ha("ponte")
	switch {
	case mndp && radio().MatchString(prod):
		return tipoRadio, "network card vendor"
	case mndp, strings.HasPrefix(m, "00:00:5e:00:01"),
		slices.ContainsFunc(r.Info.di("ruolo"), func(x string) bool { return strings.HasPrefix(x, "router") }):
		return tipoSwitch, "announces itself as a network device"
	case reStampa.MatchString(ser):
		return "Printers", "announces a printing service"
	case reVideo.MatchString(ser) && reMarcheTV.MatchString(prod):
		return "TVs", "announces a video service"
	}
	t, detto := tipoDaProduttore(prod), tipoDaTesto(r)
	if detto != "" && (t == "" || t == "PCs and laptops" || detto == "Printers") { // la marca della scheda dice poco, il prodotto di più
		return detto, "what the device says about itself"
	}
	if t != "" {
		return t, "network card vendor"
	}
	if r.Proto.ha("STP") {
		return tipoSwitch, "takes part in spanning tree"
	}
	return tipoIgnoto, "not enough evidence"
}

// --- indirizzi ---

var retiPrivate = func() (l []netip.Prefix) {
	for _, x := range strings.Fields("0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4") {
		l = append(l, netip.MustParsePrefix(x))
	}
	return
}()

func privato(ip string) bool {
	a := netip.MustParseAddr(ip)
	return slices.ContainsFunc(retiPrivate, func(p netip.Prefix) bool { return p.Contains(a) })
}

var reteOperatore = netip.MustParsePrefix("100.64.0.0/10")

func interno(ip string) bool { return privato(ip) || reteOperatore.Contains(netip.MustParseAddr(ip)) }

func numeroIP(ip string) uint32 {
	b := netip.MustParseAddr(ip).As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func confrontaIP(a, b string) int { return cmp.Compare(numeroIP(a), numeroIP(b)) }

// primoOUltimo: .1 e .254 (o i loro equivalenti) sono i posti dove di solito sta il gateway.
func primoOUltimo(n netip.Prefix, ip string) bool {
	base := numeroIP(n.Addr().String())
	fine := base | uint32(1<<(32-n.Bits())-1)
	x := numeroIP(ip)
	return x == base+1 || x == fine-1
}

func locale(ip string) bool { return strings.HasPrefix(ip, "169.254.") }

// ipDi: gli indirizzi dell'apparato, il più affidabile per primo (ARP, non 169.254).
func ipDi(r *record) []string {
	l := append([]string{}, r.IP.tutte()...)
	peso := func(q string) int {
		n := 0
		if locale(q) {
			n += 2
		}
		if r.IP.m[q].Via != "arp" {
			n++
		}
		return n
	}
	slices.SortStableFunc(l, func(a, b string) int { return cmp.Or(cmp.Compare(peso(a), peso(b)), confrontaIP(a, b)) })
	return l
}

func divisa(k string) (string, string) { v, m, _ := strings.Cut(k, "|"); return v, m }

func intero(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		panic(err)
	}
	return n
}

// --- ciò che va alla pagina ---

type offerta struct {
	Nome    string `json:"nome"`
	Porta   string `json:"porta"`
	Clienti int    `json:"clienti"`
	Fuori   int    `json:"fuori"`
}

type dispositivo struct {
	ID       string              `json:"id"`
	Vlan     int                 `json:"vlan"`
	Mac      string              `json:"mac"`
	IP       []string            `json:"ip"`
	Nome     string              `json:"nome"`
	NomeMio  bool                `json:"nome_mio"`
	Tipo     string              `json:"tipo"`
	TipoDa   string              `json:"tipo_da"`
	Prod     string              `json:"prod"`
	Ruoli    []string            `json:"ruoli"`
	Rete     *string             `json:"rete"`
	Primo    float64             `json:"primo"`
	Ultimo   float64             `json:"ultimo"`
	N        int                 `json:"n"`
	Info     *ordinata[[]string] `json:"info"`
	Proto    []string            `json:"proto"`
	Annuncia []string            `json:"annuncia"`
	Offre    []offerta           `json:"offre,omitempty"`
	Cercato  float64             `json:"cercato,omitempty"`
	Porte    *esitoPorte         `json:"porte,omitempty"`
	AFondo   *esitoAFondo        `json:"a_fondo,omitempty"`
	Px       *postoPx            `json:"px,omitempty"`
	Ad       *postoAD            `json:"ad,omitempty"`
	Tabella  float64             `json:"tabella,omitempty"`
	Attacco  *attacco            `json:"attacco,omitempty"`
	Prodotto *prodotto           `json:"prodotto,omitempty"`
	Sunto    *sunto              `json:"sunto,omitempty"`
	// mai sentito in rete: chi lo dichiara (VMware, Proxmox, Active Directory) e in che stato
	Dichiarato string `json:"dichiarato,omitempty"`
	Nota       string `json:"nota,omitempty"`
}

// chi: come chiamarlo in una frase.
func (d *dispositivo) chi() string {
	if d.Nome != "" {
		return d.Nome
	}
	if len(d.IP) > 0 {
		return d.IP[0]
	}
	return d.Mac
}

type gateway struct {
	IP  string   `json:"ip"`
	Da  string   `json:"da"`
	Mac []string `json:"mac"`
}

type rete struct {
	ID      string         `json:"id"`
	Vlan    int            `json:"vlan"`
	Cidr    string         `json:"cidr"`
	N       int            `json:"n"`
	Gateway []gateway      `json:"gateway"`
	Tipi    *ordinata[int] `json:"tipi"`
	Nome    string         `json:"nome"`
	Ipotesi string         `json:"ipotesi"`
	Vera    bool           `json:"vera"`              // la maschera l'ha detta un DHCP o un router: altrimenti si suppone /24
	Doppi   []string       `json:"doppi,omitempty"`   // indirizzi usati da più apparati
	Cercati map[string]int `json:"cercati,omitempty"` // cercati e mai sentiti → da quanti
	prefix  netip.Prefix
}

type router struct {
	ID    string   `json:"id"`
	Mac   string   `json:"mac"`
	Nome  string   `json:"nome"`
	Prod  string   `json:"prod"`
	IP    []string `json:"ip"`
	Reti  []string `json:"reti"`
	Ruoli []string `json:"ruoli"`
}

type legame struct {
	A     string         `json:"a"`
	B     string         `json:"b"`
	N     int            `json:"n"`
	Byte  int64          `json:"byte"`
	Proto *ordinata[int] `json:"proto"`
	Cerca bool           `json:"cerca,omitempty"`
}

type servizio struct {
	Server  string `json:"server"`
	Nome    string `json:"nome"`
	Porta   string `json:"porta"`
	Clienti int    `json:"clienti"`
	Fuori   int    `json:"fuori"`
	Byte    int64  `json:"byte"`
	Nuove   int    `json:"nuove"`
	chi     map[string]bool
}

type protoVisto struct {
	Nome     string `json:"nome"`
	Famiglia string `json:"famiglia"`
	Cosa     string `json:"cosa"`
	Chiaro   bool   `json:"chiaro"`
	N        int    `json:"n"`
	Vlan     []int  `json:"vlan"`
}

type avviso struct {
	Testo  string   `json:"testo"`
	Grave  bool     `json:"grave"`
	Chiave *string  `json:"chiave"`
	Chiavi []string `json:"chiavi,omitempty"`
}

type conta struct {
	ID int `json:"id"`
	N  int `json:"n"`
}

type vicinoSTP struct {
	Switch string `json:"switch"`
	Vlan   int    `json:"vlan"`
	alberoSTP
}

type vistaRete struct {
	Inventario  []voceInventario    `json:"inventario"`
	SenzaNome   int                 `json:"indirizzi_casuali"` // indirizzi casuali lasciati fuori dall'inventario
	Titolo      string              `json:"titolo"`
	Cliente     string              `json:"cliente"`
	Sede        string              `json:"sede"`
	Inizio      *float64            `json:"inizio"`
	Ora         float64             `json:"ora"`
	Pacchetti   int                 `json:"pacchetti"`
	Illeggibili int                 `json:"illeggibili"`
	MacDistinti int                 `json:"mac_distinti"`
	Vlan        []conta             `json:"vlan"`
	Dispositivi []*dispositivo      `json:"dispositivi"`
	Disegno     json.RawMessage     `json:"disegno,omitempty"`
	NonSentiti  []*dispositivo      `json:"non_sentiti"`
	Reti        []*rete             `json:"reti"`
	Router      []router            `json:"router"`
	Vicini      []*ordinata[string] `json:"vicini"`
	Stp         []vicinoSTP         `json:"stp"`
	Protocolli  []protoVisto        `json:"protocolli"`
	Servizi     []*servizio         `json:"servizi"`
	Legami      []*legame           `json:"legami"`
	Tutto       bool                `json:"tutto"`
	Proxmox     []*proxmoxLetto     `json:"proxmox,omitempty"`
	Dominio     []*dominioLetto     `json:"dominio,omitempty"`
	Persi       int                 `json:"persi"`
	CoppiePerse int                 `json:"coppie_perse"`
	Percorso    []salto             `json:"percorso"`
	Avvisi      []avviso            `json:"avvisi"`
	Eventi      []evento            `json:"eventi"`
	Controlli   []controllo         `json:"controlli"`
	Agenti      []esitoAgente       `json:"agenti,omitempty"`
	Switch      []switchVisto       `json:"switch"`
	Cavi        []cavo              `json:"cavi"`
}

type annunciata struct {
	v string
	n netip.Prefix
}

// analisi tiene i pezzi che le varie fasi si passano.
type analisi struct {
	S                 *dati
	mm                *ordinata[*record]
	vere              []annunciata                 // reti annunciate dai DHCP: danno la maschera vera
	gw                map[string]*ordinata[string] // VLAN → indirizzo → da cosa lo si deduce
	chi               *ordinata[[]string]          // VLAN|IP → chi lo possiede
	molti             map[string]bool              // router che rispondono per conto di altri: i loro «nomi» non sono loro
	disp              []*dispositivo
	tutti             map[string]*dispositivo
	perIP             map[string]*dispositivo
	reti              *ordinata[*rete]
	legami            *ordinata[*legame]
	servizi           []*servizio
	letti             []*switchLetto // gli switch letti, uno per apparato
	annunciati        []*switchLetto // quelli di cui parlano solo i vicini
	dettoMac, dettoIP map[string]vicinoSwitch
}

func vista(s *dati) *vistaRete {
	a := &analisi{S: s, mm: s.Mac.copia(), gw: map[string]*ordinata[string]{}, chi: nuova[[]string](), molti: map[string]bool{},
		tutti: map[string]*dispositivo{}, perIP: map[string]*dispositivo{}, reti: nuova[*rete](), legami: nuova[*legame]()}
	a.preparaSwitch()
	a.indirizzi()
	a.daiRouter()
	a.trovaGateway()
	rout := a.apparati()
	a.collegamenti()
	a.cosaOffrono()
	a.porteAperte()
	a.aFondo()
	px := a.proxmox()
	dom := a.dominio()
	sunti(a.disp, px, dom)
	prot := a.protocolli()
	a.descriviReti()

	v := &vistaRete{Titolo: s.chiamata(), Cliente: s.Cliente, Sede: s.Sede, Inizio: s.Inizio, Pacchetti: s.Pacchetti, Illeggibili: s.Illeggibili, Vlan: []conta{},
		Dispositivi: a.disp, Router: a.router(rout), Vicini: []*ordinata[string]{}, Stp: []vicinoSTP{}, Protocolli: prot,
		Servizi: a.servizi[:min(len(a.servizi), 400)], Legami: []*legame{}, Tutto: s.Tutto, Persi: s.Persi, CoppiePerse: s.CoppiePerse,
		Percorso: slices.Clone(s.Percorso), Reti: []*rete{}, Controlli: append([]controllo{}, s.Controlli...), Agenti: slices.Clone(s.Agenti)}
	if s.Fine != nil {
		v.Ora = *s.Fine
	}
	v.Disegno = s.Disegno
	v.Switch, v.Cavi = a.cablaggio()
	a.occupazione()
	v.Inventario, v.SenzaNome = a.inventario(px)
	v.Avvisi = append(a.avvisi(), a.avvisiSwitch(v.Switch, v.Cavi)...)
	v.Proxmox, v.Avvisi = px, append(v.Avvisi, a.avvisiProxmox(px)...)
	v.Dominio, v.Avvisi = dom, append(v.Avvisi, avvisiDominio(dom)...)
	for _, k := range a.reti.chiavi {
		v.Reti = append(v.Reti, a.reti.m[k])
	}
	slices.SortStableFunc(v.Reti, func(x, y *rete) int { return cmp.Or(y.N-x.N, strings.Compare(x.Cidr, y.Cidr)) })
	for _, k := range a.legami.chiavi {
		v.Legami = append(v.Legami, a.legami.m[k])
	}
	slices.SortStableFunc(v.Legami, func(x, y *legame) int { return cmp.Compare(y.Byte, x.Byte) })
	v.Legami = v.Legami[:min(len(v.Legami), 6000)]

	perVlan, mac := map[int]int{}, map[string]bool{}
	for _, d := range a.disp {
		perVlan[d.Vlan]++
		if d.Mac != "" {
			mac[d.Mac] = true
		}
	}
	v.MacDistinti = len(mac)
	for _, k := range slices.Sorted(maps.Keys(perVlan)) {
		v.Vlan = append(v.Vlan, conta{k, perVlan[k]})
	}
	if len(v.Vlan) > 1 && v.Vlan[0].ID == vlanIgnota { // in fondo
		v.Vlan = append(v.Vlan[1:], v.Vlan[0])
	}
	for _, k := range s.Vicini.chiavi {
		x := nuova[string]()
		_, m := divisa(k)
		x.metti("mac", m)
		for _, q := range s.Vicini.m[k].tutte() {
			x.metti(q, s.Vicini.m[k].m[q])
		}
		v.Vicini = append(v.Vicini, x)
	}
	for _, k := range s.Stp.chiavi {
		w, m := divisa(k)
		v.Stp = append(v.Stp, vicinoSTP{m, intero(w), *s.Stp.m[k]})
	}
	v.Eventi = append([]evento{}, s.Eventi[max(0, len(s.Eventi)-60):]...)
	slices.Reverse(v.Eventi)
	v.NonSentiti = a.dichiarati(px, dom)
	sunti(v.NonSentiti, px, dom)
	return v
}

func (a *analisi) gateway(v string) *ordinata[string] {
	if a.gw[v] == nil {
		a.gw[v] = nuova[string]()
	}
	return a.gw[v]
}

func (a *analisi) rete(v, ip string) netip.Prefix {
	x := netip.MustParseAddr(ip)
	for _, q := range a.vere {
		if q.v == v && q.n.Contains(x) {
			return q.n
		}
	}
	return netip.PrefixFrom(x, 24).Masked()
}

func (a *analisi) haGateway(v string, n netip.Prefix) bool {
	return slices.ContainsFunc(a.gw[v].tutte(), func(g string) bool { return n.Contains(netip.MustParseAddr(g)) })
}

func maschera(m string) (int, bool) {
	x, err := netip.ParseAddr(m)
	if err != nil || !x.Is4() {
		return 0, false
	}
	n := numeroIP(m)
	for b := range 33 {
		if n == uint32(uint64(0xffffffff)<<(32-b)) {
			return b, true
		}
	}
	return 0, false
}

func (a *analisi) indirizzi() {
	a.indirizziPx()
	for _, k := range a.mm.chiavi {
		r := a.mm.m[k]
		// Nel traffico diretto un MAC con un solo IP locale è quell'apparato; con tanti è un router.
		if r.IP.n() == 0 && len(r.Diretti) == 1 && interno(r.Diretti[0]) {
			c := *r
			c.IP = nuova[*vistoIP]()
			c.IP.metti(r.Diretti[0], &vistoIP{Primo: r.Primo, Ultimo: r.Ultimo, Via: "diretto"})
			a.mm.m[k] = &c
			r = &c
		}
		v, _ := divisa(k)
		for _, g := range r.Info.di("dhcp_gateway") {
			if ms := r.Info.di("dhcp_maschera"); len(ms) > 0 {
				b, ok := maschera(ms[0])
				if !ok || b < 16 {
					continue
				}
				q := annunciata{v, netip.PrefixFrom(netip.MustParseAddr(g), b).Masked()}
				if !slices.Contains(a.vere, q) {
					a.vere = append(a.vere, q)
				}
				a.gateway(v).metti(g, "announced by DHCP")
			}
		}
		for _, g := range r.Info.di("ip_virtuale") {
			if !a.gateway(v).ha(g) {
				a.gateway(v).metti(g, "virtual address of two routers")
			}
		}
	}
	for _, k := range a.mm.chiavi {
		v, _ := divisa(k)
		for _, ip := range a.mm.m[k].IP.chiavi {
			if a.mm.m[k].IP.m[ip].Via == "arp" && !locale(ip) {
				a.chi.metti(v+"|"+ip, append(a.chi.di(v+"|"+ip), k))
			}
		}
	}
}

func (a *analisi) trovaGateway() {
	// gateway probabile: l'indirizzo .1 o .254 cercato da più apparati
	type candidato struct {
		annunciata
		quanti int
		ip     string
	}
	var per []candidato
	for _, k := range a.S.Cercati.chiavi {
		v, ip := divisa(k)
		c := a.S.Cercati.m[k]
		if locale(ip) || len(c.Da) < 3 {
			continue
		}
		n := a.rete(v, ip)
		if !primoOUltimo(n, ip) {
			continue
		}
		q := annunciata{v, n}
		i := slices.IndexFunc(per, func(x candidato) bool { return x.annunciata == q })
		if i < 0 {
			per = append(per, candidato{q, len(c.Da), ip})
		} else if len(c.Da) > per[i].quanti || len(c.Da) == per[i].quanti && ip > per[i].ip {
			per[i].quanti, per[i].ip = len(c.Da), ip
		}
	}
	for _, c := range per {
		if !a.haGateway(c.v, c.n) {
			a.gateway(c.v).metti(c.ip, "likely: the most requested")
		}
	}

	if l := a.S.Gateway; len(l) > 0 && l[0] != "" {
		a.gateway("0").metti(l[0], "used by this computer")
		if len(l) > 1 && l[1] != "" && a.S.Inizio != nil && *a.S.Inizio != 0 {
			k := "0|" + l[1]
			e := &vistoIP{Primo: *a.S.Inizio, Ultimo: *a.S.Fine, Via: "arp"}
			r := &record{Primo: e.Primo, Ultimo: e.Ultimo, IP: nuova[*vistoIP](), Info: nuova[[]string](), Proto: nuova[int]()}
			if g, ok := a.mm.prendi(k); ok {
				c := *g
				c.IP = g.IP.copia()
				r = &c
			}
			if !r.IP.ha(l[0]) {
				r.IP.metti(l[0], e)
			}
			a.mm.metti(k, r)
			if q := "0|" + l[0]; !slices.Contains(a.chi.di(q), k) {
				a.chi.metti(q, append(a.chi.di(q), k))
			}
		}
	}

	guide := map[string]bool{}
	for _, k := range a.mm.chiavi {
		if a.mm.m[k].IP.n() > 6 {
			a.molti[k] = true
			_, m := divisa(k)
			guide[m] = true
		}
	}
	for v, l := range a.gw {
		for _, g := range l.chiavi {
			for _, k := range a.chi.di(v + "|" + g) {
				_, m := divisa(k)
				guide[m] = true
			}
		}
	}
	for _, q := range a.chi.chiavi {
		v, ip := divisa(q)
		n := a.rete(v, ip)
		if primoOUltimo(n, ip) && !a.haGateway(v, n) && slices.ContainsFunc(a.chi.m[q], func(k string) bool { _, m := divisa(k); return guide[m] }) {
			a.gateway(v).metti(ip, "likely: it also routes other networks")
		}
	}
}

// inRete conta un apparato nella rete del suo indirizzo e dice quale è.
func (a *analisi) inRete(v, ip, tipo string) *string {
	n := a.rete(v, ip)
	id := v + "|" + n.String()
	e, ok := a.reti.prendi(id)
	if !ok {
		e = &rete{ID: id, Vlan: intero(v), Cidr: n.String(), Tipi: nuova[int](), Gateway: []gateway{}, prefix: n}
		a.reti.metti(id, e)
	}
	e.N++
	e.Tipi.metti(tipo, e.Tipi.di(tipo)+1)
	return &id
}

// ripete: un gateway che porta gli annunci da una rete all'altra (UniFi, per esempio) sembra avere i nomi di tutti.
func ripete(nomi []string) bool {
	n := 0
	for _, x := range nomi {
		if strings.HasSuffix(strings.ToLower(x), ".local") {
			n++
		}
	}
	return n >= 4
}

func (a *analisi) apparati() *ordinata[[]*dispositivo] {
	rout := nuova[[]*dispositivo]()
	a.disp = []*dispositivo{}
	for _, k := range a.mm.chiavi {
		r := a.mm.m[k]
		v, m := divisa(k)
		d := &dispositivo{ID: k, Vlan: intero(v), Mac: m, IP: ipDi(r), Prod: produttore(m), Primo: r.Primo, Ultimo: r.Ultimo, N: r.N, Cercato: r.Cercato, Tabella: r.Tabella,
			Info: r.Info.copia(), Proto: []string{}, Annuncia: []string{}, Ruoli: append([]string{}, r.Info.di("ruolo")...)}
		v2, detto := a.detto(m, d.IP)
		if detto && v2.Modello != "" && !slices.Contains(d.Info.di("modello"), v2.Modello) {
			d.Info.metti("modello", append(slices.Clone(d.Info.di("modello")), v2.Modello))
		}
		conDetto := *r
		conDetto.Info = d.Info
		d.Tipo, d.TipoDa = tipoDi(m, &conDetto, d.Prod)
		if detto && v2.eSwitch() && d.Tipo != tipoSwitch {
			d.Tipo, d.TipoDa = tipoSwitch, "announced by the switch it is connected to"
		}
		c := a.S.Correzioni.di(m)
		if c.Tipo != "" {
			d.Tipo, d.TipoDa = c.Tipo, correttoDaT
		}
		d.Nome, d.NomeMio = c.Nome, c.Nome != ""
		if l := r.Info.di("nome"); c.Nome == "" && !a.molti[k] && !ripete(l) && len(l) > 0 {
			d.Nome = l[0]
		}
		if d.Nome == "" && detto && len(v2.macDetti())+len(v2.IP) > 0 && !slices.Contains(v2.macDetti(), strings.ToLower(v2.Nome)) {
			d.Nome = v2.Nome
		}
		for _, q := range d.IP {
			if locale(q) {
				continue
			}
			if d.Rete == nil {
				d.Rete = a.inRete(v, q, d.Tipo)
			}
			if a.gw[v].ha(q) && (r.IP.m[q].Via == "arp" || r.IP.m[q].Via == "suo") {
				d.Ruoli = append(d.Ruoli, "gateway "+q)
			}
		}
		pr := slices.Clone(r.Proto.tutte())
		slices.SortStableFunc(pr, func(x, y string) int { return r.Proto.m[y] - r.Proto.m[x] })
		for _, p := range pr {
			if n := nomeProto(p); !slices.Contains(d.Proto, n) {
				d.Proto = append(d.Proto, n)
			}
		}
		for _, q := range r.Info.di("servizio") {
			for _, x := range strings.Split(q, ".") {
				if n, ok := serviziMDNS[x]; ok {
					d.Annuncia = append(d.Annuncia, n)
				}
			}
		}
		slices.Sort(d.Annuncia)
		d.Annuncia = slices.Compact(d.Annuncia)
		a.disp = append(a.disp, d)
		a.tutti[k] = d
		if slices.ContainsFunc(d.Ruoli, func(x string) bool { return strings.HasPrefix(x, "router") || strings.HasPrefix(x, "gateway") }) {
			rout.metti(m, append(rout.di(m), d))
		}
	}
	for _, d := range a.disp {
		if a.molti[d.ID] && len(d.Ruoli) == 0 {
			continue
		}
		for _, q := range d.IP {
			for _, k := range []string{strconv.Itoa(d.Vlan) + "|" + q, "|" + q} {
				if a.perIP[k] == nil {
					a.perIP[k] = d
				}
			}
		}
	}
	return rout
}

// capo: l'apparato di un indirizzo. Un IP interno mai visto da vicino diventa un apparato noto solo per indirizzo.
func (a *analisi) capo(v, ip string) *dispositivo {
	if d := cmp.Or(a.perIP[v+"|"+ip], a.perIP["|"+ip]); d != nil {
		return d
	}
	if !interno(ip) {
		return nil
	}
	c := a.S.Correzioni.di(ip)
	d := &dispositivo{ID: v + "|ip " + ip, Vlan: intero(v), IP: []string{ip}, Nome: c.Nome, NomeMio: c.Nome != "", Tipo: tipoIgnoto,
		TipoDa: "seen only as an address: behind a router, or it did not reply", Prod: "MAC not seen", Ruoli: []string{},
		Info: nuova[[]string](), Proto: []string{}, Annuncia: []string{}}
	if a.S.Fine != nil {
		d.Primo = *a.S.Fine
	}
	if c.Tipo != "" {
		d.Tipo, d.TipoDa = c.Tipo, correttoDaT
	}
	d.Rete = a.inRete(v, ip, d.Tipo)
	a.disp = append(a.disp, d)
	a.tutti[d.ID], a.perIP[v+"|"+ip], a.perIP["|"+ip] = d, d, d
	return d
}

func (a *analisi) legame(x, y string) *legame {
	k := x + "\n" + y
	l, ok := a.legami.prendi(k)
	if !ok {
		l = &legame{A: x, B: y, Proto: nuova[int]()}
		a.legami.metti(k, l)
	}
	return l
}

// collegamenti: chi parla con chi, e su quale servizio.
func (a *analisi) collegamenti() {
	serv := nuova[*servizio]()
	for _, k := range a.S.Coppie.chiavi {
		x, p := a.S.Coppie.m[k], strings.Split(k, "|")
		v, cli, srv, grezzo := p[0], p[1], p[2], p[3]
		n := nomeProto(grezzo)
		if x.App != "" && voceDi(n).famiglia == famigliaAltra {
			n = x.App
		}
		c, s := a.capo(v, cli), a.capo(v, srv)
		idC, idS := "Internet", "Internet"
		for i, d := range []*dispositivo{c, s} {
			if d == nil {
				continue
			}
			if i == 0 {
				idC = d.ID
			} else {
				idS = d.ID
			}
			if !slices.Contains(d.Proto, n) {
				d.Proto = append(d.Proto, n)
			}
			if d.Mac == "" {
				d.Primo, d.Ultimo = min(d.Primo, x.Primo), max(d.Ultimo, x.Ultimo)
				d.N += x.N
			}
		}
		if c == s {
			continue
		}
		l := a.legame(idC, idS)
		l.N += x.N
		l.Byte += x.Byte
		l.Proto.metti(n, l.Proto.di(n)+int(x.Byte))
		t, porta, _ := strings.Cut(grezzo, "/")
		if s == nil || t != "tcp" && t != "udp" || porta == "0" {
			continue
		}
		q := idS + "\n" + n + "\n" + grezzo
		z, ok := serv.prendi(q)
		if !ok {
			z = &servizio{Server: idS, Nome: n, Porta: grezzo, chi: map[string]bool{}}
			serv.metti(q, z)
		}
		if c == nil {
			cli = ""
			z.Fuori++
		}
		z.chi[cli] = true
		z.Clienti = len(z.chi)
		z.Byte += x.Byte
		z.Nuove += x.Nuove
	}
	a.servizi = []*servizio{}
	for _, k := range serv.chiavi {
		a.servizi = append(a.servizi, serv.m[k])
	}
	slices.SortStableFunc(a.servizi, func(x, y *servizio) int { return cmp.Or(y.Clienti-x.Clienti, cmp.Compare(y.Byte, x.Byte)) })

	// dagli ARP: chi cerca chi. È l'unico legame visibile da una presa normale.
	for _, k := range a.S.Cercati.chiavi {
		v, _ := divisa(k)
		s := a.perIP[k]
		for _, m := range a.S.Cercati.m[k].Da {
			c := a.tutti[v+"|"+m]
			if c == nil || s == nil || c == s || a.molti[c.ID] {
				continue
			}
			if l, ok := a.legami.prendi(s.ID + "\n" + c.ID); ok && !a.legami.ha(c.ID+"\n"+s.ID) {
				l.Cerca = true
			} else {
				a.legame(c.ID, s.ID).Cerca = true
			}
		}
	}
}

// cosaOffrono: il tipo si capisce meglio da ciò che un apparato offre.
func (a *analisi) cosaOffrono() {
	offre := nuova[[]*servizio]()
	for _, z := range a.servizi {
		offre.metti(z.Server, append(offre.di(z.Server), z))
	}
	for _, id := range offre.chiavi {
		d, l := a.tutti[id], offre.m[id]
		ha := func(nomi ...string) bool {
			return slices.ContainsFunc(l, func(z *servizio) bool { return slices.Contains(nomi, z.Nome) })
		}
		for _, z := range l[:min(len(l), 40)] {
			d.Offre = append(d.Offre, offerta{z.Nome, z.Porta, z.Clienti, z.Fuori})
		}
		if ha("Kerberos") && ha("LDAP") {
			d.Ruoli = append(d.Ruoli, "domain controller")
		}
		if d.Tipo != tipoIgnoto || d.TipoDa == correttoDaT {
			continue
		}
		t := ""
		switch {
		case ha("Printing", "IPP"):
			t = "Printers"
		case slices.ContainsFunc(l, func(z *servizio) bool { return voceDi(z.Nome).famiglia == "Industrial" }):
			t = "Industrial automation"
		case ha("Kerberos", "LDAP", "SQL Server", "MySQL", "PostgreSQL", "Oracle", "DNS"):
			t = "Server"
		default:
			continue
		}
		if d.Rete != nil {
			x := a.reti.m[*d.Rete].Tipi
			x.metti(d.Tipo, x.di(d.Tipo)-1)
			x.metti(t, x.di(t)+1)
		}
		d.Tipo, d.TipoDa = t, "from the services it offers"
	}
}

// porteAperte: l'esito dell'ultimo controllo, accanto all'apparato che ha quell'indirizzo.
func (a *analisi) porteAperte() {
	for _, d := range a.disp {
		for _, ip := range d.IP {
			if p := a.S.Porte.di(strconv.Itoa(d.Vlan) + "|" + ip); p != nil && d.Porte == nil {
				d.Porte = p
			}
		}
	}
}

func (a *analisi) protocolli() []protoVisto {
	usati := map[string][]int{}
	for _, d := range a.disp {
		for _, p := range d.Proto {
			usati[p] = append(usati[p], d.Vlan)
		}
		// prima i servizi, poi i messaggi di rete
		fondo := func(p string) int {
			if f := voceDi(p).famiglia; f == famigliaAltra || f == "Network" {
				return 1
			}
			return 0
		}
		slices.SortStableFunc(d.Proto, func(x, y string) int { return fondo(x) - fondo(y) })
	}
	l := []protoVisto{}
	for p, q := range usati {
		n := len(q)
		slices.Sort(q)
		v := voceDi(p)
		l = append(l, protoVisto{p, v.famiglia, v.cosa, v.chiaro, n, slices.Compact(q)})
	}
	altro := func(p protoVisto) int {
		if p.Famiglia == famigliaAltra {
			return 1
		}
		return 0
	}
	slices.SortFunc(l, func(x, y protoVisto) int {
		return cmp.Or(altro(x)-altro(y), y.N-x.N, strings.Compare(x.Nome, y.Nome))
	})
	return l
}

func (a *analisi) descriviReti() {
	for _, id := range a.reti.chiavi {
		e := a.reti.m[id]
		v := strconv.Itoa(e.Vlan)
		for _, g := range a.gw[v].tutte() {
			if !e.prefix.Contains(netip.MustParseAddr(g)) {
				continue
			}
			q := gateway{IP: g, Da: a.gw[v].m[g], Mac: []string{}}
			for _, k := range a.chi.di(v + "|" + g) {
				_, m := divisa(k)
				q.Mac = append(q.Mac, m)
			}
			e.Gateway = append(e.Gateway, q)
		}
		e.Nome = a.S.NomiReti.di(id)
		buoni, meglio := nuova[int](), 0
		for _, t := range e.Tipi.chiavi {
			if n := e.Tipi.m[t]; n > 0 {
				buoni.metti(t, n)
				if n > meglio {
					meglio, e.Ipotesi = n, t
				}
			}
		}
		e.Tipi = buoni
	}
}

func (a *analisi) router(rout *ordinata[[]*dispositivo]) []router {
	l := []router{}
	for _, m := range rout.chiavi {
		dd := rout.m[m]
		d := dd[0]
		r := router{Mac: m, IP: []string{}, Reti: []string{}, Ruoli: []string{}}
		for _, x := range dd {
			if len(x.IP) > len(d.IP) || len(x.IP) == len(d.IP) && x.N > d.N {
				d = x
			}
			for _, q := range x.Ruoli {
				if g, ok := strings.CutPrefix(q, "gateway "); ok {
					if !slices.Contains(r.IP, g) {
						r.IP = append(r.IP, g)
					}
				} else if !slices.Contains(r.Ruoli, q) {
					r.Ruoli = append(r.Ruoli, q)
				}
			}
		}
		if len(r.IP) == 0 {
			r.IP = append(r.IP, d.IP[:min(1, len(d.IP))]...)
		}
		for _, id := range a.reti.chiavi {
			// chi è già un router ed è la sorgente dell'indirizzo del gateway lo è anche di questa rete, pure se lì non ha mai risposto a una richiesta ARP
			e := a.reti.m[id]
			qui := a.S.Mac.di(strconv.Itoa(e.Vlan) + "|" + m)
			for _, g := range e.Gateway {
				suo := len(g.Mac) == 0 && qui != nil && qui.IP.ha(g.IP)
				if suo && !slices.Contains(r.IP, g.IP) {
					r.IP = append(r.IP, g.IP)
				}
				if suo || slices.Contains(g.Mac, m) {
					r.Reti = append(r.Reti, id)
					break
				}
			}
		}
		slices.Sort(r.Reti)
		slices.Sort(r.Ruoli)
		r.ID, r.Nome, r.Prod = d.ID, d.Nome, d.Prod
		l = append(l, r)
	}
	slices.SortStableFunc(l, func(x, y router) int { return len(y.Reti) - len(x.Reti) })
	return l
}

// padroni: chi usa davvero un indirizzo. Un router che risponde per altri e un indirizzo condiviso fra due router non contano.
func (a *analisi) padroni(q string) (l []string) {
	for _, k := range a.chi.m[q] {
		if !a.molti[k] && !strings.Contains(k, "00:00:5e:00:01") {
			l = append(l, k)
		}
	}
	return
}

// occupazione dà a ogni rete ciò che serve alla griglia degli indirizzi e che negli apparati non c'è.
func (a *analisi) occupazione() {
	visti := map[string]bool{}
	for _, d := range a.disp {
		for _, ip := range d.IP {
			visti[strconv.Itoa(d.Vlan)+"|"+ip] = true
		}
	}
	for _, id := range a.reti.chiavi {
		e := a.reti.m[id]
		v := strconv.Itoa(e.Vlan)
		e.Vera = slices.Contains(a.vere, annunciata{v, e.prefix})
		for _, q := range a.chi.chiavi {
			if w, ip := divisa(q); w == v && len(a.padroni(q)) > 1 && e.prefix.Contains(netip.MustParseAddr(ip)) {
				e.Doppi = append(e.Doppi, ip)
			}
		}
		for _, q := range a.S.Cercati.chiavi {
			// uno solo che cerca può essere un programma che prova tutta la rete
			w, ip := divisa(q)
			if n := len(a.S.Cercati.m[q].Da); w == v && n > 1 && !visti[q] {
				if x, err := netip.ParseAddr(ip); err == nil && e.prefix.Contains(x) {
					if e.Cercati == nil {
						e.Cercati = map[string]int{}
					}
					e.Cercati[ip] = n
				}
			}
		}
	}
}

func (a *analisi) avvisi() []avviso {
	out := []avviso{}
	if a.S.Mac.n() >= massimo {
		out = append(out, avviso{Testo: fmt.Sprintf("The map is full: beyond %d devices, new ones are not added", massimo), Grave: true})
	}
	// lo stesso indirizzo su più apparati
	doppi := slices.Clone(a.chi.chiavi)
	slices.SortStableFunc(doppi, func(x, y string) int { _, p := divisa(x); _, q := divisa(y); return confrontaIP(p, q) })
	for _, q := range doppi {
		_, ip := divisa(q)
		var l []string
		var t []*vistoIP
		for _, k := range a.padroni(q) {
			l = append(l, k)
			t = append(t, a.mm.m[k].IP.m[ip])
		}
		if len(l) < 2 {
			continue
		}
		slices.SortFunc(t, func(x, y *vistoIP) int { return cmp.Or(cmp.Compare(x.Primo, y.Primo), cmp.Compare(x.Ultimo, y.Ultimo)) })
		insieme, quando := false, ", one after the other"
		for i := range len(t) - 1 {
			if t[i+1].Primo <= t[i].Ultimo {
				insieme, quando = true, " at the same time"
			}
		}
		out = append(out, avviso{fmt.Sprintf("%s used by %s%s", ip, plurale(len(l), "device"), quando), insieme, &l[0], l})
	}
	// cercati da molti, mai sentiti
	noti := map[string]bool{}
	for _, k := range a.mm.chiavi {
		v, _ := divisa(k)
		for _, ip := range a.mm.m[k].IP.chiavi {
			noti[v+"|"+ip] = true
		}
	}
	var muti []string
	for _, k := range a.S.Cercati.chiavi {
		c := a.S.Cercati.m[k]
		if !noti[k] && (len(c.Da) >= 4 || len(c.Da) == 0 && c.N >= 2000) {
			muti = append(muti, k)
		}
	}
	slices.SortFunc(muti, func(x, y string) int {
		p, q := a.S.Cercati.m[x], a.S.Cercati.m[y]
		return cmp.Or(len(q.Da)-len(p.Da), q.N-p.N, strings.Compare(y, x))
	})
	for _, k := range muti[:min(len(muti), 6)] {
		_, ip := divisa(k)
		c := a.S.Cercati.m[k]
		t := fmt.Sprintf("%s requested %d times, never heard", ip, c.N)
		if len(c.Da) > 0 {
			t = fmt.Sprintf("%s requested by %s, never heard", ip, plurale(len(c.Da), "device"))
		}
		out = append(out, avviso{Testo: t})
	}
	for _, z := range a.servizi {
		if z.Nome == "Telnet" || z.Nome == "FTP" || z.Nome == "VNC" {
			d := a.tutti[z.Server]
			out = append(out, avviso{Testo: fmt.Sprintf("Unencrypted %s to %s, from %s", z.Nome, d.chi(), plurale(z.Clienti, "device")), Grave: z.Nome == "Telnet", Chiave: &d.ID})
		}
	}
	for _, d := range a.disp {
		if d.Porte == nil {
			continue
		}
		for _, p := range d.Porte.Aperte {
			if p.Nome == "Telnet" || p.Nome == "FTP" || p.Nome == "VNC" {
				out = append(out, avviso{Testo: fmt.Sprintf("%s open on %s", p.Nome, d.chi()), Grave: p.Nome == "Telnet", Chiave: &d.ID})
			}
		}
	}
	for _, d := range a.disp {
		if d.AFondo != nil {
			for _, p := range d.AFondo.Problemi {
				out = append(out, avviso{Testo: d.chi() + ": " + p.Testo, Grave: p.Grave, Chiave: &d.ID})
			}
		}
	}
	dove := nuova[[]int]()
	for _, id := range a.reti.chiavi {
		e := a.reti.m[id]
		dove.metti(e.Cidr, append(dove.di(e.Cidr), e.Vlan))
	}
	for _, c := range dove.chiavi {
		if vv := dove.m[c]; len(vv) > 1 {
			slices.Sort(vv)
			out = append(out, avviso{Testo: c + " on several VLANs: " + elencoVlan(vv)})
		}
	}
	return out
}

func elencoVlan(l []int) string {
	t := make([]string, len(l))
	for i, v := range l {
		t[i] = strconv.Itoa(v)
		if v <= 0 {
			t[i] = nomeVlan(v)
		}
	}
	return strings.Join(t, ", ")
}

// plurale: «1 device», «2 devices».
func plurale(n int, cosa string) string {
	if n == 1 {
		return "1 " + cosa
	}
	es := "s"
	if strings.HasSuffix(cosa, "ch") {
		es = "es"
	}
	return strconv.Itoa(n) + " " + cosa + es
}
