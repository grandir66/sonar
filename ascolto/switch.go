package main

// Lettura ATTIVA degli switch via SNMP: porte, tabella degli indirizzi, vicini LLDP e CDP, ARP. Solo lettura.
// Da qui si ricavano i cavi e a quale porta è attaccato ogni apparato.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

type portaSwitch struct {
	I      int    `json:"i"`
	Nome   string `json:"nome"`
	Descr  string `json:"descr,omitempty"`
	Note   string `json:"note,omitempty"` // la scritta messa da chi gestisce lo switch
	Mac    string `json:"mac,omitempty"`
	Tipo   int    `json:"tipo,omitempty"` // ifType: presa, VLAN, ponte… Negli ascolti fino alla 0.12.0 manca
	Accesa bool   `json:"accesa"`
	Mbit   int    `json:"mbit,omitempty"`
	Vlan   int    `json:"vlan,omitempty"`
	Errori uint64 `json:"errori,omitempty"`
	Pacch  uint64 `json:"pacchetti,omitempty"`
	Fascio int    `json:"fascio,omitempty"` // porta logica (LAG) di cui fa parte
	// dalla 0.23.0, e solo da chi le dice
	Spenta    bool    `json:"spenta,omitempty"` // da chi gestisce lo switch
	Da        float64 `json:"da,omitempty"`     // ultimo cambio fra su e giù, o accensione dello switch
	Duplex    string  `json:"duplex,omitempty"`
	Tag       []int   `json:"tag,omitempty"`
	SoloTag   bool    `json:"solo_tag,omitempty"` // non passa niente senza tag
	Poe       bool    `json:"poe,omitempty"`
	PoeWatt   float64 `json:"poe_watt,omitempty"`
	PoeClasse string  `json:"poe_classe,omitempty"`
	Entra     int64   `json:"entra,omitempty"` // bit al secondo, nello switch
	Esce      int64   `json:"esce,omitempty"`
}

type vistoSwitch struct {
	Mac   string `json:"mac"`
	Vlan  int    `json:"vlan,omitempty"`
	Porta int    `json:"porta"`
}

type vicinoSwitch struct {
	qui     string    // la porta a cui siamo attaccati noi, se l'annuncio arriva dal nostro cavo
	Porta   int       `json:"porta"`
	PortaN  string    `json:"porta_nome,omitempty"` // quando il numero non si traduce in una porta
	Nome    string    `json:"nome"`
	LoroP   string    `json:"loro_porta"`
	LoroD   string    `json:"loro_descr,omitempty"`
	Mac     string    `json:"mac,omitempty"`
	IP      string    `json:"ip,omitempty"`
	Modello string    `json:"modello,omitempty"`
	Ponte   bool      `json:"ponte,omitempty"` // dice di essere uno switch o un router
	Da      string    `json:"da"`
	Med     *prodotto `json:"med,omitempty"` // la sua etichetta, se la dice
}

type switchLetto struct {
	Prodotto   *prodotto      `json:"prodotto,omitempty"`
	qui        string         // la sua porta a cui siamo attaccati noi, se lo si sente annunciarsi sul nostro cavo
	Ora        float64        `json:"ora"`
	IP         string         `json:"ip"`
	Nome       string         `json:"nome"`
	Modello    string         `json:"modello"`
	Come       string         `json:"snmp,omitempty"` // con quale versione di SNMP si è letto (dalla 0.50.0)
	Mac        string         `json:"mac,omitempty"`
	Porte      []portaSwitch  `json:"porte"`
	Visti      []vistoSwitch  `json:"visti"`
	Vicini     []vicinoSwitch `json:"vicini"`
	Annunciato bool           `json:"-"` // non letto: se ne sa solo ciò che dicono i vicini
	ipVicino   bool
	Altri      []string     `json:"altri,omitempty"` // altri indirizzi dello stesso apparato
	Reti       []reteSwitch `json:"reti,omitempty"`
	// chi dice di esserci nella stessa rete, senza sapere su quale porta
	Annunciati []vicinoSwitch    `json:"annunciati,omitempty"`
	Errori     *letturaErrori    `json:"controllo_errori,omitempty"`
	NomiVlan   map[string]string `json:"nomi_vlan,omitempty"`
	PoeMax     int               `json:"poe_max,omitempty"` // watt
	PoeUsati   int               `json:"poe_usati,omitempty"`
	Trovati    []trovata         `json:"trovati,omitempty"` // porte trovate col traffico
	arp        []voceARP
}

const (
	oIF   = "1.3.6.1.2.1.2.2.1."
	oIFX  = "1.3.6.1.2.1.31.1.1.1."
	oPon  = "1.3.6.1.2.1.17."
	oLLDP = "1.0.8802.1.1.2.1."
	oCDP  = "1.3.6.1.4.1.9.9.23.1.2.1.1."
)

func leggiSwitch(ctx context.Context, indirizzo, com string) (*switchLetto, error) {
	s, err := trovaStrada(ctx, indirizzo, com)
	if err != nil {
		return nil, err
	}
	defer s.c.Close()
	x := &switchLetto{IP: strings.Split(indirizzo, ":")[0], Porte: []portaSwitch{}, Visti: []vistoSwitch{}, Vicini: []vicinoSwitch{}}
	v, err := s.uno(ctx, "1.3.6.1.2.1.1.1.0")
	if err != nil {
		return nil, err
	}
	x.Modello, x.Come = v.testo(), s.come()
	// da qui in poi un errore si porta via il resto: mezza tabella darebbe cavi sbagliati
	per := func(oid string) map[string]voce {
		m := map[string]voce{}
		if err == nil {
			var l []voce
			l, err = s.colonna(ctx, oid)
			for _, q := range l {
				m[q.idx] = q
			}
		}
		return m
	}
	if v, e := s.uno(ctx, "1.3.6.1.2.1.1.5.0"); e == nil {
		x.Nome = v.testo()
	}
	if v, e := s.uno(ctx, oPon+"1.1.0"); e == nil {
		x.Mac = v.mac()
	}
	prima := leggiByte(per)
	descr, tipo, fis, oper, errIn, errOut := per(oIF+"2"), per(oIF+"3"), per(oIF+"6"), per(oIF+"8"), per(oIF+"14"), per(oIF+"20")
	if err == nil && s.v3 != nil && len(descr) == 0 {
		return nil, errVista3
	}
	nome, pacch, veloce, note := per(oIFX+"1"), per(oIFX+"7"), per(oIFX+"15"), per(oIFX+"18")
	fascio := per("1.2.840.10006.300.43.1.2.1.1.13")
	ponte, pvid := per(oPon+"1.4.1.2"), per(oPon+"7.1.4.5.1.1")
	if err != nil {
		return nil, err
	}
	for k, d := range descr {
		i, _ := strconv.Atoi(k)
		p := portaSwitch{I: i, Nome: cmp.Or(nome[k].testo(), d.testo(), "port "+k), Descr: d.testo(), Note: note[k].testo(), Mac: fis[k].mac(), Tipo: int(tipo[k].numero()),
			Accesa: oper[k].numero() == 1, Mbit: int(min(veloce[k].numero(), 1e7)), Errori: errIn[k].numero() + errOut[k].numero(), Pacch: pacch[k].numero()}
		if f := int(fascio[k].numero()); f != i {
			p.Fascio = f
		}
		x.Porte = append(x.Porte, p)
	}
	slices.SortFunc(x.Porte, func(a, b portaSwitch) int { return a.I - b.I })
	// la porta del ponte ha un numero suo: si traduce, mai si indovina
	traduci := func(m map[string]voce, k string) int { return int(m[k].numero()) }
	for k, q := range pvid {
		if i := x.porta(traduci(ponte, k)); i != nil {
			i.Vlan = int(q.numero())
		}
	}
	if err = x.tabella(ctx, s, per, &err, ponte); err != nil {
		return nil, err
	}
	x.reti(per)
	x.vicini(per, ponte)
	if err == nil {
		x.dettagliPorte(ctx, s, ponte, prima)
		x.Prodotto = leggiProdotto(ctx, s, x.Modello)
	}
	return x, err
}

func (x *switchLetto) porta(i int) *portaSwitch {
	// a mano: slices.BinarySearchFunc copia ogni porta che guarda, e su una rete grande lo fa milioni di volte per disegno
	if n := sort.Search(len(x.Porte), func(n int) bool { return x.Porte[n].I >= i }); n < len(x.Porte) && x.Porte[n].I == i {
		return &x.Porte[n]
	}
	return nil
}

// macIndice: gli ultimi sei numeri di un indice sono un indirizzo.
func macIndice(p []string) string {
	b := make([]byte, 6)
	for i, t := range p {
		n, err := strconv.Atoi(t)
		if err != nil || n > 255 {
			return ""
		}
		b[i] = byte(n)
	}
	if b[0]&1 != 0 {
		return ""
	}
	return testoMac(b)
}

// tabella: quale indirizzo sta su quale porta. Prima quella con le VLAN, poi quella semplice.
func (x *switchLetto) tabella(ctx context.Context, s *snmp, per func(string) map[string]voce, err *error, ponte map[string]voce) error {
	vlanDi := map[string]int{} // tabella degli indirizzi → VLAN, quando lo switch le numera a modo suo
	for k, q := range per(oPon + "7.1.4.2.1.3") {
		if _, v, ok := strings.Cut(k, "."); ok {
			vlanDi[strconv.FormatUint(q.numero(), 10)], _ = strconv.Atoi(v)
		}
	}
	gia := map[vistoSwitch]bool{}
	metti := func(m string, vlan int, porta voce, ponte map[string]voce) {
		i := int(ponte[strconv.FormatUint(porta.numero(), 10)].numero())
		if q := (vistoSwitch{m, vlan, i}); m != "" && i != 0 && !gia[q] {
			gia[q] = true
			x.Visti = append(x.Visti, q)
		}
	}
	for k, q := range per(oPon + "7.1.2.2.1.2") {
		if p := strings.Split(k, "."); len(p) == 7 {
			v, ok := vlanDi[p[0]]
			if !ok {
				v, _ = strconv.Atoi(p[0])
			}
			metti(macIndice(p[1:]), v, q, ponte)
		}
	}
	semplice := func(vlan int, per func(string) map[string]voce, ponte map[string]voce) {
		for k, q := range per(oPon + "4.3.1.2") {
			if p := strings.Split(k, "."); len(p) == 6 {
				metti(macIndice(p), vlan, q, ponte)
			}
		}
	}
	if len(x.Visti) == 0 {
		semplice(0, per, ponte)
	}
	// Cisco: una tabella per VLAN, e la VLAN si chiede nella comunità
	if *err == nil && strings.Contains(strings.ToLower(x.Modello), "cisco") {
		var vl []int
		for k := range per("1.3.6.1.4.1.9.9.46.1.3.1.1.2") {
			if _, v, ok := strings.Cut(k, "."); ok {
				if n, _ := strconv.Atoi(v); n > 0 && (n < 1002 || n > 1005) {
					vl = append(vl, n)
				}
			}
		}
		com := s.com
		defer func() {
			s.com = com
			if s.v3 != nil {
				s.v3.contesto = ""
			}
		}()
		for _, v := range vl {
			s.com = com + "@" + strconv.Itoa(v)
			if s.v3 != nil { // versione 3: la VLAN non sta nella comunità ma nel contesto
				s.v3.contesto = "vlan-" + strconv.Itoa(v)
			}
			perV := func(oid string) map[string]voce { // una VLAN che non risponde non toglie le altre
				m := map[string]voce{}
				l, _ := s.colonna(ctx, oid)
				for _, q := range l {
					m[q.idx] = q
				}
				return m
			}
			if p := perV(oPon + "1.4.1.2"); len(p) > 0 {
				semplice(v, perV, p)
			}
		}
	}
	slices.SortFunc(x.Visti, func(a, b vistoSwitch) int {
		return cmp.Or(a.Porta-b.Porta, a.Vlan-b.Vlan, strings.Compare(a.Mac, b.Mac))
	})
	return *err
}

func (x *switchLetto) vicini(per func(string) map[string]voce, ponte map[string]voce) {
	const rem = oLLDP + "4.1.1."
	telaioT, telaio, portaT, portaR := per(rem+"4"), per(rem+"5"), per(rem+"6"), per(rem+"7")
	portaD, nome, descr, cap := per(rem+"8"), per(rem+"9"), per(rem+"10"), per(rem+"12")
	locN, locD := per(oLLDP+"3.7.1.3"), per(oLLDP+"3.7.1.4")
	med := leggiMed(per)
	ip := map[string]string{}
	for k := range per(oLLDP + "4.2.1.3") {
		if p := strings.Split(k, "."); len(p) == 9 && p[3] == "1" && p[4] == "4" {
			ip[strings.Join(p[:3], ".")] = strings.Join(p[5:], ".")
		}
	}
	for k, t := range telaio {
		p := strings.Split(k, ".")
		if len(p) != 3 {
			continue
		}
		v := vicinoSwitch{Nome: nome[k].testo(), LoroD: portaD[k].testo(), Modello: descr[k].testo(), IP: ip[k], Da: "LLDP", Med: med[k]}
		if telaioT[k].numero() == 4 {
			v.Mac = t.mac()
		}
		v.LoroP = portaR[k].testo()
		if portaT[k].numero() == 3 {
			v.LoroP = portaR[k].mac()
		}
		v.Nome = cmp.Or(v.Nome, v.Mac, t.testo())
		if b := cap[k].b; len(b) > 0 {
			v.Ponte = b[0]&0x28 != 0 && b[0]&0x14 == 0 || b[0]&0x08 != 0 // switch o router, non access point né telefono
		}
		// il nome scritto nella tabella locale è più sicuro del numero, che ogni marca intende a modo suo
		n := strconv.Itoa(numPorta(p[1]))
		v.Porta = cmp.Or(x.portaDetta(locN[n].testo()), x.portaDetta(locD[n].testo()), int(ponte[n].numero()))
		if v.Porta == 0 {
			v.PortaN = cmp.Or(locD[n].testo(), locN[n].testo(), n)
		}
		x.Vicini = append(x.Vicini, v)
	}
	cip, cporta, cpiatt, ccap := per(oCDP+"4"), per(oCDP+"7"), per(oCDP+"8"), per(oCDP+"9")
	for k, q := range per(oCDP + "6") {
		i, _, _ := strings.Cut(k, ".")
		v := vicinoSwitch{Nome: q.testo(), LoroP: cporta[k].testo(), Modello: cpiatt[k].testo(), Da: "CDP"}
		v.Porta, _ = strconv.Atoi(i)
		if b := cip[k].b; len(b) == 4 {
			v.IP = ip4(b)
		}
		if b := ccap[k].b; len(b) > 0 {
			v.Ponte = b[len(b)-1]&0x09 != 0
		}
		// lo stesso vicino si annuncia spesso in tutti e due i modi
		if !slices.ContainsFunc(x.Vicini, func(w vicinoSwitch) bool {
			return w.Da == "LLDP" && w.Porta == v.Porta && (w.IP != "" && w.IP == v.IP || strings.EqualFold(w.Nome, v.Nome))
		}) {
			x.Vicini = append(x.Vicini, v)
		}
	}
	slices.SortFunc(x.Vicini, func(a, b vicinoSwitch) int { return cmp.Or(a.Porta-b.Porta, strings.Compare(a.Nome, b.Nome)) })
}

// portaDetta: il numero della porta con quel nome, se è una sola.
func (x *switchLetto) portaDetta(t string) int {
	if t == "" {
		return 0
	}
	for _, di := range []func(p portaSwitch) string{func(p portaSwitch) string { return p.Nome }, func(p portaSwitch) string { return p.Descr }, func(p portaSwitch) string { return p.Mac }, func(p portaSwitch) string { return p.Note }} {
		n, i := 0, 0
		for _, p := range x.Porte {
			if strings.EqualFold(di(p), t) {
				n, i = n+1, p.I
			}
		}
		if n > 0 {
			if n == 1 {
				return i
			}
			return 0
		}
	}
	return 0
}

func (s *sessione) leggiGliSwitch(indirizzi []string, com string, prosegui, riprendi bool) error {
	var l []string
	for _, x := range indirizzi {
		x = strings.TrimSpace(x)
		if x == "" || slices.Contains(l, x) {
			continue
		}
		h := x
		if a, p, err := net.SplitHostPort(x); err == nil {
			if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
				return fmt.Errorf("invalid port in %s", x)
			}
			h = a
		}
		if a, err := netip.ParseAddr(h); err != nil || !a.Is4() || !interno(h) {
			return fmt.Errorf("'%s' is not an internal network address", taglia(x, 40))
		}
		l = append(l, x)
	}
	if len(l) == 0 {
		return errors.New("enter at least one address")
	}
	if len(l) > 200 {
		return errors.New("200 switches at most per run")
	}
	com = pulisciCom(com)
	if com == "" {
		return errors.New("enter the read-only SNMP community")
	}
	s.Lock()
	defer s.Unlock()
	if err := s.stessoPosto(""); err != nil {
		return err
	}
	s.stato.Lock()
	vuoto := s.stato.S.Mac.n() == 0
	s.stato.Unlock()
	if vuoto {
		return errors.New("run Find devices or listen first: switches are read on top of that map")
	}
	s.comincia(controllo{Cosa: "Read switches", Dove: elencoCorto(l), Con: "SNMP", Quanti: len(l)}, func(ctx context.Context, a *attivita, st *stato) error {
		noti, salta := map[string]string{}, []string{}
		st.Lock()
		for _, k := range st.S.Switch.tutte() {
			if x := st.S.Switch.m[k]; riprendi {
				salta = append(append(salta, x.IP), x.Altri...)
				for _, r := range x.Reti {
					salta = append(salta, r.IP)
				}
			}
		}
		for _, k := range st.S.Mac.chiavi {
			_, m := divisa(k)
			for _, ip := range st.S.Mac.m[k].IP.chiavi {
				if noti[m] == "" && interno(ip) {
					noti[m] = ip
				}
			}
		}
		st.Unlock()
		e := percorri(ctx, l, com, prosegui, noti, salta, leggiSwitch, func(quanti, fatti, letti int) {
			s.Lock()
			a.Quanti, a.Fatti, a.Trovati = quanti, fatti, letti
			s.Unlock()
		})
		letti, muti, rifiuti := e.letti, e.muti, e.rifiuti
		st.aggiungiSwitch(letti)
		var note []string
		if len(e.seguiti) > 0 {
			note = append(note, fmt.Sprintf("%d of them found through the neighbours", len(e.seguiti)))
		}
		if len(e.vicini) > 0 {
			note = append(note, fmt.Sprintf("%s did not answer (%s)", plurale(len(e.vicini), "neighbour"), elencoCorto(e.vicini)))
		}
		if e.oltre > 0 {
			note = append(note, fmt.Sprintf("stopped at %d: %s left, read them from the switch they are connected to", switchMax, plurale(e.oltre, "neighbour")))
		}
		s.Lock()
		a.nota = strings.Join(note, "; ")
		s.Unlock()
		if ctx.Err() != nil || len(muti)+len(rifiuti) == 0 {
			return nil
		}
		rif := fmt.Sprintf("SNMP is on but %d of %d did not answer this community (%s). They answer the SNMP version 3 greeting: if the community is right, they may accept only version 3 (choose “User (v3)”), or this computer's address is not accepted", len(rifiuti), len(l), elencoCorto(rifiuti))
		if _, v3, _ := credV3(com); v3 {
			rif = fmt.Sprintf("%d of %d answer SNMP version 3 but did not accept this user (%s)", len(rifiuti), len(l), elencoCorto(rifiuti))
			if e.perche != nil {
				rif += ". " + e.perche.Error()
			} else {
				rif += ": they did not say why. The user may be wrong, or this computer's address is not accepted"
			}
		}
		if len(letti) == 0 && len(rifiuti) > 0 {
			return errors.New(rif)
		}
		if len(letti) == 0 {
			return errors.New("no switch replied: SNMP is off, or this computer is not allowed to read")
		}
		s.Lock()
		if len(muti) > 0 {
			note = append(note, "no reply from: "+elencoCorto(muti))
		}
		if len(rifiuti) > 0 {
			note = append(note, rif)
		}
		a.nota = strings.Join(note, "; ")
		s.Unlock()
		return nil
	})
	return nil
}

func elencoCorto(l []string) string {
	if len(l) > 6 {
		return strings.Join(l[:6], ", ") + fmt.Sprintf(" and %d more", len(l)-6)
	}
	return strings.Join(l, ", ")
}

// aggiungiSwitch mette nello stato ciò che gli switch sanno, compresi gli apparati che da qui non si sentono.
func (s *stato) aggiungiSwitch(letti []*switchLetto) {
	s.Lock()
	defer s.Unlock()
	t := float64(time.Now().Unix())
	s.segna(t)
	noti := map[string][]string{} // MAC → chiavi
	for _, k := range s.S.Mac.chiavi {
		_, m := divisa(k)
		noti[m] = append(noti[m], k)
	}
	// la VLAN che da qui si sente senza tag è quella dove gli switch vedono gli apparati già noti
	conti, nostra := map[int]int{}, 0
	for _, x := range letti {
		for _, v := range x.Visti {
			if slices.Contains(noti[v.Mac], "0|"+v.Mac) {
				conti[v.Vlan]++
			}
		}
	}
	if len(conti) > 1 {
		delete(conti, 0) // chi non dice la VLAN non può dire qual è la nostra
	}
	conVlan := s.S.Vlan.n() > 1
	for _, x := range letti {
		conVlan = conVlan || slices.ContainsFunc(x.Visti, func(v vistoSwitch) bool { return v.Vlan > 1 })
	}
	for v, n := range conti {
		if n > conti[nostra] || n == conti[nostra] && v < nostra {
			nostra = v
		}
	}
	for _, x := range letti {
		x.Ora = t
		if v := s.S.Switch.di(x.IP); v != nil && x.Errori == nil { // rileggere lo switch non butta l'ultimo controllo degli errori
			x.Errori = v.Errori
		}
		if v := s.S.Switch.di(x.IP); v != nil && len(x.Trovati) == 0 {
			x.Trovati = v.Trovati
		}
		if v := s.S.Switch.di(x.IP); v != nil && x.Prodotto == nil {
			x.Prodotto = v.Prodotto
		}
		s.S.Switch.metti(x.IP, x)
	}
	// prima gli switch che dicono la VLAN, poi gli altri
	for _, dice := range []bool{true, false} {
		for _, x := range letti {
			for _, v := range x.Visti {
				if len(noti[v.Mac]) > 0 || dice != (v.Vlan != 0) {
					continue
				}
				vl := v.Vlan
				if vl == 0 && conVlan {
					vl = vlanIgnota
				} else if vl == nostra {
					vl = 0
				}
				r, _ := s.rec(vl, v.Mac)
				r.Tabella = t
				noti[v.Mac] = []string{strconv.Itoa(vl) + "|" + v.Mac}
			}
		}
	}
	for _, x := range letti {
		x.vlanDelleReti(noti, nostra, func(k string, n netip.Prefix) bool {
			// chi si è sentito con un indirizzo di un'altra rete non dice niente di questa: può stare in tutte e due
			r := s.S.Mac.di(k)
			return r != nil && !r.debole() && r.IP.n() > 0 && !slices.ContainsFunc(r.IP.chiavi, func(ip string) bool { return dentro(n, ip) })
		})
		// l'apparato stesso, in ogni rete dove ha un indirizzo
		miei := map[string]bool{}
		for _, r := range x.Reti {
			p := x.porta(r.Porta)
			if p == nil || p.Mac == "" {
				continue
			}
			k := strconv.Itoa(r.Vlan) + "|" + p.Mac
			if l := noti[p.Mac]; len(x.Reti) == 1 && len(l) > 0 {
				k = l[0]
			}
			v, m := divisa(k)
			q, nuovo := s.rec(intero(v), m)
			if nuovo {
				q.Tabella = t
				noti[m] = append(noti[m], k)
			}
			if !q.IP.ha(r.IP) && q.IP.n() < 64 {
				q.IP.metti(r.IP, &vistoIP{Primo: t, Ultimo: t, Via: "suo"})
			}
			miei[k] = true
		}
		// chi il router conosce: gli apparati delle altre reti da qui non si sentono
		for _, v := range x.arp {
			vl, ok := x.vlanDi(v.ip)
			k := strconv.Itoa(vl) + "|" + v.mac
			l := noti[v.mac]
			switch {
			case len(l) == 0 && !ok:
				continue
			case len(l) == 0:
				r, _ := s.rec(vl, v.mac)
				r.Tabella = t
				noti[v.mac] = []string{k}
			case !ok:
				k = l[0]
			case !slices.Contains(l, k):
				// il router dice in quale rete sta: un altro posto vale solo se lì lo si è sentito
				if r := s.S.Mac.di(l[0]); len(l) == 1 && r != nil && r.debole() && r.IP.n() == 0 {
					s.sposta(l[0], k)
					noti[v.mac] = []string{k}
					break
				}
				r, _ := s.rec(vl, v.mac)
				r.Tabella = t
				noti[v.mac] = append(l, k)
			}
			if r := s.S.Mac.di(k); r != nil && !r.IP.ha(v.ip) && r.IP.n() < 64 {
				r.IP.metti(v.ip, &vistoIP{Primo: t, Ultimo: t, Via: "router"})
			}
		}
		// nome e modello vanno anche sull'apparato
		for _, k := range s.S.Mac.chiavi {
			r, m := s.S.Mac.m[k], k[strings.Index(k, "|")+1:]
			if miei[k] || m == x.Mac && m != "" || r.IP.ha(x.IP) || slices.ContainsFunc(x.Altri, r.IP.ha) {
				s.info(r, "nome", x.Nome)
				s.info(r, "modello", x.Modello)
				if len(x.Visti) > 0 || len(x.Reti) > 1 {
					s.info(r, "ponte", "read via SNMP")
				}
			}
		}
	}
	s.riordinaReti(false)
	if len(letti) > 0 {
		s.evento(plurale(len(letti), "switch")+" read", "")
	}
}

// --- deduzioni ---

// attacco: dove è attaccato un apparato.
type attacco struct {
	Switch string `json:"switch"`
	Porta  string `json:"porta"`
	Vlan   int    `json:"vlan"`
	Con    int    `json:"con"`    // quanti altri indirizzi sulla stessa porta
	Dietro string `json:"dietro"` // il vicino che si annuncia su quella porta
	Da     string `json:"da,omitempty"`
	Certo  bool   `json:"certo"`
}

type portaVista struct {
	portaSwitch
	Vicino   string   `json:"vicino"`
	VicinoP  string   `json:"vicino_porta"`
	Verso    int      `json:"verso"` // un altro switch letto, -1 se nessuno
	Apparati []string `json:"apparati"`
	Quanti   int      `json:"quanti"`
	Male     bool     `json:"male"`
	Posto    *posto   `json:"posto,omitempty"` // dove sta sul frontale, se è una presa vera
	Capo     string   `json:"capo,omitempty"`  // di più apparati, quello a cui è attaccato il cavo
	Perche   string   `json:"perche,omitempty"`
	Ignoto   bool     `json:"ignoto,omitempty"` // dietro c'è probabilmente uno switch che nessuno annuncia
	Come     []string `json:"come,omitempty"`   // da cosa si sa chi c'è
}

type switchVisto struct {
	ID         string            `json:"id"`
	IP         string            `json:"ip"`
	Nome       string            `json:"nome"`
	Modello    string            `json:"modello"`
	Come       string            `json:"snmp,omitempty"`
	Ora        float64           `json:"ora"`
	Porte      []portaVista      `json:"porte"`
	Reti       []reteSwitch      `json:"reti,omitempty"`
	Annunciato bool              `json:"annunciato,omitempty"`
	IPVicino   bool              `json:"ip_vicino,omitempty"` // indirizzo dedotto, non annunciato
	Errori     *letturaErrori    `json:"controllo_errori,omitempty"`
	Dietro     []string          `json:"dietro,omitempty"`    // apparati che stanno da qualche parte dietro di lui
	SenzaMac   bool              `json:"senza_mac,omitempty"` // non dice su quale porta vede gli indirizzi
	NomiVlan   map[string]string `json:"nomi_vlan,omitempty"`
	PoeMax     int               `json:"poe_max,omitempty"`
	PoeUsati   int               `json:"poe_usati,omitempty"`
}

type cavo struct {
	A      int    `json:"a"`
	B      int    `json:"b"` // -1: apparato che non abbiamo letto
	NomeB  string `json:"nome_b"`
	PortaA string `json:"porta_a"`
	PortaB string `json:"porta_b"`
	Mbit   int    `json:"mbit"`
	Da     string `json:"da"`
	ia, ib int
}

func (x *switchLetto) logica(i int) int {
	if p := x.porta(i); p != nil && p.Fascio != 0 {
		return p.Fascio
	}
	return i
}

// fisica: una porta vera, non una VLAN o un ponte costruiti sopra. Le virtuali ripetono l'indirizzo di un'altra o non hanno velocità.
func (x *switchLetto) fisica(i int) bool {
	p := x.porta(i)
	return p != nil && !reVirtuale.MatchString(p.Nome)
}

var reVirtuale = regexp.MustCompile(`(?i)^(vl|br|bond|wg|lo)[-_0-9]|vlan|bridge|loopback|tunnel`)

func (x *switchLetto) nomePorta(i int) string {
	if p := x.porta(i); p != nil {
		return p.Nome
	}
	return "?"
}

func (a *analisi) cablaggio() ([]switchVisto, []cavo) {
	sw := slices.Concat(a.letti, a.annunciati)
	if len(sw) == 0 {
		return []switchVisto{}, []cavo{}
	}
	suo, perIP, perNome := map[string]int{}, map[string]int{}, map[string]int{}
	for i, x := range sw {
		for _, p := range x.Porte {
			if p.Mac != "" {
				if j, ok := suo[p.Mac]; ok && j != i {
					suo[p.Mac] = -1 // lo stesso indirizzo su due switch non identifica nessuno
				} else {
					suo[p.Mac] = i
				}
			}
		}
		if x.IP != "" {
			perIP[x.IP] = i
		}
		for _, ip := range x.Altri {
			perIP[ip] = i
		}
		for _, r := range x.Reti {
			if j, ok := perIP[r.IP]; !ok {
				perIP[r.IP] = i
			} else if j != i && r.IP != sw[max(j, 0)].IP {
				perIP[r.IP] = -1 // lo stesso indirizzo di fabbrica su due apparati
			}
		}
		if n := strings.ToLower(x.Nome); n != "" {
			if _, ok := perNome[n]; ok {
				perNome[n] = -1
			} else {
				perNome[n] = i
			}
		}
	}
	for i, x := range sw {
		if x.Mac != "" {
			suo[x.Mac] = i
		}
	}
	// lo switch a cui siamo attaccati: se gli altri non vedono lui vedono noi, e la strada è la stessa
	nostro := -1
	if a.S.Mio != "" {
		for i, x := range sw {
			if x.qui != "" && len(x.Visti) == 0 {
				if nostro >= 0 {
					nostro = -1
					break
				}
				nostro = i
			}
		}
		if _, ok := suo[a.S.Mio]; nostro >= 0 && !ok {
			suo[a.S.Mio] = nostro
		} else {
			nostro = -1
		}
	}
	chi := func(v vicinoSwitch) int {
		if j, ok := suo[v.Mac]; ok && v.Mac != "" && j >= 0 {
			return j
		}
		if j, ok := perIP[v.IP]; ok && j >= 0 {
			return j
		}
		if j, ok := perNome[strings.ToLower(v.Nome)]; ok {
			return j
		}
		return -1
	}

	// verso quale switch porta ogni porta, secondo le tabelle e secondo gli annunci
	verso := make([]map[int]map[int]bool, len(sw)) // switch → porta logica → switch visti da lì
	macPorta := make([]map[int]map[string]bool, len(sw))
	segna := func(i, p, j int) {
		if verso[i][p] == nil {
			verso[i][p] = map[int]bool{}
		}
		verso[i][p][j] = true
	}
	for i, x := range sw {
		verso[i], macPorta[i] = map[int]map[int]bool{}, map[int]map[string]bool{}
		for _, v := range x.Visti {
			p := x.logica(v.Porta)
			if macPorta[i][p] == nil {
				macPorta[i][p] = map[string]bool{}
			}
			macPorta[i][p][v.Mac] = true
			if j, ok := suo[v.Mac]; ok && j >= 0 && j != i {
				segna(i, p, j)
			}
		}
		for _, v := range x.Vicini {
			if j := chi(v); j >= 0 && j != i && v.Porta != 0 {
				segna(i, x.logica(v.Porta), j)
			}
		}
	}

	// i cavi annunciati: lo stesso si vede dai due capi
	cavi := []cavo{}
	for i, x := range sw {
		for _, v := range x.Vicini {
			j := chi(v)
			if j == i || j < 0 && !v.eSwitch() {
				continue
			}
			// lo stesso cavo annunciato due volte, dalla porta e da una sua VLAN: resta la porta
			if n := slices.IndexFunc(cavi, func(q cavo) bool { return j >= 0 && v.Porta != 0 && q.A == i && q.B == j && q.ia == v.Porta }); n >= 0 {
				if q := sw[j].portaDetta(v.LoroP); q != 0 && sw[j].fisica(q) && !sw[j].fisica(cavi[n].ib) {
					cavi[n].ib, cavi[n].PortaB = q, sw[j].nomePorta(q)
				}
				continue
			}
			c := cavo{A: i, B: j, NomeB: v.Nome, Da: v.Da, ia: v.Porta, PortaA: cmp.Or(v.PortaN, x.nomePorta(v.Porta)), PortaB: cmp.Or(v.LoroP, v.LoroD)}
			if p := x.porta(v.Porta); p != nil {
				c.Mbit = p.Mbit
			}
			if j >= 0 {
				c.NomeB = cmp.Or(sw[j].Nome, sw[j].IP)
				c.ib = cmp.Or(sw[j].portaDetta(v.LoroP), sw[j].portaDetta(v.LoroD))
				if c.ib != 0 {
					c.PortaB = sw[j].nomePorta(c.ib)
				}
				if slices.ContainsFunc(cavi, func(q cavo) bool { // già visto dall'altro capo
					return q.A == j && q.B == i && (q.ib == c.ia && c.ia != 0 || q.ia == c.ib && c.ib != 0)
				}) {
					for n := range cavi { // di là era annunciato col nome di una VLAN: la porta vera la sa lui
						if q := &cavi[n]; q.A == j && q.B == i && q.ia == c.ib && c.ib != 0 && !x.fisica(q.ib) && x.fisica(c.ia) {
							q.ib, q.PortaB = c.ia, c.PortaA
						}
					}
					continue
				}
				if n := slices.IndexFunc(cavi, func(q cavo) bool { return q.A == j && q.B == i && q.ib == 0 && c.ib == 0 }); n >= 0 {
					cavi[n].ib, cavi[n].PortaB = c.ia, c.PortaA
					continue
				}
			}
			cavi = append(cavi, c)
		}
	}
	// senza annunci: due switch che si vedono, e nessun terzo che stia in mezzo
	vede := func(i, j int) int {
		for p, l := range verso[i] {
			if l[j] {
				return p
			}
		}
		return 0
	}
	for i := range sw {
		for j := i + 1; j < len(sw); j++ {
			if slices.ContainsFunc(cavi, func(c cavo) bool { return c.A == i && c.B == j || c.A == j && c.B == i }) {
				continue
			}
			p, q := vede(i, j), vede(j, i)
			if p == 0 || q == 0 {
				continue
			}
			mezzo := false
			for k := range sw {
				mezzo = mezzo || k != i && k != j && verso[i][p][k] && verso[j][q][k]
			}
			if !mezzo {
				c := cavo{A: i, B: j, NomeB: cmp.Or(sw[j].Nome, sw[j].IP), PortaA: sw[i].nomePorta(p), PortaB: sw[j].nomePorta(q), Da: "deduced from switch tables", ia: p, ib: q}
				if w := sw[i].porta(p); w != nil {
					c.Mbit = w.Mbit
				}
				cavi = append(cavi, c)
			}
		}
	}

	// chi nessuno ha letto e nessuno annuncia sul cavo: sta dietro l'ultima porta da cui lo si vede
	conTabella := func(i, p, tranne int) (si bool, senza []int) {
		for j := range verso[i][p] {
			if j == tranne {
				continue
			}
			if len(sw[j].Visti) > 0 {
				si = true
			} else {
				senza = append(senza, j)
			}
		}
		slices.Sort(senza)
		return
	}
	// attaccatoA: lo switch senza tabella che si annuncia proprio su quella porta. Tutto ciò che si vede da lì passa per lui.
	attaccatoA := func(i, p, tranne int) int {
		for _, q := range cavi {
			if q.Da[0] == 'd' {
				continue
			}
			if q.A == i && q.B >= 0 && q.B != tranne && sw[i].logica(q.ia) == p && len(sw[q.B].Visti) == 0 {
				return q.B
			}
			if q.B == i && q.A != tranne && q.ib != 0 && sw[i].logica(q.ib) == p && len(sw[q.A].Visti) == 0 {
				return q.A
			}
		}
		return -1
	}
	legato := func(j int) bool { return slices.ContainsFunc(cavi, func(c cavo) bool { return c.A == j || c.B == j }) }
	for j, y := range sw {
		if len(y.Visti) > 0 || legato(j) {
			continue
		}
		mi, mp := -1, 0
		for i := range sw {
			for _, p := range slices.Sorted(maps.Keys(verso[i])) {
				if !verso[i][p][j] {
					continue
				}
				if si, _ := conTabella(i, p, j); (!si || attaccatoA(i, p, j) >= 0) && (mi < 0 || len(macPorta[i][p]) < len(macPorta[mi][mp])) {
					mi, mp = i, p
				}
			}
		}
		if mi < 0 {
			continue
		}
		c := cavo{A: mi, B: j, NomeB: cmp.Or(y.Nome, y.IP, y.Mac), PortaA: sw[mi].nomePorta(mp), Da: "deduced from switch tables", ia: mp}
		if k := attaccatoA(mi, mp, j); k >= 0 { // sulla stessa porta c'è già un altro switch, annunciato: questo sta più in là
			c.A, c.PortaA, c.ia = k, "", 0
		}
		cavi = append(cavi, c)
	}

	// ogni apparato sta sulla porta che non porta ad altri switch, e fra quelle la meno affollata
	type posto struct{ i, p, vlan int }
	meglio := map[string]posto{}
	peso := func(q posto) int {
		n := len(macPorta[q.i][q.p])
		if si, _ := conTabella(q.i, q.p, -1); si {
			n += 1000000
		}
		return n
	}
	for i, x := range sw {
		for _, v := range x.Visti {
			q := posto{i, x.logica(v.Porta), v.Vlan}
			if m, ok := meglio[v.Mac]; !ok || peso(q) < peso(m) {
				meglio[v.Mac] = q
			}
		}
	}
	vicinoDi := func(i, p int) *vicinoSwitch {
		for n := range sw[i].Vicini {
			if v := &sw[i].Vicini[n]; v.Porta != 0 && (v.Porta == p || sw[i].logica(v.Porta) == p) {
				return v
			}
		}
		return nil
	}
	sopra, dietro := map[[2]int][]string{}, map[int][]string{}
	for _, d := range a.disp {
		if nostro >= 0 && d.Mac == a.S.Mio {
			d.Attacco = &attacco{Switch: cmp.Or(sw[nostro].Nome, sw[nostro].IP), Porta: sw[nostro].qui, Vlan: d.Vlan, Certo: true}
			if p := sw[nostro].portaDetta(sw[nostro].qui); p != 0 {
				sopra[[2]int{nostro, p}] = append(sopra[[2]int{nostro, p}], d.ID)
			} else if d.Vlan == 0 {
				dietro[nostro] = append(dietro[nostro], d.ID)
			}
			continue
		}
		m, ok := meglio[d.Mac]
		if j, e := suo[d.Mac]; !ok || e && j >= 0 {
			continue
		}
		x := sw[m.i]
		d.Attacco = &attacco{Switch: cmp.Or(x.Nome, x.IP), Porta: x.nomePorta(m.p), Vlan: m.vlan, Con: len(macPorta[m.i][m.p]) - 1, Certo: len(verso[m.i][m.p]) == 0}
		if v := vicinoDi(m.i, m.p); v != nil && v.Mac != d.Mac && !slices.Contains(d.IP, v.IP) && !strings.EqualFold(v.Nome, d.Nome) {
			d.Attacco.Dietro = v.Nome
		}
		dopo := attaccatoA(m.i, m.p, -1)
		if si, senza := conTabella(m.i, m.p, -1); dopo < 0 && !si && len(senza) == 1 {
			dopo = senza[0]
		}
		// se su quella porta si annuncia un altro (un server con le sue macchine virtuali), gli apparati sono suoi
		if slices.ContainsFunc(x.Vicini, func(v vicinoSwitch) bool { return v.Porta == m.p && !v.eSwitch() }) {
			dopo = -1
		}
		if dopo >= 0 && d.Mac != sw[dopo].Mac {
			d.Attacco.Dietro = cmp.Or(sw[dopo].Nome, sw[dopo].IP)
			dietro[dopo] = append(dietro[dopo], d.ID)
		}
		if d.Attacco.Certo {
			sopra[[2]int{m.i, m.p}] = append(sopra[[2]int{m.i, m.p}], d.ID)
		}
	}

	// dove lo switch non dice gli indirizzi vale la porta trovata col traffico, se non porta a un altro switch
	colTraffico := map[[2]int]bool{}
	for i, x := range sw {
		for _, t := range x.Trovati {
			p := x.logica(t.Porta)
			if j, e := suo[t.Mac]; e && j >= 0 || len(x.Visti) > 0 || len(verso[i][p]) > 0 || slices.ContainsFunc(cavi, func(c cavo) bool {
				return c.A == i && c.B >= 0 && x.logica(c.ia) == p && c.ia != 0 || c.B == i && x.logica(c.ib) == p && c.ib != 0
			}) {
				continue
			}
			for _, d := range a.disp {
				if d.Mac != t.Mac || d.Attacco != nil && d.Attacco.Certo {
					continue
				}
				d.Attacco = &attacco{Switch: cmp.Or(x.Nome, x.IP), Porta: x.nomePorta(p), Vlan: d.Vlan, Certo: true, Da: map[bool]string{true: "traffic test", false: "traffic test, likely"}[t.Certo]}
				for j := range dietro {
					dietro[j] = slices.DeleteFunc(dietro[j], func(id string) bool { return id == d.ID })
				}
				sopra[[2]int{i, p}], colTraffico[[2]int{i, p}] = append(sopra[[2]int{i, p}], d.ID), true
			}
		}
	}

	out := []switchVisto{}
	for i, x := range sw {
		w := switchVisto{Come: x.Come, SenzaMac: !x.Annunciato && len(x.Visti) == 0, NomiVlan: x.NomiVlan, PoeMax: x.PoeMax, PoeUsati: x.PoeUsati, IP: x.IP, Nome: x.Nome, Modello: x.Modello, Ora: x.Ora, Porte: []portaVista{}, Reti: slices.Clone(x.Reti), Annunciato: x.Annunciato, IPVicino: x.ipVicino, Dietro: dietro[i], Errori: x.Errori}
		if d := a.perIP["|"+x.IP]; d != nil {
			w.ID = d.ID
		}
		prese := x.prese()
		for _, p := range x.Porte {
			q := portaVista{portaSwitch: p, Verso: -1, Apparati: append([]string{}, sopra[[2]int{i, p.I}]...), Quanti: len(macPorta[i][p.I])}
			if v := vicinoDi(i, p.I); v != nil {
				q.Vicino, q.VicinoP, q.Verso = v.Nome, cmp.Or(v.LoroP, v.LoroD), chi(*v)
			}
			for _, c := range cavi {
				if c.A == i && c.ia == p.I && c.B >= 0 {
					q.Verso, q.Vicino, q.VicinoP = c.B, c.NomeB, c.PortaB
				} else if c.B == i && c.ib == p.I {
					q.Verso, q.Vicino, q.VicinoP = c.A, cmp.Or(sw[c.A].Nome, sw[c.A].IP), c.PortaA
				}
			}
			a.chiCe(&q, vicinoDi(i, p.I), colTraffico[[2]int{i, p.I}])
			q.Male = p.Errori >= 100 && float64(p.Errori) > float64(p.Pacch)*0.001
			if o, ok := prese[p.I]; ok {
				q.Posto = &o
			}
			w.Porte = append(w.Porte, q)
		}
		out = append(out, w)
	}
	return out, cavi
}

func (a *analisi) avvisiSwitch(sw []switchVisto, cavi []cavo) (out []avviso) {
	id := func(i int) *string {
		if sw[i].ID == "" {
			return nil
		}
		return &sw[i].ID
	}
	for i, x := range sw {
		guardate := map[int]bool{} // dove si è misurato vale la misura, non il totale di sempre
		if x.Errori != nil {
			for _, p := range x.Porte {
				guardate[p.I] = true
			}
			for _, p := range x.Errori.Porte {
				if len(p.Voci) == 0 { // solo in un file rovinato
					continue
				}
				if v := p.Voci[0]; v.Grave {
					out = append(out, avviso{Testo: fmt.Sprintf("%s, port %s: %s errors are increasing, %d in %d seconds", cmp.Or(x.Nome, x.IP), p.Nome, v.Tipo, v.Piu, x.Errori.Secondi), Grave: true, Chiave: id(i)})
				}
			}
		}
		for _, p := range x.Porte {
			if p.Male && !guardate[p.I] {
				out = append(out, avviso{Testo: fmt.Sprintf("%s, port %s: %d errors, check the cable or the network card", cmp.Or(x.Nome, x.IP), p.Nome, p.Errori), Grave: p.Errori >= 10000, Chiave: id(i)})
			}
		}
	}
	for _, c := range cavi {
		if c.B >= 0 && c.Mbit > 0 && c.Mbit < 1000 {
			out = append(out, avviso{Testo: fmt.Sprintf("Slow link between %s and %s: %d Mbit/s", cmp.Or(sw[c.A].Nome, sw[c.A].IP), c.NomeB, c.Mbit), Grave: true, Chiave: id(c.A)})
		} else if c.B < 0 {
			out = append(out, avviso{Testo: fmt.Sprintf("%s is connected to %s but was not read", c.NomeB, cmp.Or(sw[c.A].Nome, sw[c.A].IP)), Chiave: id(c.A)})
		}
	}
	return
}
