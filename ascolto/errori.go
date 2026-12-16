package main

// Errori delle porte di uno switch, divisi per tipo (SNMP, sola lettura). I contatori partono dall'accensione dello switch: un numero alto può
// essere roba vecchia. Si legge due volte, a distanza di tempo, e conta soprattutto ciò che cresce nel mezzo.
// Fonti: IF-MIB, EtherLike-MIB, RMON e la tabella propria dei MikroTik. Se due fonti contano la stessa cosa vale la più alta, mai la somma.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	oDot3 = "1.3.6.1.2.1.10.7.2.1."
	oRMON = "1.3.6.1.2.1.16.1.1.1."
	oMK   = "1.3.6.1.4.1.14988.1.1.14.1.1."
)

const (
	guastoFisico = iota // cavo, connettore, modulo, scheda
	guastoDuplex
	guastoAltro // scarti e simili: di solito il cavo non c'entra
	soloNumero  // non è un errore per forza
)

type tipoErrore struct {
	Sigla, Nome string
	classe      int
	dot3, rmon  []string // colonne da sommare dentro la stessa fonte
	mk, ifm     []string
	causa       string
}

const (
	causaCavo  = "Likely the cable, a connector, the SFP module or the network card at the other end"
	causaPiena = "Likely a busy port or full queues, usually not the cable"
	causaMTU   = "Likely a different MTU (jumbo frames) at the two ends"
	causaDup   = "Likely a duplex mismatch: one end full, the other half"
)

var tipiErrore = []tipoErrore{
	{"crc", "CRC / FCS", guastoFisico, []string{"3"}, []string{"8"}, []string{"45", "87"}, nil, causaCavo},
	{"align", "Alignment", guastoFisico, []string{"2"}, nil, []string{"46"}, nil, causaCavo},
	{"symbol", "Symbols / carrier", guastoFisico, []string{"18"}, nil, []string{"52", "53"}, nil, causaCavo},
	{"short", "Fragments / too short", guastoFisico, nil, []string{"9", "11"}, []string{"33", "47"}, nil, causaCavo + ", or a duplex mismatch"},
	{"jabber", "Jabber", guastoFisico, nil, []string{"12"}, []string{"54"}, nil, "Likely a faulty network card at the other end"},
	{"late", "Late collisions", guastoDuplex, []string{"8"}, nil, []string{"82"}, nil, causaDup},
	{"excess", "Excessive collisions", guastoDuplex, []string{"9"}, nil, []string{"77"}, nil, causaDup},
	{"long", "Too long", guastoAltro, []string{"13"}, []string{"10"}, []string{"41"}, nil, causaMTU},
	{"intern", "Internal to the switch", guastoAltro, []string{"10", "16"}, nil, []string{"75"}, nil, "Likely the switch itself: its hardware or its software"},
	{"indisc", "Discarded on arrival", guastoAltro, nil, nil, []string{"55", "48"}, []string{"13"}, "Often traffic of a VLAN not allowed on this port, or a busy switch. Usually not the cable"},
	{"outdisc", "Discarded on departure", guastoAltro, nil, nil, []string{"85"}, []string{"19"}, causaPiena},
	{"coll", "Collisions", soloNumero, []string{"4", "5"}, []string{"13"}, []string{"83"}, nil, "Normal in half duplex: check that both ends negotiate full duplex"},
	{"down", "Link drops", soloNumero, nil, nil, []string{"90"}, nil, "Cable, power, or the device was turned off and on"},
}

// voceErrore: un tipo di errore su una porta.
type voceErrore struct {
	Tipo  string  `json:"tipo"`
	Tot   uint64  `json:"tot"` // dall'accensione, o dall'ultimo azzeramento
	Piu   uint64  `json:"piu"` // cresciuto mentre si guardava
	Per   float64 `json:"per"` // quota sui pacchetti, in percento: di adesso se cresce, altrimenti di sempre
	Causa string  `json:"causa"`
	Grave bool    `json:"grave"` // cresce ed è un guasto
}

type erroriPorta struct {
	I       int          `json:"i"`
	Nome    string       `json:"nome"`
	Voci    []voceErrore `json:"voci"`
	Cresce  bool         `json:"cresce"`
	Duplex  string       `json:"duplex,omitempty"`
	Impegno int          `json:"impegno"` // percento della velocità, nel verso più carico, media della misura
}

// letturaErrori resta nel file salvato.
type letturaErrori struct {
	Ora     float64       `json:"ora"`
	Secondi int           `json:"secondi"`
	Acceso  uint64        `json:"acceso"` // secondi dall'ultima accensione
	Porte   []erroriPorta `json:"porte"`  // solo quelle con qualcosa da dire
	Sane    int           `json:"sane"`
	Mancano []string      `json:"mancano"` // tipi che lo switch non conta
	Riparti bool          `json:"ripartito,omitempty"`
}

type contatore struct {
	n  uint64
	c  bool // contatore a 32 bit: oltre i quattro miliardi ricomincia
	si bool
}

// cresciuto: quanto è aumentato. Se è sceso, o ha fatto il giro o è stato azzerato.
func (b contatore) cresciuto(a contatore) uint64 {
	if !a.si {
		return 0
	}
	if b.n >= a.n {
		return b.n - a.n
	}
	if b.c && a.n > 1<<31 {
		return b.n + 1<<32 - a.n
	}
	return b.n
}

// numPorta: ciò che arriva dalla rete può non essere un numero, e allora non è nessuna porta.
func numPorta(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return -1
	}
	return n
}

type colonne map[string]map[int]contatore // OID della colonna → numero di porta → valore

type scattoErrori struct {
	ora    time.Time
	acceso uint64
	col    colonne
}

func (x scattoErrori) di(oid string, i int) contatore { return x.col[oid][i] }

type lettoreErrori struct {
	s         *snmp
	nomi      map[string]int // nome → numero di porta: la tabella MikroTik può averne di suoi
	rmon      map[string]int
	mk        map[string]int
	colonneOK []string // le colonne da leggere a ogni giro
}

func (l *lettoreErrori) legge(ctx context.Context, oid string) (map[string]voce, error) {
	v, err := l.s.colonna(ctx, oid)
	m := map[string]voce{}
	for _, q := range v {
		m[q.idx] = q
	}
	return m, err
}

// prepara: che porta è ogni riga delle tabelle che le numerano a modo loro.
func (l *lettoreErrori) prepara(ctx context.Context) error {
	l.rmon, l.mk = map[string]int{}, map[string]int{}
	r, err := l.legge(ctx, oRMON+"2")
	if err != nil {
		return err
	}
	for k, v := range r {
		if n, ok := strings.CutPrefix(testoOID(v.b), oIF+"1."); ok {
			l.rmon[k] = numPorta(n)
		}
	}
	m, err := l.legge(ctx, oMK+"2")
	if err != nil {
		return err
	}
	for k, v := range m {
		if i, ok := l.nomi[v.testo()]; ok {
			l.mk[k] = i
		}
	}
	var tutte []string
	for _, t := range tipiErrore {
		for _, c := range t.dot3 {
			tutte = append(tutte, oDot3+c)
		}
		for _, c := range t.ifm {
			tutte = append(tutte, oIF+c)
		}
		for _, c := range t.rmon {
			if len(l.rmon) > 0 {
				tutte = append(tutte, oRMON+c)
			}
		}
		for _, c := range t.mk {
			if len(l.mk) > 0 {
				tutte = append(tutte, oMK+c)
			}
		}
	}
	// errori in tutto, ultimo cambio di stato, duplex, pacchetti e byte nei due versi
	l.colonneOK = append(tutte, oIF+"14", oIF+"20", oIF+"9", oDot3+"19", oIF+"11", oIF+"17",
		oIFX+"7", oIFX+"8", oIFX+"9", oIFX+"11", oIFX+"12", oIFX+"13", oIFX+"6", oIFX+"10")
	return nil
}

func (l *lettoreErrori) scatta(ctx context.Context) (x scattoErrori, err error) {
	x = scattoErrori{ora: time.Now(), col: colonne{}}
	if v, e := l.s.uno(ctx, "1.3.6.1.2.1.1.3.0"); e == nil {
		x.acceso = v.numero() / 100
	}
	for _, oid := range l.colonneOK {
		m, err := l.legge(ctx, oid)
		if err != nil {
			return x, err
		}
		c := map[int]contatore{}
		for k, v := range m {
			i, ok := numPorta(k), true
			if strings.HasPrefix(oid, oRMON) {
				i, ok = l.rmon[k]
			} else if strings.HasPrefix(oid, oMK) {
				i, ok = l.mk[k]
			}
			if ok {
				c[i] = contatore{v.numero(), v.tipo == 0x41, true}
			}
		}
		x.col[oid] = c
	}
	return x, nil
}

// conta: un tipo di errore su una porta, dalla fonte che ne ha visti di più.
func (t tipoErrore) conta(a, b scattoErrori, i int) (tot, piu uint64, si bool) {
	for base, l := range map[string][]string{oDot3: t.dot3, oRMON: t.rmon, oMK: t.mk, oIF: t.ifm} {
		var n, d uint64
		for _, c := range l {
			if q := b.di(base+c, i); q.si {
				si = true
				n += q.n
				d += q.cresciuto(a.di(base+c, i))
			}
		}
		tot, piu = max(tot, n), max(piu, d)
	}
	return
}

func somma(a, b scattoErrori, i int, oid ...string) (tot, piu uint64) {
	for _, o := range oid {
		q := b.di(o, i)
		tot += q.n
		piu += q.cresciuto(a.di(o, i))
	}
	return
}

func quota(n, su uint64) float64 {
	if n == 0 {
		return 0
	}
	return 100 * float64(n) / float64(max(su, n))
}

// giudica confronta le due letture. «Virtuali» sono le porte che non hanno un cavo: ponti, VLAN, gruppi.
func giudica(x *switchLetto, a, b scattoErrori, virtuali map[int]bool) *letturaErrori {
	out := &letturaErrori{Ora: float64(b.ora.Unix()), Secondi: int(b.ora.Sub(a.ora).Seconds() + .5), Acceso: b.acceso, Porte: []erroriPorta{}, Mancano: []string{}}
	if b.acceso < a.acceso { // riacceso durante la misura: i conti di prima non valgono più
		out.Riparti = true
		a.col = b.col
	}
	conosce := map[string]bool{}
	veloci := 0
	for _, p := range x.Porte {
		if p.Accesa && p.Mbit >= 1000 && !virtuali[p.I] {
			veloci++
		}
	}
	for _, p := range x.Porte {
		if virtuali[p.I] {
			continue
		}
		e := erroriPorta{I: p.I, Nome: p.Nome, Voci: []voceErrore{}}
		pt, pd := somma(a, b, p.I, oIFX+"7", oIFX+"8", oIFX+"9", oIFX+"11", oIFX+"12", oIFX+"13")
		if pt == 0 {
			pt, pd = somma(a, b, p.I, oIF+"11", oIF+"17")
		}
		if p.Accesa && p.Mbit > 0 && out.Secondi > 0 {
			_, in := somma(a, b, p.I, oIFX+"6")
			_, fuori := somma(a, b, p.I, oIFX+"10")
			e.Impegno = int(min(100, float64(max(in, fuori))*8/float64(out.Secondi)/float64(p.Mbit)/1e4))
		}
		if p.Accesa {
			e.Duplex = map[uint64]string{2: "half", 3: "full"}[b.di(oDot3+"19", p.I).n]
		}
		var detti, dettiPiu uint64
		metti := func(nome, causa string, classe int, tot, piu uint64) {
			v := voceErrore{Tipo: nome, Tot: tot, Piu: piu, Per: quota(tot, pt), Causa: causa}
			if piu > 0 {
				v.Per = quota(piu, pd)
				v.Grave = classe <= guastoDuplex
			} else if classe == soloNumero || v.Per < 0.001 && (classe == guastoAltro || tot < 100) {
				return // pochi e fermi: nessuno ci deve guardare
			}
			if classe == soloNumero && nome != "Link drops" && e.Duplex == "full" {
				return
			}
			e.Cresce = e.Cresce || v.Grave || piu > 0 && nome == "Link drops"
			e.Voci = append(e.Voci, v)
		}
		for _, t := range tipiErrore {
			tot, piu, si := t.conta(a, b, p.I)
			if t.Sigla == "crc" { // RMON conta insieme CRC e allineamento
				if al, dal, _ := tipiErrore[1].conta(a, b, p.I); b.di(oDot3+"3", p.I).n+al >= tot && b.di(oDot3+"3", p.I).si {
					_, d := somma(a, b, p.I, oDot3+"3")
					tot, piu = b.di(oDot3+"3", p.I).n, max(d, piu-min(piu, dal))
				}
			}
			if t.Sigla == "down" { // chi non le conta dice almeno quando è cambiato lo stato l'ultima volta
				if c, d := a.di(oIF+"9", p.I), b.di(oIF+"9", p.I); c.si && d.si && d.n != c.n && !out.Riparti && piu == 0 {
					piu, tot = 1, max(tot, 1)
				}
			}
			if si {
				conosce[t.Sigla] = true
			}
			if tot == 0 && piu == 0 {
				continue
			}
			if t.classe <= guastoDuplex || t.Sigla == "long" || t.Sigla == "intern" {
				detti, dettiPiu = detti+tot, dettiPiu+piu
			}
			causa := t.causa
			if t.Sigla == "outdisc" && piu > 0 && out.Secondi > 0 {
				if e.Impegno < 50 {
					causa = "Likely short bursts that fill the queue, usually not the cable"
				}
				causa += fmt.Sprintf(" (port %d%% busy on average while measuring)", e.Impegno)
			}
			if (t.Sigla == "crc" || t.Sigla == "short") && e.Duplex == "half" {
				causa = causaDup
			}
			metti(t.Nome, causa, t.classe, tot, piu)
		}
		// errori contati nel totale ma non in un tipo: si dice, non si indovina
		if tot, piu := somma(a, b, p.I, oIF+"14", oIF+"20"); tot > detti {
			metti("Type not given", "The switch counts them without saying which kind. "+causaCavo, guastoFisico, tot-detti, piu-min(piu, dettiPiu))
		}
		if e.Duplex == "half" {
			e.Voci = append(e.Voci, voceErrore{Tipo: "Half duplex", Causa: "Wrong negotiation, a fixed speed at one end, or a very old device"})
		}
		if p.Accesa && p.Mbit > 0 && p.Mbit <= 100 && veloci > 0 {
			e.Voci = append(e.Voci, voceErrore{Tipo: fmt.Sprintf("Slow: %d Mbit/s", p.Mbit), Causa: "Cable with a broken pair, or a device that only supports this speed"})
		}
		if len(e.Voci) == 0 {
			out.Sane++
			continue
		}
		// prima ciò che cresce
		slices.SortStableFunc(e.Voci, func(x, y voceErrore) int { return cmp.Compare(y.peso(), x.peso()) })
		out.Porte = append(out.Porte, e)
	}
	slices.SortStableFunc(out.Porte, func(x, y erroriPorta) int { return cmp.Compare(y.Voci[0].peso(), x.Voci[0].peso()) })
	for _, t := range tipiErrore {
		if !conosce[t.Sigla] {
			out.Mancano = append(out.Mancano, t.Nome)
		}
	}
	return out
}

// peso: prima i guasti che crescono, poi gli altri che crescono, poi quelli fermi.
func (v voceErrore) peso() float64 {
	switch {
	case v.Grave:
		return 1000 + v.Per
	case v.Piu > 0:
		return 500 + v.Per
	case v.Tot > 0:
		return 100 + v.Per
	}
	return 0
}

// misuraErrori: prima lettura, attesa, seconda lettura. Fermata a metà, confronta fin dove è arrivata.
func misuraErrori(ctx context.Context, s *snmp, x *switchLetto, attesa time.Duration, passo func(secondi int)) (*letturaErrori, error) {
	l := &lettoreErrori{s: s, nomi: map[string]int{}}
	for _, p := range x.Porte {
		l.nomi[p.Nome] = p.I
		l.nomi[p.Descr] = p.I
	}
	tipi, err := l.legge(ctx, oIF+"3")
	if err != nil {
		return nil, err
	}
	virtuali := map[int]bool{}
	for k, v := range tipi {
		// 24 interna, 53 virtuale, 131 tunnel, 135 e 136 VLAN, 161 gruppo di porte, 209 ponte, 1 altro
		virtuali[numPorta(k)] = slices.Contains([]uint64{1, 24, 53, 131, 135, 136, 161, 209}, v.numero())
	}
	if err := l.prepara(ctx); err != nil {
		return nil, err
	}
	a, err := l.scatta(ctx)
	if err != nil {
		return nil, err
	}
	fine := time.NewTimer(attesa)
	defer fine.Stop()
	giro := time.NewTicker(time.Second)
	defer giro.Stop()
attendi:
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-giro.C:
			passo(int(time.Since(a.ora).Seconds()))
		case <-fine.C:
			break attendi
		}
	}
	b, err := l.scatta(ctx)
	if err != nil {
		return nil, err
	}
	return giudica(x, a, b, virtuali), nil
}

// controllaErrori è il comando della pagina. Uno switch mai letto si legge prima, così le porte hanno già i loro apparati.
func (s *sessione) controllaErrori(porta, indirizzo, com string, secondi int) error {
	ip := strings.TrimSpace(indirizzo)
	if a, err := netip.ParseAddr(ip); err != nil || !a.Is4() || !interno(ip) {
		return fmt.Errorf("'%s' is not an internal network address", taglia(ip, 40))
	}
	if com = strings.TrimSpace(com); com == "" {
		return errors.New("enter the read-only SNMP community")
	}
	if secondi < 10 || secondi > 3600 {
		return errors.New("choose between 10 seconds and one hour")
	}
	s.Lock()
	defer s.Unlock()
	if err := s.stessoPosto(""); err != nil {
		return err
	}
	s.stato.Lock()
	vuoto := s.stato.S.Mac.n() == 0
	s.stato.Unlock()
	if vuoto && !s.vivo() { // ci si può collegare subito allo switch, senza ascoltare prima
		s.stato, s.dir, s.porta, s.errore, s.numero = nuovoStato("port errors "+ip), "", porta, "", s.numero+1
		s.stato.S.Gateway, s.stato.S.Mio = gatewayLocale(porta), macDi(porta)
	}
	s.comincia(controllo{Cosa: "Check port errors", Dove: ip, Con: "SNMP", Quanti: secondi}, func(ctx context.Context, a *attivita, st *stato) error {
		st.Lock()
		x := st.S.switchCon(ip)
		st.Unlock()
		if x == nil {
			letto, err := leggiSwitch(ctx, ip, com)
			if err != nil {
				return spiegaSNMP(err)
			}
			st.aggiungiSwitch([]*switchLetto{letto})
			x = letto
		}
		c, err := trovaStrada(ctx, ip, com)
		if err != nil {
			return spiegaSNMP(err)
		}
		defer c.c.Close()
		e, err := misuraErrori(ctx, c, x, time.Duration(secondi)*time.Second, func(n int) { s.avanza(a, min(n, secondi), 0) })
		if err != nil {
			return spiegaSNMP(err)
		}
		n := 0
		for _, p := range e.Porte {
			if p.Cresce {
				n++
			}
		}
		s.avanza(a, secondi, n)
		st.Lock()
		if q := st.S.switchCon(ip); q != nil {
			q.Errori = e
		}
		st.segna(e.Ora)
		st.Unlock()
		return nil
	})
	return nil
}

func spiegaSNMP(err error) error {
	if errors.Is(err, errRifiuta) {
		return errors.New("SNMP is on but the switch did not answer this community: wrong community, version 2c not allowed, or this computer's address not accepted")
	}
	if errors.Is(err, errMuto) {
		return errors.New("the switch did not reply: SNMP is off, or this computer is not allowed to read")
	}
	return err
}

// switchCon: lo switch letto che risponde a quell'indirizzo, anche se ne ha più d'uno.
func (d *dati) switchCon(ip string) *switchLetto {
	for _, k := range d.Switch.tutte() {
		x := d.Switch.m[k]
		if x.IP == ip || slices.Contains(x.Altri, ip) || slices.ContainsFunc(x.Reti, func(r reteSwitch) bool { return r.IP == ip }) {
			return x
		}
	}
	return nil
}

var titoliErrori = []string{"Switch", "Port", "Error type", "While measuring", "Since the switch started", "% of packets", "Likely cause"}

func righeErrori(x switchVisto) (r [][]string) {
	if x.Errori == nil {
		return nil
	}
	for _, p := range x.Errori.Porte {
		for _, v := range p.Voci {
			r = append(r, []string{cmp.Or(x.Nome, x.IP), p.Nome, v.Tipo, strconv.FormatUint(v.Piu, 10), strconv.FormatUint(v.Tot, 10), strconv.FormatFloat(v.Per, 'f', 4, 64), v.Causa})
		}
	}
	return
}
