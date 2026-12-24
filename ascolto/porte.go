package main

// Cosa c'è su ogni porta di uno switch: le letture in più (stato, VLAN col tag, PoE, traffico), chi sta davanti quando su una porta
// ci sono più apparati, e «Find the port» per gli switch che non dicono su quale porta vedono gli indirizzi.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	oPoE  = "1.3.6.1.2.1.105.1."
	oPoMK = "1.3.6.1.4.1.14988.1.1.15.1.1."
)

// wattDi: chi dice quanto consuma ogni porta, in milliwatt. Lo standard non lo prevede: ogni marca ha la sua tabella.
var wattDi = []string{"1.3.6.1.4.1.9.9.402.1.2.1.10", "1.3.6.1.4.1.4413.1.1.15.1.1.1.2", "1.3.6.1.4.1.4526.10.15.1.1.1.2"}

// attesaTraffico: quanto devono distare almeno le due letture del traffico. Nelle prove si accorcia.
var attesaTraffico = 3 * time.Second

type byteVisti struct {
	ora    time.Time
	dentro map[string]voce
	fuori  map[string]voce
}

// dettagliPorte aggiunge ciò che non serve per i cavi. Chi non risponde qui non butta la lettura già fatta.
func (x *switchLetto) dettagliPorte(ctx context.Context, s *snmp, ponte map[string]voce, prima byteVisti) {
	muto := false
	per := func(oid string) map[string]voce {
		m := map[string]voce{}
		if !muto {
			l, err := s.colonna(ctx, oid)
			if muto = err != nil; muto {
				return m
			}
			for _, q := range l {
				m[q.idx] = q
			}
		}
		return m
	}
	ammin, cambio, duplex := per(oIF+"7"), per(oIF+"9"), per(oDot3+"19")
	var acceso uint64
	if v, err := s.uno(ctx, "1.3.6.1.2.1.1.3.0"); err == nil {
		acceso = v.numero()
	}
	diversi := map[uint64]bool{}
	for _, v := range cambio {
		diversi[v.numero()] = true
	}
	adesso := float64(time.Now().Unix())
	for i := range x.Porte {
		p := &x.Porte[i]
		k := strconv.Itoa(p.I)
		p.Spenta = ammin[k].numero() == 2
		// tutte uguali: lo switch non tiene il conto, e «da sempre» sarebbe inventato
		if v, ok := cambio[k]; ok && len(diversi) > 1 && acceso > 0 && v.numero() <= acceso {
			p.Da = adesso - float64((acceso-v.numero())/100)
		}
		if p.Accesa {
			p.Duplex = map[uint64]string{2: "half", 3: "full"}[duplex[k].numero()]
		}
	}
	x.vlanDelTag(per, ponte)
	x.poe(per)
	if len(prima.fuori) == 0 || muto {
		return
	}
	select {
	case <-time.After(attesaTraffico - time.Since(prima.ora)):
	case <-ctx.Done():
		return
	}
	dopo := leggiByte(per)
	if t := dopo.ora.Sub(prima.ora).Seconds(); t > 0 && !muto {
		for i := range x.Porte {
			p := &x.Porte[i]
			k := strconv.Itoa(p.I)
			if a, b := prima.dentro[k].numero(), dopo.dentro[k].numero(); b >= a {
				p.Entra = int64(float64(b-a) * 8 / t)
			}
			if a, b := prima.fuori[k].numero(), dopo.fuori[k].numero(); b >= a {
				p.Esce = int64(float64(b-a) * 8 / t)
			}
		}
	}
}

func leggiByte(per func(string) map[string]voce) byteVisti {
	ora := time.Now()
	return byteVisti{ora, per(oIFX + "6"), per(oIFX + "10")}
}

// porteNellaMaschera: un bit per porta del ponte, la prima è il bit più alto del primo byte.
func porteNellaMaschera(b []byte) (l []int) {
	for i, x := range b {
		for j := range 8 {
			if x&(0x80>>j) != 0 {
				l = append(l, i*8+j+1)
			}
		}
	}
	return
}

func (x *switchLetto) vlanDelTag(per func(string) map[string]voce, ponte map[string]voce) {
	esce, senza := per(oPon+"7.1.4.2.1.4"), per(oPon+"7.1.4.2.1.5")
	if len(esce) == 0 { // c'è chi ha solo la tabella scritta da chi lo gestisce
		esce, senza = per(oPon+"7.1.4.3.1.2"), per(oPon+"7.1.4.3.1.4")
	}
	for k, v := range per(oPon + "7.1.4.3.1.1") {
		if n := numPorta(k); n > 0 && v.testo() != "" {
			if x.NomiVlan == nil {
				x.NomiVlan = map[string]string{}
			}
			x.NomiVlan[strconv.Itoa(n)] = taglia(v.testo(), 40)
		}
	}
	nude := map[int]bool{}
	for k, v := range esce {
		_, t, ok := strings.Cut(k, ".")
		if !ok {
			t = k
		}
		vlan, _ := strconv.Atoi(t)
		if vlan < 1 || vlan > 4094 {
			continue
		}
		via := map[int]bool{}
		for _, n := range porteNellaMaschera(senza[k].b) {
			via[n] = true
		}
		for _, n := range porteNellaMaschera(v.b) {
			i := int(ponte[strconv.Itoa(n)].numero())
			p := x.porta(i)
			if p == nil {
				continue
			}
			if via[n] {
				nude[i] = true
			} else if !slices.Contains(p.Tag, vlan) {
				p.Tag = append(p.Tag, vlan)
			}
		}
	}
	for i := range x.Porte {
		p := &x.Porte[i]
		slices.Sort(p.Tag)
		p.SoloTag = len(p.Tag) > 0 && !nude[p.I]
	}
	for i := range x.Porte { // in un fascio le VLAN stanno sulla porta logica
		if p := &x.Porte[i]; p.Fascio != 0 && len(p.Tag) == 0 {
			if q := x.porta(p.Fascio); q != nil {
				p.Tag, p.SoloTag = q.Tag, q.SoloTag
			}
		}
	}
}

// presaPoE traduce «gruppo.porta» della tabella standard in una porta nostra, solo quando non c'è dubbio.
func (x *switchLetto) presaPoE(k string, prese map[int]posto) *portaSwitch {
	g, t, ok := strings.Cut(k, ".")
	n, err := strconv.Atoi(t)
	if !ok || err != nil {
		return nil
	}
	quante, trovate := map[string]int{}, []int{}
	for _, q := range prese {
		quante[q.Gruppo]++
	}
	for i, q := range prese {
		if q.N == n && !strings.HasSuffix(q.Gruppo, "uplink") {
			trovate = append(trovate, i)
		}
	}
	if len(trovate) > 1 {
		trovate = slices.DeleteFunc(trovate, func(i int) bool {
			c := strings.TrimLeft(prese[i].Gruppo, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ ")
			return c != "" && !strings.HasPrefix(c, g+"/")
		})
		slices.SortFunc(trovate, func(a, b int) int { return quante[prese[b].Gruppo] - quante[prese[a].Gruppo] })
		if len(trovate) > 1 && quante[prese[trovate[0]].Gruppo] == quante[prese[trovate[1]].Gruppo] {
			return nil
		}
	}
	if len(trovate) == 0 {
		return nil
	}
	return x.porta(trovate[0])
}

func (x *switchLetto) poe(per func(string) map[string]voce) {
	prese := x.prese()
	if stato := per(oPoE + "1.1.6"); len(stato) > 0 {
		classe := per(oPoE + "1.1.10")
		for k, v := range stato {
			if p := x.presaPoE(k, prese); p != nil && v.numero() == 3 {
				p.Poe = true
				if c := int(classe[k].numero()); c >= 1 && c <= 9 {
					p.PoeClasse = strconv.Itoa(c - 1)
				}
			}
		}
		for _, oid := range wattDi {
			m := per(oid)
			for k, v := range m {
				if p := x.presaPoE(k, prese); p != nil && p.Poe && v.numero() < 200000 {
					p.PoeWatt = float64(v.numero()) / 1000
				}
			}
			if len(m) > 0 {
				break
			}
		}
		for _, v := range per(oPoE + "3.1.1.2") {
			x.PoeMax += int(min(v.numero(), 1e5))
		}
		for _, v := range per(oPoE + "3.1.1.4") {
			x.PoeUsati += int(min(v.numero(), 1e5))
		}
		return
	}
	if stato := per(oPoMK + "3"); len(stato) > 0 {
		watt := per(oPoMK + "6")
		for k, v := range stato {
			if p := x.porta(numPorta(k)); p != nil && v.numero() == 3 { // acceso e in uso
				p.Poe, p.PoeWatt = true, float64(min(watt[k].numero(), 2000))/10
			}
		}
	}
}

// --- chi sta davanti su una porta con più apparati ---

const quantiPerSwitch = 3 // da quanti apparati via cavo in su si pensa a uno switch che nessuno annuncia

// davanti: di più apparati sulla stessa porta, quello a cui è attaccato il cavo. Se non c'è, e sono tanti, uno switch senza nome.
func davanti(l []*dispositivo) (capo *dispositivo, perche string, switchIgnoto bool) {
	if len(l) < 2 {
		return
	}
	// lo stesso apparato con più schede, o con un indirizzo per VLAN, vale uno
	nomi := map[string]bool{}
	for _, d := range l {
		nomi[cmp.Or(strings.ToLower(d.Nome), d.ID)] = true
	}
	if len(nomi) == 1 {
		return l[0], "same device", false
	}
	var radio, ospite, telefoni, veri []*dispositivo
	visti := map[string]bool{}
	for _, d := range l {
		switch {
		case d.Px != nil && d.Px.Vm == 0:
			ospite = append(ospite, d)
		case d.Tipo == tipoRadio:
			radio = append(radio, d)
		case d.Tipo == "Phones":
			telefoni = append(telefoni, d)
		}
		if d.Tipo != "Virtual machines" {
			veri = append(veri, d)
			if b := bm6(d.Mac); len(b) == 6 && b[0]&2 == 0 {
				visti[cmp.Or(strings.ToLower(d.Nome), d.ID)] = true
			}
		}
	}
	switch {
	case len(ospite) == 1:
		return ospite[0], "hypervisor", false
	case len(radio) == 1:
		return radio[0], "access point", false
	case len(veri) == 1:
		return veri[0], "virtual machines", false
	case len(telefoni) == 1 && len(l) == 2:
		return telefoni[0], "phone", false
	}
	return nil, "", len(ospite) == 0 && len(radio) == 0 && len(visti) >= quantiPerSwitch
}

// chiCe completa una porta: chi sta davanti e da cosa lo si sa.
func (a *analisi) chiCe(q *portaVista, v *vicinoSwitch, traffico bool) {
	var l []*dispositivo
	for _, id := range q.Apparati {
		if d := a.tutti[id]; d != nil {
			l = append(l, d)
		}
	}
	if v != nil {
		q.Come = append(q.Come, cmp.Or(v.Da, "LLDP"))
	} else if q.Verso >= 0 {
		q.Come = append(q.Come, "deduced")
	}
	if traffico {
		q.Come, q.Quanti = append(q.Come, "traffic test"), len(l)
	} else if q.Quanti > 0 {
		q.Come = append(q.Come, "MAC table")
	}
	if q.Verso >= 0 {
		return
	}
	if v != nil { // si annuncia lui: non c'è niente da dedurre
		for _, d := range l {
			if v.Mac != "" && d.Mac == v.Mac || v.IP != "" && slices.Contains(d.IP, v.IP) || v.Nome != "" && strings.EqualFold(d.Nome, v.Nome) {
				q.Capo = d.ID
			}
		}
		return
	}
	var capo *dispositivo
	if capo, q.Perche, q.Ignoto = davanti(l); capo != nil {
		q.Capo = capo.ID
	}
}

// --- «Find the port» ---

// trovata: un apparato la cui porta si è trovata col traffico.
type trovata struct {
	Mac   string  `json:"mac"`
	Porta int     `json:"porta"`
	Ora   float64 `json:"ora"`
	Certo bool    `json:"certo"`
}

const (
	raffica     = 400 // pacchetti per volta
	grandezza   = 1000
	trovaMax    = 100
	calmaMax    = 20 * time.Second
	nonSiMuove  = "the counters of this switch did not move while Sonar was watching: this method does not work on it"
	nessunaSede = "none of these devices is in the same network as this computer: Find the port only works there"
)

type contaPorte func(context.Context) (map[int]contatore, error)

func dormi(ctx context.Context, d time.Duration) error {
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func crescite(a, b map[int]contatore) map[int]uint64 {
	m := map[int]uint64{}
	for i, q := range b {
		m[i] = q.cresciuto(a[i])
	}
	return m
}

// ritmoContatori: ogni quanto lo switch aggiorna i numeri. Alcuni li tengono fermi anche 15 secondi.
func ritmoContatori(ctx context.Context, conta contaPorte, passo time.Duration) (time.Duration, error) {
	prima, err := conta(ctx)
	if err != nil {
		return 0, err
	}
	inizio := time.Now()
	ultimo, largo, volte := inizio, time.Duration(0), 0
	for time.Since(inizio) < calmaMax*2 && (volte == 0 || time.Since(inizio) < calmaMax) && volte < 5 {
		if err := dormi(ctx, passo); err != nil {
			return 0, err
		}
		q, err := conta(ctx)
		if err != nil {
			return 0, err
		}
		if !maps.Equal(prima, q) {
			if volte++; volte > 1 { // il primo intervallo comincia a metà
				largo = max(largo, time.Since(ultimo))
			}
			ultimo, prima = time.Now(), q
		}
	}
	if volte < 2 {
		return 0, errors.New(nonSiMuove)
	}
	return largo, nil
}

// portaDelTraffico manda due raffiche, con una pausa uguale in mezzo: la porta giusta cresce con le raffiche e non con la pausa.
func portaDelTraffico(ctx context.Context, conta contaPorte, manda func(context.Context) (int, error), calma time.Duration) (porta int, certo bool, err error) {
	raffiche := [2]map[int]uint64{}
	var pausa map[int]uint64
	n := 0
	prima, err := conta(ctx)
	if err != nil {
		return 0, false, err
	}
	for i := range 2 {
		t := time.Now()
		if n, err = manda(ctx); err != nil {
			return 0, false, err
		}
		if err = dormi(ctx, calma); err != nil {
			return 0, false, err
		}
		durata := time.Since(t)
		dopo, err := conta(ctx)
		if err != nil {
			return 0, false, err
		}
		raffiche[i], prima = crescite(prima, dopo), dopo
		soglia := uint64(n) * 8 / 10
		if i == 1 {
			break
		}
		if n == 0 || !slices.ContainsFunc(slices.Collect(maps.Values(raffiche[0])), func(q uint64) bool { return q >= soglia }) {
			return 0, false, nil
		}
		if err := dormi(ctx, durata); err != nil {
			return 0, false, err
		}
		if dopo, err = conta(ctx); err != nil {
			return 0, false, err
		}
		pausa, prima = crescite(prima, dopo), dopo
	}
	var l []int
	for p, a := range raffiche[0] {
		f, u, v := float64(pausa[p]), float64(a), float64(raffiche[1][p])
		if min(u, v)-f >= .8*float64(n) && (u+v)/2-f <= 1.6*float64(n) {
			l = append(l, p)
		}
	}
	if len(l) != 1 {
		return 0, false, nil
	}
	return l[0], float64(pausa[l[0]]) < .3*float64(n), nil
}

// mandaRaffica: pacchetti UDP alla porta 9, quella fatta per buttarli. Il primo serve solo a farsi dire l'indirizzo fisico.
func mandaRaffica(ctx context.Context, ip string) (int, error) {
	c, err := (&net.ListenConfig{Control: legaA(schedaPer(ip))}).ListenPacket(ctx, "udp4", ":0")
	if err != nil {
		return 0, err
	}
	defer c.Close()
	a := &net.UDPAddr{IP: net.ParseIP(ip), Port: 9}
	b := make([]byte, grandezza)
	c.WriteTo(b[:8], a)
	if err := dormi(ctx, 250*time.Millisecond); err != nil {
		return 0, err
	}
	n := 0
	for i := range raffica {
		if _, err := c.WriteTo(b, a); err == nil {
			n++
		}
		if i%10 == 9 {
			if err := dormi(ctx, 10*time.Millisecond); err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

// contaUscite: i pacchetti usciti da ogni presa vera dello switch.
func (x *switchLetto) contaUscite(s *snmp) contaPorte {
	prese := x.prese()
	colonna := oIFX + "11"
	return func(ctx context.Context) (map[int]contatore, error) {
		l, err := s.colonna(ctx, colonna)
		if err == nil && len(l) == 0 {
			colonna = oIF + "17"
			l, err = s.colonna(ctx, colonna)
		}
		m := map[int]contatore{}
		for _, v := range l {
			i := numPorta(v.idx)
			if _, ok := prese[i]; ok || len(prese) == 0 && x.fisica(i) {
				m[i] = contatore{v.numero(), v.tipo == 0x41, true}
			}
		}
		return m, err
	}
}

// trovaPorte è il comando della pagina.
func (s *sessione) trovaPorte(indirizzo, com string, id []string) error {
	ip := strings.TrimSpace(indirizzo)
	if a, err := netip.ParseAddr(ip); err != nil || !a.Is4() || !interno(ip) {
		return fmt.Errorf("'%s' is not an internal network address", taglia(ip, 40))
	}
	if com = pulisciCom(com); com == "" {
		return errors.New("enter the read-only SNMP community")
	}
	s.Lock()
	defer s.Unlock()
	if err := s.stessoPosto(""); err != nil {
		return err
	}
	s.stato.Lock()
	x, per := s.stato.S.switchCon(ip), perID(vista(s.stato.S))
	mio := s.stato.S.Mio
	s.stato.Unlock()
	if x == nil {
		return errors.New("read this switch first")
	}
	var l []*dispositivo
	visti := map[string]bool{}
	for _, i := range id {
		d := per[i]
		if d == nil || d.Mac == "" || d.produzione() || d.Mac == mio || visti[d.Mac] {
			continue
		}
		if n := slices.IndexFunc(d.IP, func(ip string) bool { return interno(ip) && schedaPer(ip) != "" }); n >= 0 {
			visti[d.Mac] = true
			q := *d
			q.IP = []string{d.IP[n]}
			l = append(l, &q)
		}
	}
	if len(l) == 0 {
		return errors.New(nessunaSede)
	}
	if len(l) > trovaMax {
		return fmt.Errorf("%d devices at most per run", trovaMax)
	}
	s.comincia(controllo{Cosa: "Find the port", Dove: cmp.Or(x.Nome, ip), Con: "traffic and SNMP counters", Quanti: len(l)}, func(ctx context.Context, a *attivita, st *stato) error {
		c, err := trovaStrada(ctx, ip, com)
		if err != nil {
			return spiegaSNMP(err)
		}
		defer c.c.Close()
		conta := x.contaUscite(c)
		ritmo, err := ritmoContatori(ctx, conta, 400*time.Millisecond)
		if err != nil {
			return spiegaSNMP(err)
		}
		calma, si, forse := ritmo*13/10+400*time.Millisecond, 0, 0
		for n, d := range l {
			p, certo, err := portaDelTraffico(ctx, conta, func(ctx context.Context) (int, error) { return mandaRaffica(ctx, d.IP[0]) }, calma)
			if err != nil {
				return spiegaSNMP(err)
			}
			if p != 0 {
				if si++; !certo {
					forse++
				}
				st.Lock()
				if q := st.S.switchCon(ip); q != nil {
					q.Trovati = slices.DeleteFunc(q.Trovati, func(t trovata) bool { return t.Mac == d.Mac })
					q.Trovati = append(q.Trovati, trovata{d.Mac, p, float64(time.Now().Unix()), certo})
				}
				st.segna(float64(time.Now().Unix()))
				st.Unlock()
			}
			s.avanza(a, n+1, si)
		}
		s.Lock()
		a.nota = fmt.Sprintf("port found for %d of %d", si, len(l))
		if forse > 0 {
			a.nota += fmt.Sprintf(", %d of them likely", forse)
		}
		if si < len(l) {
			a.nota += ". The others may be off, or behind another switch"
		}
		s.Unlock()
		return nil
	})
	return nil
}
