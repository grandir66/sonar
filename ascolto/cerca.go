package main

// I controlli ATTIVI: la ricerca degli apparati (ARP) e il controllo delle porte (nmap, o uno nostro più semplice).
// Trasmettono, quindi partono solo da un pulsante con conferma, e restano scritti nell'ascolto e nel report.

import (
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	indirizziMax  = 4096
	bersagliMax   = 1024
	tipoProduzion = "Industrial automation"
)

type portaAperta struct {
	Porta    string `json:"porta"`
	Nome     string `json:"nome"`
	Versione string `json:"versione,omitempty"`
}

// esitoPorte: cosa ha risposto un indirizzo all'ultimo controllo.
type esitoPorte struct {
	Ora    float64       `json:"ora"`
	Con    string        `json:"con"`
	Aperte []portaAperta `json:"aperte"`
}

// controllo fatto: resta nel file e nel report.
type controllo struct {
	Ora     float64 `json:"ora"`
	Cosa    string  `json:"cosa"`
	Dove    string  `json:"dove"`
	Con     string  `json:"con"`
	Quanti  int     `json:"quanti"`
	Trovati int     `json:"trovati"`
	Esito   string  `json:"esito"`
}

// attivita in corso, o l'ultima finita: la pagina ne mostra l'avanzamento.
type attivita struct {
	controllo
	Numero int    `json:"numero"`
	Fatti  int    `json:"fatti"`
	Finita bool   `json:"finita"`
	Errore string `json:"errore"`
	nota   string
	persa  string // la rete è caduta: che cosa è successo
	basta  context.CancelFunc
	chiusa chan struct{}
}

func (s *sessione) inControllo() bool { return s.att != nil && !s.att.Finita }

// comincia prepara un controllo. Da chiamare col lucchetto della sessione.
func (s *sessione) comincia(c controllo, lavoro func(context.Context, *attivita, *stato) error) {
	ctx, basta := context.WithCancel(context.Background())
	s.nAtt++
	c.Ora = float64(time.Now().Unix())
	a, st := &attivita{controllo: c, Numero: s.nAtt, basta: basta, chiusa: make(chan struct{})}, s.stato
	s.att = a
	st.Lock()
	st.zitto++
	st.Unlock()
	go s.sorveglia(ctx, a, s.porta)
	go func() {
		defer close(a.chiusa)
		err := func() (err error) {
			defer func() { // un errore imprevisto ferma questa scansione, non tutto Sonar
				if x := recover(); x != nil {
					log.Printf("%s: %v\n%s", a.Cosa, x, debug.Stack())
					err = errors.New("an answer could not be understood and the scan stopped. What was found so far is kept")
				}
			}()
			return lavoro(ctx, a, st)
		}()
		fermato := ctx.Err() != nil
		basta()
		s.Lock()
		defer s.Unlock()
		a.Finita, a.Esito = true, "completed"
		if a.nota != "" {
			a.Esito += ", " + a.nota
		}
		if fermato {
			a.Esito = fmt.Sprintf("stopped after %d of %d", a.Fatti, a.Quanti)
			if a.persa != "" {
				a.Esito += ", network lost"
				a.Errore = fmt.Sprintf("%s: “%s” stopped after %d of %d. What was found is kept. It does not resume by itself: start it again when the network is back.", a.persa, a.Cosa, a.Fatti, a.Quanti)
			}
		} else if err != nil {
			a.Errore, a.Esito = err.Error(), "failed"
		}
		st.Lock()
		st.zitto--
		st.S.Controlli = append(st.S.Controlli, a.controllo)
		st.Unlock()
		s.giro++
		s.scrivi()
	}()
}

func (s *sessione) fermaControllo() {
	s.Lock()
	a := s.att
	vivo := s.inControllo()
	s.Unlock()
	if vivo {
		a.basta()
		select {
		case <-a.chiusa:
		case <-time.After(4 * time.Second):
		}
	}
}

// avanza aggiorna i conti visti dalla pagina.
func (s *sessione) avanza(a *attivita, fatti, trovati int) {
	s.Lock()
	a.Fatti, a.Trovati = fatti, trovati
	s.Unlock()
}

// segna il momento, come fa un pacchetto. Da chiamare col lucchetto dello stato.
func (s *stato) segna(t float64) {
	s.ora = max(s.ora, t)
	if s.S.Inizio == nil {
		s.S.Inizio = &t
	}
	f := s.ora
	s.S.Fine = &f
}

// --- cerca apparati ---

// reteDi: indirizzo e rete di questo computer su una porta.
func reteDi(p string) (netip.Addr, netip.Prefix, error) {
	i, err := net.InterfaceByName(p)
	if err != nil {
		return netip.Addr{}, netip.Prefix{}, errors.New("unknown interface")
	}
	l, _ := i.Addrs()
	for _, a := range l {
		x, err := netip.ParsePrefix(a.String())
		if err == nil && x.Addr().Is4() && !x.Addr().IsLinkLocalUnicast() && x.Bits() < 31 {
			return x.Addr(), x.Masked(), nil
		}
	}
	return netip.Addr{}, netip.Prefix{}, errors.New("this interface has no address: connect it to the network and try again")
}

func quantiIndirizzi(n netip.Prefix) int { return 1<<(32-n.Bits()) - 2 }

// reteCerca: una rete da interrogare. Vlan 0 è la rete di questo computer, senza tag.
type reteCerca struct {
	Vlan    int    `json:"vlan"`
	Rete    string `json:"rete"`
	N       int    `json:"n"`       // apparati già noti
	Sentita bool   `json:"sentita"` // su questa porta arrivano pacchetti con quel tag
	prefix  netip.Prefix
}

type reteTrovata struct {
	Rete string      `json:"rete"`
	Nota string      `json:"nota"` // perché la rete di questo computer non si può cercare
	Vlan []reteCerca `json:"vlan"`
	Max  int         `json:"massimo"`
}

// daCercare dice alla conferma che cosa si può interrogare: la rete di questo computer e le VLAN della mappa.
func (s *sessione) daCercare(p string) *reteTrovata {
	q := &reteTrovata{Vlan: []reteCerca{}, Max: indirizziMax}
	if _, n, err := reteDi(p); err != nil {
		q.Nota = err.Error()
	} else if x := quantiIndirizzi(n); x > indirizziMax {
		q.Nota = fmt.Sprintf("network %s has %d addresses: too many, the maximum is %d", n, x, indirizziMax)
	} else {
		q.Rete = n.String()
	}
	s.Lock()
	st, stessa := s.stato, s.porta == p
	s.Unlock()
	if !stessa {
		return q
	}
	st.Lock()
	defer st.Unlock()
	per := map[int][]reteCerca{}
	for _, k := range st.S.Vlan.tutte() {
		if v := intero(k); v > 0 && v < 4095 {
			per[v] = nil
		}
	}
	for _, r := range vista(st.S).Reti {
		if r.Vlan > 0 && r.Vlan < 4095 && r.prefix.IsValid() && interno(r.prefix.Addr().String()) && r.prefix.Bits() < 31 && quantiIndirizzi(r.prefix) <= indirizziMax {
			per[r.Vlan] = append(per[r.Vlan], reteCerca{Vlan: r.Vlan, Rete: r.prefix.String(), N: r.N})
		}
	}
	for _, v := range slices.Sorted(maps.Keys(per)) {
		l := per[v]
		slices.SortStableFunc(l, func(a, b reteCerca) int { return b.N - a.N })
		if len(l) == 0 {
			l = []reteCerca{{Vlan: v}}
		}
		for i, r := range l { // la rete principale, e le altre solo se ci abita davvero qualcuno
			if i == 0 || r.N >= 3 && i < 4 {
				r.Sentita = st.S.Vlan.ha(strconv.Itoa(v))
				q.Vlan = append(q.Vlan, r)
			}
		}
	}
	return q
}

// controllaReti: ciò che arriva dalla pagina si rilegge da capo.
func controllaReti(l []reteCerca) (out []reteCerca, tot int, err error) {
	for _, r := range l {
		n, err := netip.ParsePrefix(strings.TrimSpace(r.Rete))
		if err != nil || !n.Addr().Is4() || n.Bits() < 8 || n.Bits() > 30 {
			return nil, 0, fmt.Errorf("VLAN %d: '%s' is not a network, write it like 192.168.10.0/24", r.Vlan, taglia(r.Rete, 40))
		}
		n = n.Masked()
		if r.Vlan < 0 {
			return nil, 0, fmt.Errorf("enter the VLAN number of %s", n)
		}
		if r.Vlan > 4094 {
			return nil, 0, fmt.Errorf("VLAN %d does not exist: use a number from 1 to 4094", r.Vlan)
		}
		if r.Vlan != 0 && !interno(n.Addr().String()) {
			return nil, 0, fmt.Errorf("%s is not an internal network", n)
		}
		if slices.ContainsFunc(out, func(x reteCerca) bool { return x.Vlan == r.Vlan && x.prefix.Overlaps(n) }) {
			return nil, 0, fmt.Errorf("VLAN %d: %s is listed twice", r.Vlan, n)
		}
		out = append(out, reteCerca{Vlan: r.Vlan, Rete: n.String(), prefix: n})
		tot += quantiIndirizzi(n)
	}
	if len(out) == 0 {
		return nil, 0, errors.New("choose at least one network")
	}
	if tot > indirizziMax {
		return nil, 0, fmt.Errorf("%d addresses are too many, the maximum is %d: choose fewer networks", tot, indirizziMax)
	}
	return
}

// riprendi continua un ascolto riaperto, dalla porta scelta: lo ha confermato chi sta davanti. Il file di prima resta com'era: ciò che si
// aggiunge va in una cartella nuova, così i due si possono confrontare.
func (s *sessione) riprendi(p string) error {
	s.Lock()
	defer s.Unlock()
	if s.vivo() || s.inControllo() {
		return errors.New("something is still running: stop it first")
	}
	if !slices.ContainsFunc(porte(), func(x porta) bool { return x.ID == p }) {
		return errors.New("unknown interface")
	}
	s.porta = p
	s.giro++
	return nil
}

// stessoPosto: i risultati non si mescolano con un ascolto fatto altrove. Da chiamare col lucchetto della sessione.
func (s *sessione) stessoPosto(p string) error {
	if s.inControllo() {
		return errors.New("another scan is already running")
	}
	s.stato.Lock()
	vuoto := s.stato.S.Mac.n() == 0
	s.stato.Unlock()
	if !vuoto && s.porta == "" {
		return errors.New("this is a saved session: press “Scan the network…” to continue it from this computer")
	}
	if !vuoto && p != "" && p != s.porta {
		return fmt.Errorf("this map belongs to interface %s: pick that one, or start a new session", s.porta)
	}
	return nil
}

func (s *sessione) cercaApparati(p string, di etichetta, reti []reteCerca) error {
	l, tot, err := controllaReti(reti)
	if err != nil {
		return err
	}
	var dove []string
	for _, r := range l {
		if r.Vlan == 0 {
			if _, n, err := reteDi(p); err != nil {
				return err
			} else if n != r.prefix {
				return fmt.Errorf("the network has changed, it is now %s: try again", n)
			}
			dove = append(dove, r.Rete)
		} else {
			dove = append(dove, fmt.Sprintf("VLAN %d %s", r.Vlan, r.Rete))
		}
	}
	s.Lock()
	defer s.Unlock()
	if err := s.stessoPosto(p); err != nil {
		return err
	}
	s.stato.Lock()
	vuoto := s.stato.S.Mac.n() == 0
	s.stato.Unlock()
	if vuoto && !s.vivo() {
		s.stato, s.dir, s.origine, s.porta, s.errore, s.numero = nuovoStato(""), "", "", p, "", s.numero+1
		s.stato.S.etichetta = di.pulita()
		s.stato.S.Gateway = gatewayLocale(p)
		s.stato.S.Mio = macDi(p)
	}
	s.stato.Lock()
	s.stato.mio = macDi(p)
	s.stato.Unlock()
	s.comincia(controllo{Cosa: "Find devices", Dove: elencoCorto(dove), Con: "ARP", Quanti: tot}, func(ctx context.Context, a *attivita, st *stato) error {
		return s.giroARP(ctx, a, st, p, l)
	})
	return nil
}

// giroARP chiede «chi è?» (ARP) a ogni indirizzo. Sulla propria rete, senza permessi, lo fa fare al sistema mandando un pacchetto vuoto;
// sulle VLAN col tag la richiesta la scriviamo noi, e il permesso serve.
func (s *sessione) giroARP(ctx context.Context, a *attivita, st *stato, p string, reti []reteCerca) error {
	nostra := slices.ContainsFunc(reti, func(r reteCerca) bool { return r.Vlan == 0 })
	colTag := slices.ContainsFunc(reti, func(r reteCerca) bool { return r.Vlan != 0 })
	io, _, errIo := reteDi(p)
	if nostra && errIo != nil {
		return errIo
	}
	// mai fermi per sempre: se il sistema trattiene i pacchetti, si chiude e lo si dice
	fine := time.Now().Add(time.Minute + time.Duration(a.Quanti)*40*time.Millisecond)
	var vicini func() map[string]string
	var chiedi func(int, netip.Addr) error
	// meglio le nostre richieste sul cavo; senza il permesso si fa chiedere al sistema
	var errCavo error
	if suMac || suWin || colTag {
		var d *arpDiretto
		if d, errCavo = apriARP(p, io); errCavo == nil {
			defer d.chiudi()
			vicini, chiedi = d.vicini, d.chiedi
		} else if colTag || suWin {
			return errCavo
		}
	}
	if chiedi == nil {
		if n := reti[0].prefix; suMac {
			x := n.Addr().Next()
			if x == io {
				x = x.Next()
			}
			if rubata(io, x) {
				return errors.New("an active VPN is taking over the route to this network: turn it off and try again")
			}
		}
		pc, err := (&net.ListenConfig{Control: legaA(p)}).ListenPacket(ctx, "udp4", netip.AddrPortFrom(io, 0).String())
		if err != nil {
			return err
		}
		c := pc.(*net.UDPConn)
		defer c.Close()
		c.SetDeadline(fine)
		vicini = func() map[string]string {
			out := map[string]string{}
			for ip, m := range viciniARP(p) {
				out[chiaveARP(0, ip)] = m
			}
			return out
		}
		chiedi = func(_ int, x netip.Addr) error {
			_, err := c.WriteToUDPAddrPort([]byte{0}, netip.AddrPortFrom(x, 9))
			return err
		}
	}
	trovati := map[string]bool{}
	perVlan := map[int]int{}
	fatti, partiti := 0, 0
	var ultimo error
	guarda := func() {
		for k, m := range vicini() {
			v, ip := divisa(k)
			vlan := intero(v)
			x, err := netip.ParseAddr(ip)
			if err != nil || x == io && vlan == 0 || trovati[k] || !slices.ContainsFunc(reti, func(r reteCerca) bool { return r.Vlan == vlan && r.prefix.Contains(x) }) {
				continue
			}
			trovati[k] = true
			perVlan[vlan]++
			st.trovatoIn(vlan, x, m)
			s.Lock()
			s.giro++
			s.Unlock()
		}
		s.avanza(a, fatti, len(trovati))
	}
	for giro := range 2 {
		i := 0
		for _, r := range reti {
			x := r.prefix.Addr().Next()
			for range quantiIndirizzi(r.prefix) {
				if ctx.Err() != nil {
					guarda()
					return nil
				}
				if time.Now().After(fine) {
					return errors.New("the search is not progressing: try again")
				}
				if (x != io || r.Vlan != 0) && !trovati[chiaveARP(r.Vlan, x.String())] {
					if err := chiedi(r.Vlan, x); err == nil {
						partiti++
					} else {
						ultimo = err
					}
					time.Sleep(8 * time.Millisecond)
				}
				i++
				if giro == 0 {
					fatti = i
				}
				if i%100 == 0 {
					guarda()
				}
				x = x.Next()
			}
		}
		if partiti == 0 {
			if colTag && ultimo != nil {
				return fmt.Errorf("this interface did not accept the packets: %w", ultimo)
			}
			if suMac {
				return errors.New("macOS is blocking the search: open System Settings, Privacy & Security, Local Network, and turn on Sonar")
			}
			return errors.New("this computer cannot transmit on this network")
		}
		for range 4 + 4*giro { // chi era già in memoria viene riverificato dal sistema: ci vuole qualche secondo
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			guarda()
		}
	}
	st.Lock()
	st.riordinaReti(false)
	st.Unlock()
	var mute []string
	for _, r := range reti {
		if v := strconv.Itoa(r.Vlan); r.Vlan != 0 && perVlan[r.Vlan] == 0 && !slices.Contains(mute, v) {
			mute = append(mute, v)
		}
	}
	if len(mute) > 0 {
		s.Lock()
		a.nota = "nobody replied on VLAN " + strings.Join(mute, ", ") + ": this switch port may not carry it tagged"
		s.Unlock()
	}
	return nil
}

var (
	reARPMac   = regexp.MustCompile(`(?m)^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f:]+)\s+\S+\s+(\S+)`)
	reARPLinux = regexp.MustCompile(`(?m)^(\d+\.\d+\.\d+\.\d+) .*lladdr ([0-9a-f:]{17}) .*REACHABLE`)
)

// viciniARP: solo chi ha risposto da poco. Il sistema ricorda anche chi è già andato via.
func viciniARP(p string) map[string]string {
	if suMac {
		return leggiARPMac(uscita(5, "arp", "-anl", "-i", p))
	}
	out := map[string]string{}
	for _, m := range reARPLinux.FindAllStringSubmatch(uscita(5, "ip", "-4", "neigh", "show", "dev", p), -1) {
		out[m[1]] = m[2]
	}
	return out
}

func leggiARPMac(t string) map[string]string {
	out := map[string]string{}
	for _, m := range reARPMac.FindAllStringSubmatch(t, -1) {
		if m[3] != "expired" && m[3][0] != '(' && strings.Count(m[2], ":") == 5 {
			out[m[1]] = macPieno(m[2])
		}
	}
	return out
}

func macPieno(m string) string {
	x := strings.Split(m, ":")
	for i := range x {
		if len(x[i]) == 1 {
			x[i] = "0" + x[i]
		}
	}
	return strings.Join(x, ":")
}

// trovato registra chi ha risposto alla ricerca.
func (s *stato) trovato(ip netip.Addr, m string) { s.trovatoIn(0, ip, m) }

func (s *stato) trovatoIn(vlan int, ip netip.Addr, m string) {
	b := bm6(m)
	if b == nil || b[0]&1 != 0 {
		return
	}
	s.Lock()
	defer s.Unlock()
	t := float64(time.Now().Unix())
	s.segna(t)
	r, nuovo := s.rec(vlan, m)
	r.Ultimo, r.Cercato = s.ora, t
	s.addIP(r, ip.AsSlice(), "arp")
	// ha risposto qui: se uno switch lo aveva fatto mettere altrove, era un'ipotesi
	k := strconv.Itoa(vlan) + "|" + m
	for _, v := range []string{"0", strconv.Itoa(vlanIgnota)} {
		if q := s.S.Mac.di(v + "|" + m); q != nil && q != r && q.debole() && (q.IP.n() == 0 || q.IP.ha(ip.String())) {
			s.sposta(v+"|"+m, k)
			nuovo = false
		}
	}
	if nuovo {
		s.evento("New device", strconv.Itoa(vlan)+"|"+m)
	}
}

func bm6(m string) []byte {
	h, err := net.ParseMAC(m)
	if err != nil || len(h) != 6 {
		return nil
	}
	return h
}

// --- controlla porte ---

type bersaglio struct {
	chiave string // VLAN|IP
	ip     string
}

// produzione: PLC e macchine possono bloccarsi se interrogati.
func (d *dispositivo) produzione() bool {
	return d.Tipo == tipoProduzion || slices.ContainsFunc(d.Proto, func(p string) bool { return voceDi(p).famiglia == "Industrial" })
}

// annota scrive nell'esito ciò che non è andato. Se non si è provato nessuno, è un errore.
func (s *sessione) annota(a *attivita, note []string, provati int) error {
	if len(note) == 0 {
		return nil
	}
	if provati == 0 {
		return errors.New(strings.Join(note, "; "))
	}
	s.Lock()
	a.nota = strings.Join(note, "; ")
	s.Unlock()
	return nil
}

func (s *sessione) controllaPorte(id []string, q colTag) error {
	miei, err := q.controlla()
	if err != nil {
		return err
	}
	s.Lock()
	defer s.Unlock()
	if err := s.stessoPosto(""); err != nil {
		return err
	}
	s.stato.Lock()
	per := perID(vista(s.stato.S))
	s.stato.Unlock()
	var l []bersaglio
	visti := map[string]bool{}
	dove := ""
	for _, i := range id {
		d := per[i]
		if d == nil || len(d.IP) == 0 || !interno(d.IP[0]) || visti[d.IP[0]] {
			continue
		}
		if d.produzione() && len(id) > 1 {
			return fmt.Errorf("%s is an industrial device: scan it on its own, from its details panel", d.chi())
		}
		visti[d.IP[0]] = true
		l = append(l, bersaglio{strconv.Itoa(d.Vlan) + "|" + d.IP[0], d.IP[0]})
		dove = d.IP[0]
		if len(id) > 1 && d.Rete != nil {
			_, dove = divisa(*d.Rete)
		}
	}
	if len(l) == 0 {
		return errors.New("no device with an address to scan")
	}
	if len(l) > bersagliMax {
		return fmt.Errorf("too many devices: %d at most per scan", bersagliMax)
	}
	c := controllo{Cosa: "Scan ports", Dove: dove, Con: "basic scan", Quanti: len(l)}
	if trova("nmap") != "" {
		c.Con = "nmap"
	}
	// nmap passa dal sistema, che nelle VLAN col tag non ha un indirizzo: là si usa il controllo nostro
	var dentro, normali []bersaglio
	for _, b := range l {
		if q.Tag && b.vlan() != 0 {
			dentro = append(dentro, b)
		} else {
			normali = append(normali, b)
		}
	}
	conNormali, scheda := c.Con, s.porta
	if len(dentro) > 0 {
		if c.Con = "basic scan with VLAN tag"; len(normali) > 0 {
			c.Con = conNormali + ", and basic scan with VLAN tag"
		}
		s.stato.Lock()
		s.stato.mio = macDi(scheda)
		s.stato.Unlock()
	}
	s.comincia(c, func(ctx context.Context, a *attivita, st *stato) error {
		fatti, aperti := 0, 0
		var m sync.Mutex
		esito := func(con, ip string, p []portaAperta) {
			m.Lock()
			defer m.Unlock()
			i := slices.IndexFunc(l, func(b bersaglio) bool { return b.ip == ip })
			if i < 0 {
				return
			}
			st.Lock()
			t := float64(time.Now().Unix())
			st.segna(t)
			st.S.Porte.metti(l[i].chiave, &esitoPorte{t, con, p})
			st.Unlock()
			fatti++
			if len(p) > 0 {
				aperti++
			}
			s.avanza(a, fatti, aperti)
			s.Lock()
			s.giro++
			s.Unlock()
		}
		solo := len(l) == 1
		var err error
		if len(normali) > 0 {
			con := conNormali
			if _, n := porteDaProvare(solo); con == "nmap" && n > 0 {
				con = fmt.Sprintf("nmap, %d ports", n) // il confronto fra due ascolti vale solo a parità di porte provate
			}
			e := func(ip string, p []portaAperta) { esito(con, ip, p) }
			if conNormali == "nmap" {
				err = conNmap(ctx, normali, solo, e)
			} else {
				conIlNostro(ctx, normali, solo, func(bersaglio) (context.Context, bool) { return ctx, true }, e)
			}
		}
		if len(dentro) == 0 || ctx.Err() != nil {
			return err
		}
		via, note, chiudi := smista(ctx, scheda, dentro, true, miei)
		defer chiudi()
		conIlNostro(ctx, dentro, solo, via, func(ip string, p []portaAperta) { esito("basic scan with VLAN tag", ip, p) })
		return cmp.Or(err, s.annota(a, note, fatti))
	})
	return nil
}

// porteProduzione non si toccano quando si controllano più apparati insieme: fra i non riconosciuti può esserci un PLC.
func porteProduzione() (l []int) {
	for p, n := range porteTCP {
		if voceDi(n).famiglia == "Industrial" {
			l = append(l, p)
		}
	}
	slices.Sort(l)
	return
}

type hostNmap struct {
	Scaduto   bool `xml:"timedout,attr"`
	Indirizzi []struct {
		Addr string `xml:"addr,attr"`
		Tipo string `xml:"addrtype,attr"`
	} `xml:"address"`
	Porte []struct {
		Proto string `xml:"protocol,attr"`
		N     int    `xml:"portid,attr"`
		Stato struct {
			S string `xml:"state,attr"`
		} `xml:"state"`
		Servizio struct {
			Nome     string `xml:"name,attr"`
			Prodotto string `xml:"product,attr"`
			Versione string `xml:"version,attr"`
		} `xml:"service"`
	} `xml:"ports>port"`
}

func argomentiNmap(l []bersaglio, solo bool) []string {
	// -sT: connessioni normali, senza bisogno di amministratore. -Pn: gli apparati sono già noti.
	arg := []string{"-n", "-Pn", "-sT", "-sV", "--version-light", "-T3", "--open",
		// chi scarta le richieste farebbe rallentare nmap da solo, da 80 secondi a oltre 4 minuti
		"--min-parallelism", "20", "--max-retries", "1", "--max-rtt-timeout", "500ms", "--host-timeout", "5m", "--max-hostgroup", "16", "-oX", "-"}
	if elenco, _ := porteDaProvare(solo); elenco != "" {
		arg = append(arg, "-p", elenco)
	}
	if !solo {
		arg = append(arg, "--exclude-ports", elencoNumeri(porteProduzione()))
	}
	for _, b := range l {
		arg = append(arg, b.ip)
	}
	return arg
}

func conNmap(ctx context.Context, l []bersaglio, solo bool, esito func(string, []portaAperta)) error {
	c := exec.CommandContext(ctx, trova("nmap"), argomentiNmap(l, solo)...)
	var errori coda
	c.Stderr = &errori
	o, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	scaduti := leggiNmap(o, l, esito)
	io.Copy(io.Discard, o)
	if err := c.Wait(); err != nil && ctx.Err() == nil {
		return fmt.Errorf("nmap stopped: %s", cmp.Or(strings.TrimSpace(errori.String()), err.Error()))
	}
	if len(scaduti) > 0 && ctx.Err() == nil {
		return fmt.Errorf("nmap ran out of time on %s: the ports of these devices are unknown", strings.Join(scaduti, ", "))
	}
	return nil
}

// leggiNmap legge l'XML mentre arriva. Nomi e versioni li dichiara l'apparato: si ripuliscono come ogni dato di rete.
// Con --open nmap tace su chi non ha niente di aperto: lo si segna alla fine, se è arrivato in fondo.
func leggiNmap(r io.Reader, l []bersaglio, esito func(string, []portaAperta)) (scaduti []string) {
	d := xml.NewDecoder(r)
	visti := map[string]bool{}
	for {
		t, err := d.Token()
		if err != nil {
			return
		}
		e, ok := t.(xml.StartElement)
		if ok && e.Name.Local == "runstats" {
			break
		}
		if !ok || e.Name.Local != "host" {
			continue
		}
		var h hostNmap
		if d.DecodeElement(&h, &e) != nil {
			return
		}
		ip, aperte := "", []portaAperta{}
		for _, a := range h.Indirizzi {
			if a.Tipo == "ipv4" {
				ip = a.Addr
			}
		}
		for _, p := range h.Porte {
			if p.Stato.S != "open" {
				continue
			}
			g := p.Proto + "/" + strconv.Itoa(p.N)
			n := nomeProto(g)
			if u := nomeProto("udp/" + strconv.Itoa(p.N)); voceDi(n).famiglia == famigliaAltra && voceDi(u).famiglia != famigliaAltra {
				n = u // DNS e simili
			}
			if x := pulisci([]byte(p.Servizio.Nome)); voceDi(n).famiglia == famigliaAltra && x != "" && x != "unknown" && x != "tcpwrapped" {
				n = x
			}
			aperte = append(aperte, portaAperta{g, n, pulisci([]byte(strings.TrimSpace(p.Servizio.Prodotto + " " + p.Servizio.Versione)))})
		}
		visti[ip] = true
		if h.Scaduto { // abbandonato a metà: non vuol dire «nessuna porta aperta»
			scaduti = append(scaduti, ip)
			continue
		}
		esito(ip, aperte)
	}
	for _, b := range l {
		if !visti[b.ip] {
			esito(b.ip, []portaAperta{})
		}
	}
	return
}

// conIlNostro prova ad aprire le porte che l'app conosce, e chiude subito: niente versioni.
func conIlNostro(ctx context.Context, l []bersaglio, solo bool, via func(bersaglio) (context.Context, bool), esito func(string, []portaAperta)) {
	numeri := slices.Sorted(maps.Keys(porteTCP))
	if !solo {
		no := porteProduzione()
		numeri = slices.DeleteFunc(numeri, func(n int) bool { return slices.Contains(no, n) })
	}
	var g squadra
	posti := make(chan struct{}, 8)
	for _, b := range l {
		select {
		case posti <- struct{}{}:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
		g.Go(func() {
			defer func() { <-posti }()
			v, si := via(b)
			if !si {
				return
			}
			aperte := provaPorte(v, b.ip, numeri)
			if ctx.Err() == nil {
				esito(b.ip, aperte)
			}
		})
	}
	g.Wait()
}

func provaPorte(ctx context.Context, ip string, numeri []int) []portaAperta {
	var m sync.Mutex
	var g squadra
	buone := []int{}
	posti := make(chan struct{}, 10)
	for _, n := range numeri {
		posti <- struct{}{}
		g.Go(func() {
			defer func() { <-posti }()
			if c, err := allaccia(ctx, "tcp4", net.JoinHostPort(ip, strconv.Itoa(n)), time.Second); err == nil {
				c.Close()
				m.Lock()
				buone = append(buone, n)
				m.Unlock()
			}
		})
	}
	g.Wait()
	slices.Sort(buone)
	out := []portaAperta{}
	for _, n := range buone {
		p := portaAperta{Porta: "tcp/" + strconv.Itoa(n), Nome: porteTCP[n]}
		if ctx.Value(chiavePila{}) != nil { // qui nmap non arriva: la versione la dice il servizio, se vuole
			p.Versione = taglia(insegna(ctx, ip, n), 80)
		}
		out = append(out, p)
	}
	return out
}
