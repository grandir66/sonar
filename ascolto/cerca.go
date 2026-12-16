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
	"maps"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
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
	go func() {
		defer close(a.chiusa)
		err := lavoro(ctx, a, st)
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

type reteTrovata struct {
	Rete      string `json:"rete"`
	IO        string `json:"io"`
	Indirizzi int    `json:"indirizzi"`
}

// daCercare dice alla conferma che cosa verrebbe interrogato.
func daCercare(p string) (*reteTrovata, error) {
	io, n, err := reteDi(p)
	if err != nil {
		return nil, err
	}
	if q := quantiIndirizzi(n); q > indirizziMax {
		return nil, fmt.Errorf("network %s has %d addresses: too many, the maximum is %d", n, q, indirizziMax)
	}
	return &reteTrovata{n.String(), io.String(), quantiIndirizzi(n)}, nil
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
		return errors.New("you are viewing a saved session, possibly from another network: start a new one first")
	}
	if !vuoto && p != "" && p != s.porta {
		return fmt.Errorf("this map belongs to interface %s: pick that one, or start a new session", s.porta)
	}
	return nil
}

func (s *sessione) cercaApparati(p, titolo, rete string) error {
	q, err := daCercare(p)
	if err != nil {
		return err
	}
	if q.Rete != rete {
		return fmt.Errorf("the network has changed, it is now %s: try again", q.Rete)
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
		s.stato, s.dir, s.porta, s.errore, s.numero = nuovoStato(taglia(titolo, 80)), "", p, "", s.numero+1
		s.stato.S.Gateway = gatewayLocale(p)
	}
	s.stato.Lock()
	s.stato.mio = macDi(p)
	s.stato.Unlock()
	s.comincia(controllo{Cosa: "Find devices", Dove: q.Rete, Con: "ARP", Quanti: q.Indirizzi}, func(ctx context.Context, a *attivita, st *stato) error {
		return s.giroARP(ctx, a, st, p)
	})
	return nil
}

// giroARP manda un pacchetto vuoto a ogni indirizzo: per recapitarlo il sistema deve chiedere «chi è?» (ARP).
// Così non servono permessi. Poi si legge chi ha risposto.
func (s *sessione) giroARP(ctx context.Context, a *attivita, st *stato, p string) error {
	io, n, err := reteDi(p)
	if err != nil {
		return err
	}
	pc, err := (&net.ListenConfig{Control: legaA(p)}).ListenPacket(ctx, "udp4", netip.AddrPortFrom(io, 0).String())
	if err != nil {
		return err
	}
	c := pc.(*net.UDPConn)
	defer c.Close()
	// mai fermi per sempre: se il sistema trattiene i pacchetti, si chiude e lo si dice
	fine := time.Now().Add(time.Minute + time.Duration(a.Quanti)*40*time.Millisecond)
	c.SetDeadline(fine)
	trovati := map[string]bool{}
	// meglio le nostre richieste sul cavo; senza il permesso si fa chiedere al sistema
	vicini := func() map[string]string { return viciniARP(p) }
	chiedi := func(x netip.Addr) error {
		_, err := c.WriteToUDPAddrPort([]byte{0}, netip.AddrPortFrom(x, 9))
		return err
	}
	if d, err := apriARP(p, io); err == nil {
		defer d.chiudi()
		vicini, chiedi = d.vicini, d.chiedi
	} else if suMac {
		x := n.Addr().Next()
		if x == io {
			x = x.Next()
		}
		if rubata(io, x) {
			return errors.New("an active VPN is taking over the route to this network: turn it off and try again")
		}
	}
	fatti, partiti := 0, 0
	guarda := func() {
		for ip, m := range vicini() {
			x, err := netip.ParseAddr(ip)
			if err != nil || !n.Contains(x) || x == io || trovati[ip] {
				continue
			}
			trovati[ip] = true
			st.trovato(x, m)
			s.Lock()
			s.giro++
			s.Unlock()
		}
		s.avanza(a, fatti, len(trovati))
	}
	for giro := range 2 {
		x := n.Addr().Next()
		for i := range a.Quanti {
			if ctx.Err() != nil {
				guarda()
				return nil
			}
			if time.Now().After(fine) {
				return errors.New("the search is not progressing: try again")
			}
			if x != io && !trovati[x.String()] {
				if chiedi(x) == nil {
					partiti++
				}
				time.Sleep(8 * time.Millisecond)
			}
			if giro == 0 {
				fatti = i + 1
			}
			if i%100 == 99 {
				guarda()
			}
			x = x.Next()
		}
		if partiti == 0 {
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
func (s *stato) trovato(ip netip.Addr, m string) {
	b := bm6(m)
	if b == nil || b[0]&1 != 0 {
		return
	}
	s.Lock()
	defer s.Unlock()
	t := float64(time.Now().Unix())
	s.segna(t)
	r, nuovo := s.rec(0, m)
	r.Ultimo, r.Cercato = s.ora, t
	s.addIP(r, ip.AsSlice(), "arp")
	if nuovo {
		s.evento("New device", "0|"+m)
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

func (s *sessione) controllaPorte(id []string) error {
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
	s.comincia(c, func(ctx context.Context, a *attivita, st *stato) error {
		fatti, aperti := 0, 0
		var m sync.Mutex
		esito := func(ip string, p []portaAperta) {
			m.Lock()
			defer m.Unlock()
			i := slices.IndexFunc(l, func(b bersaglio) bool { return b.ip == ip })
			if i < 0 {
				return
			}
			st.Lock()
			t := float64(time.Now().Unix())
			st.segna(t)
			st.S.Porte.metti(l[i].chiave, &esitoPorte{t, a.Con, p})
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
		if a.Con == "nmap" {
			return conNmap(ctx, l, esito)
		}
		conIlNostro(ctx, l, esito)
		return nil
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

func argomentiNmap(l []bersaglio) []string {
	// -sT: connessioni normali, senza bisogno di amministratore. -Pn: gli apparati sono già noti.
	arg := []string{"-n", "-Pn", "-sT", "-sV", "--version-light", "-T3", "--open",
		// chi scarta le richieste farebbe rallentare nmap da solo, da 80 secondi a oltre 4 minuti
		"--min-parallelism", "20", "--max-retries", "1", "--max-rtt-timeout", "500ms", "--host-timeout", "5m", "--max-hostgroup", "16", "-oX", "-"}
	if len(l) > 1 {
		var p []string
		for _, n := range porteProduzione() {
			p = append(p, strconv.Itoa(n))
		}
		arg = append(arg, "--exclude-ports", strings.Join(p, ","))
	}
	for _, b := range l {
		arg = append(arg, b.ip)
	}
	return arg
}

func conNmap(ctx context.Context, l []bersaglio, esito func(string, []portaAperta)) error {
	c := exec.CommandContext(ctx, trova("nmap"), argomentiNmap(l)...)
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
func conIlNostro(ctx context.Context, l []bersaglio, esito func(string, []portaAperta)) {
	numeri := slices.Sorted(maps.Keys(porteTCP))
	if len(l) > 1 {
		no := porteProduzione()
		numeri = slices.DeleteFunc(numeri, func(n int) bool { return slices.Contains(no, n) })
	}
	var g sync.WaitGroup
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
			aperte := provaPorte(ctx, b.ip, numeri)
			if ctx.Err() == nil {
				esito(b.ip, aperte)
			}
		})
	}
	g.Wait()
}

func provaPorte(ctx context.Context, ip string, numeri []int) []portaAperta {
	var m sync.Mutex
	var g sync.WaitGroup
	buone := []int{}
	posti := make(chan struct{}, 10)
	for _, n := range numeri {
		posti <- struct{}{}
		g.Go(func() {
			defer func() { <-posti }()
			d := net.Dialer{Timeout: time.Second}
			if c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip, strconv.Itoa(n))); err == nil {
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
		out = append(out, portaAperta{Porta: "tcp/" + strconv.Itoa(n), Nome: porteTCP[n]})
	}
	return out
}
