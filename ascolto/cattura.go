package main

// Cattura con tcpdump, salvataggio e apertura dei file.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const suMac, suWin = runtime.GOOS == "darwin", runtime.GOOS == "windows"

// lettore: il programma che ascolta. Su Windows è quello di Wireshark.
func lettore() (string, error) {
	if suWin {
		if p := trova("dumpcap"); p != "" {
			return p, nil
		}
		return "", errors.New("Wireshark is missing: install it from wireshark.org, leaving Npcap selected, and try again")
	}
	if p := trova("tcpdump"); p != "" {
		return p, nil
	}
	return "", errors.New("tcpdump is missing: install it and try again")
}

// trova cerca un programma nel PATH e nelle cartelle di sistema, che un'app o un utente normale spesso non hanno.
func trova(nome string) string {
	if p, err := exec.LookPath(nome); err == nil {
		return p
	}
	l := []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}
	if suWin {
		l = nil
		for _, v := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
			if c := os.Getenv(v); c != "" {
				l = append(l, c+`\Wireshark`, c+`\Nmap`, c+`\Google\Chrome\Application`, c+`\Microsoft\Edge\Application`)
			}
		}
	}
	for _, d := range l {
		if p, err := exec.LookPath(filepath.Join(d, nome)); err == nil {
			return p
		}
	}
	return ""
}

func uscita(secondi int, nome string, arg ...string) string {
	c, basta := context.WithTimeout(context.Background(), time.Duration(secondi)*time.Second)
	defer basta()
	b, _ := exec.CommandContext(c, trova(nome), arg...).Output()
	return string(b)
}

func gruppo(re, testo string) string {
	if m := regexp.MustCompile(re).FindStringSubmatch(testo); m != nil {
		return m[1]
	}
	return ""
}

type porta struct {
	ID     string `json:"id"`
	Nome   string `json:"nome"`
	Attiva bool   `json:"attiva"`
	IP     string `json:"ip"`
}

var (
	rePortaMac = regexp.MustCompile(`^(en|bridge)\d`)
	reFinte    = regexp.MustCompile(`^(tap|veth|fw|docker|tun|wg|wt\d|br-[0-9a-f]{12}$)`)
	reNomiMac  = regexp.MustCompile(`Hardware Port: (.+)\nDevice: (\S+)`)
)

// primoIP: una porta con un indirizzo è quasi sempre quella collegata, e va proposta per prima.
func primoIP(porta string) string {
	if i, err := net.InterfaceByName(porta); err == nil {
		l, _ := i.Addrs()
		for _, a := range l {
			if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
				return n.IP.String()
			}
		}
	}
	return ""
}

// porte su cui si può ascoltare.
func porte() []porta {
	out := []porta{}
	if suWin {
		out = porteWin()
	} else if suMac {
		nomi := map[string]string{}
		for _, m := range reNomiMac.FindAllStringSubmatch(uscita(8, "networksetup", "-listallhardwareports"), -1) {
			nomi[m[2]] = m[1]
		}
		for _, i := range strings.Fields(uscita(5, "ifconfig", "-l")) {
			if !rePortaMac.MatchString(i) {
				continue
			}
			s := uscita(5, "ifconfig", i)
			n := nomi[i]
			if n == "" {
				n = i
			}
			out = append(out, porta{i, n, strings.Contains(s, "status: active"), gruppo(`inet (\S+)`, s)})
		}
	} else {
		l, _ := filepath.Glob("/sys/class/net/*")
		for _, p := range l {
			i := filepath.Base(p)
			if i == "lo" || reFinte.MatchString(i) {
				continue
			}
			b, _ := os.ReadFile(p + "/operstate")
			st := strings.TrimSpace(string(b))
			out = append(out, porta{i, i, st == "up" || st == "unknown", primoIP(i)})
		}
	}
	// per prima quella da cui questo computer esce in rete
	uscente := gruppo(`interface: (\S+)`, uscita(5, "route", "-n", "get", "default"))
	if suWin {
		uscente = ""
		for _, p := range out {
			if uscente == "" && p.Attiva && gatewayWin(p.ID) != "" {
				uscente = p.ID
			}
		}
	} else if !suMac {
		uscente = gruppo(`default .*dev (\S+)`, uscita(5, "ip", "-4", "route", "show", "default"))
	}
	peso := func(p porta) int {
		n := 0
		if p.ID == uscente {
			return -1
		}
		if !p.Attiva {
			n += 2
		}
		if p.IP == "" {
			n++
		}
		return n
	}
	slices.SortStableFunc(out, func(a, b porta) int {
		if d := peso(a) - peso(b); d != 0 {
			return d
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// gatewayLocale: (ip, mac) del gateway che questo computer già usa su quella porta. Si legge dal sistema, senza trasmettere.
func gatewayLocale(p string) []string {
	ip, vicini := "", ""
	if suWin {
		ip = gatewayWin(p)
		if ip == "" {
			return nil
		}
		m := gruppo(`(?m)^\s*`+regexp.QuoteMeta(ip)+`\s+((?:[0-9a-f]{2}-){5}[0-9a-f]{2})\s`, uscita(5, "arp", "-a", ip))
		return []string{ip, strings.ReplaceAll(m, "-", ":")}
	}
	if suMac {
		ip = gruppo(`gateway: (\d+\.\d+\.\d+\.\d+)`, uscita(5, "route", "-n", "get", "-ifscope", p, "default"))
	} else {
		ip = gruppo(`default via (\d+\.\d+\.\d+\.\d+)`, uscita(5, "ip", "-4", "route", "show", "default", "dev", p))
	}
	if ip == "" {
		return nil
	}
	if suMac {
		vicini = uscita(5, "arp", "-n", ip)
	} else {
		vicini = uscita(5, "ip", "neigh", "show", ip)
	}
	m := gruppo(`((?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2})`, vicini)
	if m != "" {
		m = macPieno(m)
	}
	return []string{ip, m}
}

func macDi(p string) string {
	if suWin {
		if i, err := net.InterfaceByName(p); err == nil && len(i.HardwareAddr) == 6 {
			return i.HardwareAddr.String()
		}
		return ""
	}
	if suMac {
		return gruppo(`ether ([0-9a-f:]{17})`, uscita(5, "ifconfig", p))
	}
	b, _ := os.ReadFile("/sys/class/net/" + p + "/address")
	return gruppo(`^([0-9a-f:]{17})$`, strings.TrimSpace(string(b)))
}

// senzaPassword: vero se l'utente può già ascoltare.
func senzaPassword() bool {
	if suWin || os.Geteuid() == 0 {
		return true
	}
	if suMac {
		return puoiAprire("/dev/bpf0")
	}
	return strings.Contains(uscita(5, "getcap", trova("tcpdump")), "cap_net_raw")
}

// coda tiene solo la fine di ciò che un programma scrive fra gli errori.
type coda struct {
	sync.Mutex
	b []byte
}

func (c *coda) Write(p []byte) (int, error) {
	c.Lock()
	defer c.Unlock()
	c.b = append(c.b, p...)
	if len(c.b) > 4096 {
		c.b = slices.Clone(c.b[len(c.b)-4096:])
	}
	return len(p), nil
}

func (c *coda) String() string { c.Lock(); defer c.Unlock(); return string(c.b) }

// cattura è un tcpdump in corso.
type cattura struct {
	cmd    *exec.Cmd
	errori coda
	flusso io.ReadCloser
	canale string        // cartella del canale, quando tcpdump gira da amministratore su Mac
	uscito chan struct{} // chiuso quando il programma è finito (solo col canale)
	viva   atomic.Bool
	persa  string // scritto prima di fermarsi, se la rete è caduta
	finita chan struct{}
	aperto chan struct{} // chiuso quando il canale è aperto in lettura
}

func (c *cattura) fifo() string { return filepath.Join(c.canale, "flusso") }

func avviaCattura(porta, filtro, quanto string, libero bool) (*cattura, error) {
	td, err := lettore()
	if err != nil {
		return nil, err
	}
	arg := []string{"-i", porta, "-n", "-s", quanto, "-U", "-w", "-"}
	if suWin {
		d, err := dispositivoWin(porta)
		if err != nil {
			return nil, err
		}
		arg = []string{"-i", d, "-s", quanto, "-q", "-P", "-w", "-"}
		if filtro != "" {
			arg = append(arg, "-f", filtro)
		}
	} else if filtro != "" {
		arg = append(arg, filtro)
	}
	c := &cattura{finita: make(chan struct{}), aperto: make(chan struct{})}
	switch {
	case libero:
		c.cmd = exec.Command(td, arg...)
	case suMac:
		// tcpdump da amministratore scrive in un canale nostro: il resto dell'app resta senza privilegi
		d, err := os.MkdirTemp("", "sonar-")
		if err != nil {
			return nil, err
		}
		c.canale, c.uscito = d, make(chan struct{})
		if err := creaCanale(c.fifo()); err != nil {
			os.RemoveAll(d)
			return nil, err
		}
		riga := fmt.Sprintf("%s -i %s -n -s %s -U -w '%s' '%s'", td, porta, quanto, c.fifo(), filtro)
		c.cmd = exec.Command("osascript", "-e", fmt.Sprintf(`do shell script "%s" with prompt "Sonar wants to read the traffic on %s." with administrator privileges`, riga, porta))
	case trova("pkexec") != "" && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""):
		c.cmd = exec.Command(trova("pkexec"), append([]string{td}, arg...)...)
	default:
		return nil, errors.New("administrator rights are needed: start the program with sudo")
	}
	c.cmd.Stderr = &c.errori
	if c.canale == "" {
		var err error
		if c.flusso, err = c.cmd.StdoutPipe(); err != nil {
			return nil, err
		}
	}
	if err := c.cmd.Start(); err != nil {
		os.RemoveAll(c.canale)
		return nil, err
	}
	c.viva.Store(true)
	if c.canale != "" {
		go func() { c.cmd.Wait(); close(c.uscito); c.sblocca() }()
	}
	return c, nil
}

// sblocca chi aspetta sul canale che tcpdump cominci: la password non è arrivata, o si è premuto Ferma.
func (c *cattura) sblocca() {
	// un tentativo solo non basta: circa una volta su dieci chi aspetta restava appeso
	for range 150 {
		chiudi, err := toccaCanale(c.fifo())
		select {
		case <-c.aperto:
		case <-time.After(20 * time.Millisecond):
		}
		if err == nil {
			chiudi()
		}
		select {
		case <-c.aperto:
			return
		default:
		}
	}
}

func (c *cattura) leggi(s *stato) error {
	if c.canale != "" {
		f, err := os.Open(c.fifo()) // aspetta finché qualcuno non scrive
		if err != nil {
			return err
		}
		close(c.aperto)
		c.flusso = f
	}
	_, err := leggiPcap(c.flusso, s, c.viva.Load)
	return err
}

// ferma chiede a tcpdump di uscire. Da amministratore non si può: chiuso il canale, esce al pacchetto successivo.
func (c *cattura) ferma() {
	c.viva.Store(false)
	if c.canale != "" {
		c.sblocca()
	} else if suWin {
		c.cmd.Process.Kill() // su Windows non si può chiedere con garbo
	} else if c.cmd.Process.Signal(syscall.SIGTERM) != nil {
		c.flusso.Close() // pkexec: stesso caso, senza il nostro permesso
	}
}

// chiudi aspetta la fine del programma, al più tre secondi, e rende ciò che ha scritto fra gli errori.
func (c *cattura) chiudi() string {
	if c.canale != "" {
		if c.flusso != nil {
			c.flusso.Close()
		}
		select {
		case <-c.uscito:
		case <-time.After(3 * time.Second):
		}
		os.RemoveAll(c.canale)
		return c.errori.String()
	}
	if suWin {
		c.cmd.Process.Kill()
	}
	c.cmd.Process.Signal(syscall.SIGTERM)
	f := make(chan struct{})
	go func() { c.cmd.Wait(); close(f) }()
	select {
	case <-f:
	case <-time.After(3 * time.Second):
	}
	return c.errori.String()
}

// sessione: l'ascolto che la finestra sta mostrando.
type sessione struct {
	sync.Mutex
	base, dir     string
	stato         *stato
	numero        int // cambia a ogni ascolto: la pagina capisce che deve ridisegnare
	giro          int
	errore, porta string
	cat           *cattura
	att           *attivita
	nAtt          int
	conf          *confronto
	origine       string // la sessione salvata che si sta guardando, finché non se ne scrive una copia
	indice        indice
	vecchia       string // dove salvava la versione italiana
	avviata, fine time.Time
}

func nuovaSessione(base string) *sessione { return &sessione{base: base, stato: nuovoStato("")} }

func (s *sessione) vivo() bool { return s.cat != nil && s.cat.viva.Load() }

var reDataCartella = regexp.MustCompile(`^\d{4}-\d\d-\d\d \d\d\.\d\d\.\d\d`)

var reNomeCartella = regexp.MustCompile(`[^\p{L}\p{N}_ .,-]`)

// cartella dell'ascolto corrente, creata alla prima scrittura.
func (s *sessione) cartella() (string, error) {
	if s.dir == "" {
		s.stato.Lock()
		t := strings.Trim(reNomeCartella.ReplaceAllString(s.stato.S.chiamata(), ""), " .")
		s.stato.Unlock()
		d := filepath.Join(s.base, strings.TrimSpace(time.Now().Format("2006-01-02 15.04.05")+" "+taglia(t, 60)))
		if err := os.MkdirAll(d, 0o700); err != nil {
			return "", err
		}
		s.dir = d
	}
	return s.dir, nil
}

func (s *sessione) salva() (string, error) {
	s.Lock()
	defer s.Unlock()
	return s.scrivi()
}

func (s *sessione) scrivi() (string, error) {
	s.stato.Lock()
	vuoto := s.stato.S.Mac.n() == 0
	s.stato.Unlock()
	if vuoto {
		return "", nil
	}
	d, err := s.cartella()
	if err != nil {
		return "", err
	}
	b, err := s.stato.json()
	if err != nil {
		return "", err
	}
	f := filepath.Join(d, fileSessione)
	if err := os.WriteFile(f+".tmp", b, 0o600); err != nil {
		return "", err
	}
	return f, os.Rename(f+".tmp", f)
}

// continua: l'ascolto si aggiunge alla sessione che c'è (anche una riaperta) invece di cominciarne una vuota.
func (s *sessione) avvia(p string, minuti int, di etichetta, tutto, continua bool) error {
	s.Lock()
	defer s.Unlock()
	if s.vivo() {
		return errors.New("already listening")
	}
	if s.inControllo() {
		return errors.New("a scan is running: stop it or wait for it to finish")
	}
	if s.cat != nil {
		select {
		case <-s.cat.finita:
		default:
			return errors.New("still closing the previous session: try again shortly")
		}
	}
	if !slices.ContainsFunc(porte(), func(x porta) bool { return x.ID == p }) {
		return errors.New("unknown interface")
	}
	if _, err := lettore(); err != nil {
		return err
	}
	// In copia: tutto tranne il traffico di questo computer. Bastano i primi 600 byte.
	fl, quanto := filtro, "1514"
	if tutto {
		fl, quanto = "", "600"
		if mio := macDi(p); mio != "" {
			fl = filtro + " or not ether host " + mio
		}
	}
	st := nuovoStato("")
	st.S.etichetta = di.pulita()
	st.S.Tutto = tutto
	st.S.Gateway = gatewayLocale(p)
	st.S.Mio = macDi(p)
	dir, origine := "", ""
	if continua {
		s.stato.Lock()
		if s.stato.S.Mac.n() > 0 {
			st, dir, origine = s.stato, s.dir, s.origine
			if st.S.Mio == "" {
				st.S.Mio = macDi(p)
			}
		}
		s.stato.Unlock()
	}
	c, err := avviaCattura(p, fl, quanto, senzaPassword())
	if err != nil {
		return err
	}
	s.stato, s.dir, s.origine, s.porta, s.errore, s.cat, s.numero = st, dir, origine, p, "", c, s.numero+1
	s.avviata, s.fine = time.Now(), time.Time{}
	if minuti > 0 {
		s.fine = s.avviata.Add(time.Duration(minuti) * time.Minute)
	}
	go s.ascolta(c, st)
	go s.custode(c, s.fine, nuovaGuardia(p))
	return nil
}

var rePersi = regexp.MustCompile(`(\d+) packets? dropped by kernel`)

func (s *sessione) ascolta(c *cattura, st *stato) {
	defer close(c.finita)
	err := c.leggi(st)
	voluto := !c.viva.Swap(false)
	coda := c.chiudi()
	testo := ""
	if voluto && c.persa != "" {
		testo = c.persa + ": listening stopped, and what was found is saved. It does not resume by itself: press “▶ Start” when the network is back."
	}
	if !voluto {
		righe := strings.Split(strings.TrimSpace(coda), "\n")
		basso := strings.ToLower(coda)
		switch {
		case strings.Contains(coda, "-128") || strings.Contains(basso, "annullat") || strings.Contains(basso, "cancel"):
			testo = "Password not entered: listening did not start."
		case strings.Contains(coda, "ermission") || strings.Contains(coda, "not permitted"):
			testo = "Permission denied: administrator rights are needed."
		case err != nil:
			testo = "Listening was interrupted. " + err.Error()
		default:
			testo = "Listening was interrupted. " + righe[len(righe)-1]
		}
	}
	// tcpdump lo dice alla fine: pacchetti persi per strada
	if m := rePersi.FindStringSubmatch(coda); m != nil {
		st.Lock()
		st.S.Persi, _ = strconv.Atoi(m[1])
		st.Unlock()
	}
	s.Lock()
	defer s.Unlock()
	if s.stato == st {
		s.errore = testo
		s.giro++
		s.scrivi()
	}
}

// custode salva ogni mezzo minuto e ferma all'ora prevista, o quando la rete cade.
func (s *sessione) custode(c *cattura, fine time.Time, g *guardia) {
	t := time.NewTicker(passo)
	defer t.Stop()
	for n := 1; ; n++ {
		select {
		case <-c.finita:
			return
		case <-t.C:
		}
		if !c.viva.Load() {
			return
		}
		if !fine.IsZero() && time.Now().After(fine) {
			s.ferma()
			return
		}
		if g != nil {
			if x := g.persa(time.Now()); x != "" {
				c.persa = x
				s.ferma()
				return
			}
		}
		if n%30 == 0 {
			s.salva()
		}
	}
}

func (s *sessione) ferma() {
	s.Lock()
	c, vivo := s.cat, s.vivo()
	s.Unlock()
	if !vivo {
		return
	}
	c.ferma()
	select {
	case <-c.finita:
	case <-time.After(4 * time.Second):
	}
	s.salva()
}

func (s *sessione) apri(b []byte, nome string) (err error) {
	s.Lock()
	defer s.Unlock()
	if s.vivo() {
		return errors.New("stop listening first")
	}
	if s.inControllo() {
		return errors.New("a scan is running: stop it or wait for it to finish")
	}
	// un file altrui può contenere di tutto: se non si lascia disegnare, si rifiuta qui
	defer func() {
		if x := recover(); x != nil {
			err = fmt.Errorf("cannot read the file: %v", x)
		}
	}()
	var st *stato
	if bytes.HasPrefix(b, []byte("{")) {
		if st, err = caricaStato(b); err != nil {
			return fmt.Errorf("cannot read the file: %w", err)
		}
	} else if st, err = apriCattura(b); err != nil {
		return err
	}
	if st.S.chiamata() == "" {
		n := filepath.Base(nome)
		for _, x := range []string{".json", ".pcap", ".pcapng", ".cap"} { // in una cartella «2026-12-16 10.12.00 sede» il punto non è un'estensione
			n = strings.TrimSuffix(n, x)
		}
		st.S.Titolo = taglia(strings.TrimSpace(reDataCartella.ReplaceAllString(n, "")), 60)
	}
	if st.S.Mio == "" && bytes.HasPrefix(b, []byte("{")) { // file più vecchi: ci si riconosce se è stato fatto da qui
		n := 0
		l, _ := net.Interfaces()
		for _, i := range l {
			if r := st.S.Mac.di("0|" + i.HardwareAddr.String()); r != nil && r.N > n { // con cavo e Wi-Fi insieme vale la più sentita
				n, st.S.Mio = r.N, i.HardwareAddr.String()
			}
		}
	}
	vista(st.S)
	s.stato, s.dir, s.origine, s.errore, s.porta, s.numero = st, "", "", "", "", s.numero+1
	return nil
}

// apriCattura passa da tcpdump, che legge anche pcapng.
func apriCattura(b []byte) (*stato, error) {
	td, err := lettore()
	if err != nil {
		return nil, err
	}
	f, err := os.CreateTemp("", "sonar-*.pcap")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := f.Write(b); err != nil {
		return nil, err
	}
	c := exec.Command(td, "-r", f.Name(), "-n", "-w", "-")
	if suWin {
		c = exec.Command(filepath.Join(filepath.Dir(td), "tshark.exe"), "-r", f.Name(), "-n", "-F", "pcap", "-w", "-")
	}
	o, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	defer func() { c.Process.Kill(); c.Wait() }()
	st := nuovoStato("")
	_, err = leggiPcap(o, st, func() bool { return true })
	return st, err
}

var reSalto = regexp.MustCompile(`^\s*(\d+)\s+(\d+\.\d+\.\d+\.\d+|\*)`)

// tracert: tre tempi, poi l'indirizzo o un testo nella lingua del sistema.
var reSaltoWin = regexp.MustCompile(`^\s*(\d+)\s+(?:(?:<?\d+ \S+|\*)\s+){3}(\d+\.\d+\.\d+\.\d+)?`)

// percorso è ATTIVO: l'unica funzione che trasmette.
func (s *sessione) percorso() error {
	nome, arg, re := "traceroute", []string{"-n", "-q", "1", "-w", "1", "-m", "10", "1.1.1.1"}, reSalto
	if suWin {
		nome, arg, re = "tracert", []string{"-d", "-h", "10", "-w", "1000", "1.1.1.1"}, reSaltoWin
	}
	if trova(nome) == "" {
		return errors.New(nome + " is missing: install it and try again")
	}
	l := []salto{}
	for _, r := range strings.Split(uscita(45, nome, arg...), "\n") {
		m := re.FindStringSubmatch(r)
		if m == nil {
			continue
		}
		x := salto{IP: strings.Trim(m[2], "*")}
		x.N, _ = strconv.Atoi(m[1])
		x.Interno = x.IP != "" && privato(x.IP)
		l = append(l, x)
	}
	for len(l) > 0 && l[len(l)-1].IP == "" {
		l = l[:len(l)-1]
	}
	if i := slices.IndexFunc(l, func(x salto) bool { return x.IP != "" && !x.Interno }); i >= 0 {
		l = l[:i+1]
	}
	s.Lock()
	defer s.Unlock()
	s.stato.Lock()
	s.stato.S.Percorso = l
	s.stato.Unlock()
	s.giro++
	if len(l) == 0 {
		return errors.New("no reply: the path is not visible from here")
	}
	return nil
}
