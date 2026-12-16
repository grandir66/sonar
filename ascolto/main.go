// Ascolto passivo della rete con mappa dal vivo: un solo programma, con la pagina dentro.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

//go:embed web/index.html
var pagina []byte

const richiestaMax = 600_000_000

func apriFuori(x string) {
	c := exec.Command("xdg-open", x)
	if suMac {
		c = exec.Command("open", x)
	}
	if suWin {
		if c = exec.Command("explorer.exe", x); strings.HasPrefix(x, "http") {
			c = exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", x)
		}
	}
	if c.Start() == nil {
		go c.Wait()
	}
}

func rispondi(w http.ResponseWriter, cod int, tipo string, b []byte) {
	h := w.Header()
	h.Set("Content-Type", tipo)
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(cod)
	w.Write(b)
}

func rispondiJSON(w http.ResponseWriter, cod int, x any) {
	b, err := json.Marshal(x)
	if err != nil {
		cod, b = 500, []byte(`{"errore":"reply failed"}`)
	}
	rispondi(w, cod, "application/json; charset=utf-8", b)
}

func errore(w http.ResponseWriter, cod int, t string) {
	rispondiJSON(w, cod, map[string]string{"errore": t})
}

func secondi(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return float64(t.UnixMilli()) / 1000
}

// situazione: lo stato per la pagina; la vista solo se è cambiata da quella che la pagina ha già.
func (s *sessione) situazione(da string) map[string]any {
	s.Lock()
	defer s.Unlock()
	s.stato.Lock()
	defer s.stato.Unlock()
	vivo := s.vivo()
	ver := fmt.Sprintf("%d-%d-%t-%s-%d", s.numero, s.stato.S.Pacchetti, vivo, s.errore, s.giro)
	x := map[string]any{"versione": ver, "vivo": vivo, "errore": s.errore, "porta": s.porta, "adesso": secondi(time.Now()), "cartella": s.dir, "aperta": s.porta == "" && !vivo && s.stato.S.Mac.n() > 0, "avviata": nil, "fine_prevista": nil}
	if vivo {
		x["avviata"], x["fine_prevista"] = secondi(s.avviata), secondi(s.fine)
	}
	if s.att != nil {
		x["controllo"] = *s.att
	}
	if da != ver {
		x["vista"] = vista(s.stato.S)
	}
	return x
}

type correzioneChiesta struct {
	Mac, Nome, Tipo string
	Rete            *string
}

func (s *sessione) correggi(x correzioneChiesta) error {
	s.Lock()
	defer s.Unlock()
	s.stato.Lock()
	defer s.stato.Unlock()
	d := s.stato.S
	switch {
	case x.Rete != nil:
		d.NomiReti.metti(*x.Rete, taglia(x.Nome, 60))
	default:
		if x.Tipo != "" && !slices.Contains(nomiTipi, x.Tipo) {
			return errors.New("unknown type")
		}
		if x.Mac == "" {
			return errors.New("the device is missing")
		}
		d.Correzioni.metti(x.Mac, correzione{taglia(x.Nome, 80), x.Tipo})
	}
	s.giro++
	return nil
}

func (s *sessione) comando(r *http.Request) (any, error) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	if r.URL.Path == "/api/apri" {
		n := r.URL.Query().Get("nome")
		if n == "" {
			n = "capture"
		}
		return nil, s.apri(b, n)
	}
	leggi := func(x any) error {
		if len(b) == 0 {
			return nil
		}
		if json.Unmarshal(b, x) != nil {
			return errors.New("unreadable request")
		}
		return nil
	}
	switch r.URL.Path {
	case "/api/avvia":
		var x struct {
			etichetta
			Porta  string
			Minuti json.Number
			Tutto  bool
		}
		if err := leggi(&x); err != nil {
			return nil, err
		}
		m, _ := x.Minuti.Int64()
		return nil, s.avvia(x.Porta, int(max(0, min(m, 60*24*365))), x.etichetta, x.Tutto)
	case "/api/ferma":
		s.ferma()
		return nil, nil
	case "/api/salva":
		f, err := s.salva()
		if err == nil && f == "" {
			err = errors.New("there is nothing to save yet")
		}
		return map[string]string{"file": f}, err
	case "/api/riapri":
		var x struct{ Nome string }
		if err := leggi(&x); err != nil {
			return nil, err
		}
		if !slices.Contains(s.salvati(), x.Nome) { // solo i nomi dell'elenco, mai un percorso
			return nil, errors.New("session not found")
		}
		f, err := s.leggiSalvato(x.Nome)
		if err != nil {
			return nil, err
		}
		if err := s.apri(f, x.Nome); err != nil {
			return nil, err
		}
		s.Lock()
		s.origine = x.Nome
		s.Unlock()
		return nil, nil
	case "/api/sessioni":
		var x struct{ Cerca string }
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return map[string]any{"sessioni": s.elenco(x.Cerca)}, nil
	case "/api/etichetta":
		var x struct {
			Nome string // vuoto: quella aperta
			etichetta
		}
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.etichetta(x.Nome, x.etichetta.pulita())
	case "/api/riprendi":
		var x struct{ Porta string }
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.riprendi(x.Porta)
	case "/api/cerca":
		var x struct {
			etichetta
			Porta string
			Reti  []reteCerca
		}
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.cercaApparati(x.Porta, x.etichetta, x.Reti)
	case "/api/controlla":
		var x struct {
			Apparati []string
			colTag
		}
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.controllaPorte(x.Apparati, x.colTag)
	case "/api/riconosci":
		var x struct {
			Apparati []string
			colTag
		}
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.riconosci(x.Apparati, x.colTag)
	case "/api/switch":
		var x struct {
			Indirizzi []string
			Comunita  string
			Vicini    bool
			Riprendi  bool // si continua una mappa: chi è già stato letto non si rilegge
		}
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.leggiGliSwitch(x.Indirizzi, x.Comunita, x.Vicini, x.Riprendi)
	case "/api/errori":
		var x struct {
			Porta, Indirizzo, Comunita string
			Secondi                    int
		}
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.controllaErrori(x.Porta, x.Indirizzo, x.Comunita, x.Secondi)
	case "/api/cablaggio":
		return s.cablaggio()
	case "/api/confronta":
		var x struct{ Con string }
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return s.confronta(x.Con)
	case "/api/basta":
		s.fermaControllo()
		return nil, nil
	case "/api/percorso":
		return nil, s.percorso()
	case "/api/correggi":
		var x correzioneChiesta
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.correggi(x)
	case "/api/mostra":
		s.Lock()
		defer s.Unlock()
		if s.dir != "" {
			apriFuori(s.dir)
		}
		return nil, nil
	case "/api/esporta":
		var x disegni
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return s.esporta(x)
	}
	return nil, errors.New("unknown command")
}

func gestore(s *sessione, gettone string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if x := recover(); x != nil {
				log.Printf("%s: %v", r.URL.Path, x)
				errore(w, 500, "failed: internal error")
			}
		}()
		casa := r.Host[:max(0, strings.LastIndex(r.Host, ":"))]
		g := r.Header.Get("X-Gettone")
		if g == "" {
			g = r.URL.Query().Get("g")
		}
		if casa != "127.0.0.1" && casa != "localhost" || subtle.ConstantTimeCompare([]byte(g), []byte(gettone)) != 1 {
			errore(w, 403, "Open the full address printed at startup.")
			return
		}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, richiestaMax)
			x, err := s.comando(r)
			if err != nil {
				errore(w, 400, err.Error())
			} else if x == nil {
				rispondiJSON(w, 200, map[string]bool{"ok": true})
			} else {
				rispondiJSON(w, 200, x)
			}
			return
		}
		switch r.URL.Path {
		case "/":
			rispondi(w, 200, "text/html; charset=utf-8", pagina)
		case "/api/porte":
			rispondiJSON(w, 200, map[string]any{"porte": porte(), "tipi": nomiTipi, "senza_password": senzaPassword(), "nmap": trova("nmap") != ""})
		case "/api/rete":
			rispondiJSON(w, 200, s.daCercare(r.URL.Query().Get("porta")))
		case "/api/stato":
			rispondiJSON(w, 200, s.situazione(r.URL.Query().Get("da")))
		case "/report":
			s.Lock()
			d := s.dir
			s.Unlock()
			if b, err := os.ReadFile(filepath.Join(d, "report.html")); d != "" && err == nil {
				rispondi(w, 200, "text/html; charset=utf-8", b)
				return
			}
			fallthrough
		default:
			errore(w, 404, "not found")
		}
	})
}

func main() {
	log.SetFlags(0)
	casa, _ := os.UserHomeDir()
	cart := filepath.Join(casa, "sonar")
	if suWin {
		cart = filepath.Join(casa, "Sonar")
	}
	if suMac {
		cart = filepath.Join(casa, "Documents", "Sonar")
	}
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Sonar: passive network listening with a live map.\n\nUsage: sonar [options] [.json, .pcap or .pcapng file]")
		flag.PrintDefaults()
	}
	portaWeb := flag.Int("port", 0, "port of the local page (default: a free one)")
	base := flag.String("folder", cart, "where sessions are saved")
	zitto := flag.Bool("no-open", false, "do not open the browser: only print the address")
	flag.Parse()

	s := nuovaSessione(*base)
	if *base == cart {
		s.vecchia = filepath.Join(casa, "ascolti-di-rete")
		if suMac {
			s.vecchia = filepath.Join(casa, "Documents", "Ascolti di rete")
		}
	}
	if f := flag.Arg(0); f != "" {
		b, err := os.ReadFile(f)
		if err == nil {
			err = s.apri(b, f)
		}
		if err != nil {
			log.Fatalf("Cannot open %s: %v", f, err)
		}
	}
	c := make([]byte, 18)
	rand.Read(c)
	g := base64.RawURLEncoding.EncodeToString(c)
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *portaWeb))
	if err != nil {
		log.Fatalf("The local page does not start: %v", err)
	}
	u := fmt.Sprintf("http://%s/?g=%s", l.Addr(), g)
	fmt.Println(u)
	if suWin {
		fmt.Println("Sonar is open in your browser. Keep this window open: closing it closes Sonar.")
	}
	basta := make(chan os.Signal, 1)
	signal.Notify(basta, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() { log.Fatal(http.Serve(l, gestore(s, g))) }()
	if !*zitto {
		apriFuori(u)
	}
	<-basta
	s.fermaControllo()
	s.ferma()
}
