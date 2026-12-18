// Ascolto passivo della rete con mappa dal vivo: un solo programma, con la pagina dentro.
//
//go:debug x509negativeserial=1
package main

import (
	"bytes"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

//go:embed web/index.html
var pagina []byte

// marchio: logo facoltativo di chi costruisce la sua copia (web/marchio.png, vedi il tag «marchio»). Vuoto: non si vede niente.
var marchio []byte

// agenti: l'installazione degli agenti sui computer, che c'è solo in chi costruisce la copia col suo marchio.
var (
	agenti func(s *sessione, r *http.Request, b []byte) (any, error)
)

func init() {
	if len(marchio) > 0 {
		pagina = bytes.Replace(pagina, []byte("<!--marchio-->"), []byte(`<img alt="" src="data:image/png;base64,`+base64.StdEncoding.EncodeToString(marchio)+`">`), 1)
	}
}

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

// disegna: la disposizione della mappa decisa a mano. Per il motore è un pezzo di JSON da tenere con la sessione.
func (s *sessione) disegna(b []byte) error {
	if len(b) > 400000 || len(b) < 2 || b[0] != '{' || !json.Valid(b) {
		return errors.New("unreadable layout")
	}
	s.Lock()
	defer s.Unlock()
	s.stato.Lock()
	defer s.stato.Unlock()
	s.stato.S.Disegno = slices.Clone(b)
	s.giro++
	return nil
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
	if agenti != nil && strings.HasPrefix(r.URL.Path, "/api/agenti") {
		return agenti(s, r, b)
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
			Porta    string
			Minuti   json.Number
			Tutto    bool
			Continua bool
		}
		if err := leggi(&x); err != nil {
			return nil, err
		}
		m, _ := x.Minuti.Int64()
		return nil, s.avvia(x.Porta, int(max(0, min(m, 60*24*365))), x.etichetta, x.Tutto, x.Continua)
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
	case "/api/a-fondo":
		var x domandaAFondo
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.aFondo(x)
	case "/api/proxmox-chi":
		var x struct {
			Indirizzo string
			VMware    bool
		}
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return presentaPx(x.Indirizzo, x.VMware)
	case "/api/proxmox":
		var x domandaPx
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.leggiProxmox(x)
	case "/api/vmware":
		var x domandaPx
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.leggiDaVMware(x)
	case "/api/dominio-chi":
		var x struct{ Indirizzo string }
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return presentaAD(x.Indirizzo)
	case "/api/dominio":
		var x domandaPx
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.leggiDominio(x)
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
	case "/api/trova-porta":
		var x struct {
			Indirizzo, Comunita string
			Apparati            []string
		}
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.trovaPorte(x.Indirizzo, x.Comunita, x.Apparati)
	case "/api/invio":
		return statoInvio()
	case "/api/autorizza":
		var x struct{ Codice string }
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return autorizza(x.Codice)
	case "/api/clienti":
		var x struct{ Cerca string }
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return cercaClienti(x.Cerca)
	case "/api/invia":
		var x struct{ Cliente, Sede string }
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return s.invia(x.Cliente, x.Sede)
	case "/api/prodotti":
		var x struct {
			Apparati []string
			Comunita string
			Senza    bool
		}
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.leggiProdotti(x.Apparati, x.Comunita, x.Senza)
	case "/api/prodotto":
		var x struct {
			Mac string
			prodotto
		}
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return nil, s.prodottoMio(x.Mac, x.prodotto)
	case "/api/prodotti-excel":
		return s.excelProdotti()
	case "/api/cablaggio":
		return s.cablaggio()
	case "/api/confronta":
		var x struct{ Con string }
		if err := leggi(&x); err != nil {
			return nil, err
		}
		return s.confronta(x.Con)
	case "/api/novita":
		return cercaNovita()
	case "/api/aggiorna":
		return installaNovita()
	case "/api/basta":
		s.fermaControllo()
		return nil, nil
	case "/api/percorso":
		return nil, s.percorso()
	case "/api/disegno":
		return nil, s.disegna(b)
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
			rispondiJSON(w, 200, map[string]any{"porte": porte(), "tipi": nomiTipi, "sonar": versioneSonar, "agenti": agenti != nil, "senza_password": senzaPassword(), "nmap": trova("nmap") != ""})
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
