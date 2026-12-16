package main

// Le sessioni salvate: elenco, ricerca, cliente e sede.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

type voceSessione struct {
	Nome string `json:"nome"` // la cartella
	etichetta
	Titolo      string  `json:"titolo"`
	Inizio      float64 `json:"inizio"`
	Durata      float64 `json:"durata"`
	Dispositivi int     `json:"dispositivi"`
	Reti        int     `json:"reti"`
	Switch      int     `json:"switch"`
	Aperta      bool    `json:"aperta"`
	Rotta       bool    `json:"rotta"`   // non si legge
	Trovato     string  `json:"trovato"` // che cosa, dentro, risponde alla ricerca
	dentro      []string
}

// indice tiene ciò che si è già letto: un file si rilegge solo se è cambiato.
type indice struct {
	sync.Mutex
	m map[string]letta
}

type letta struct {
	quando time.Time
	quanto int64
	v      voceSessione
}

// salvate: cartella → file, dalla più recente.
func (s *sessione) salvate() (nomi []string, file map[string]string) {
	file = map[string]string{}
	for _, c := range []string{s.base, s.vecchia} { // fino alla 0.5.0 cartella e file avevano un nome italiano
		for _, n := range []string{fileSessione, "ascolto.json"} {
			l, _ := filepath.Glob(filepath.Join(c, "*", n))
			for _, f := range l {
				d := filepath.Base(filepath.Dir(f))
				if file[d] == "" {
					file[d] = f
					nomi = append(nomi, d)
				}
			}
		}
	}
	slices.SortFunc(nomi, func(a, b string) int { return strings.Compare(b, a) })
	return
}

// salvati: i nomi che si possono riaprire o confrontare, cioè tutti meno quella che si sta scrivendo.
func (s *sessione) salvati() []string {
	s.Lock()
	qui := s.dir
	s.Unlock()
	nomi, file := s.salvate()
	return slices.DeleteFunc(nomi, func(n string) bool { return filepath.Dir(file[n]) == qui })
}

func leggiVoce(nome, f string) (v voceSessione) {
	v = voceSessione{Nome: nome, Titolo: strings.TrimSpace(reDataCartella.ReplaceAllString(nome, ""))}
	if t, err := time.ParseInLocation("2006-01-02 15.04.05", reDataCartella.FindString(nome), time.Local); err == nil {
		v.Inizio = float64(t.Unix())
	}
	v.Rotta = true
	defer func() { recover() }() // un file rovinato resta in elenco, segnato
	b, err := os.ReadFile(f)
	if err != nil {
		return
	}
	st, err := caricaStato(b)
	if err != nil {
		return
	}
	w := vista(st.S)
	v.etichetta = st.S.etichetta
	if st.S.Titolo != "" {
		v.Titolo = st.S.Titolo
	}
	if w.Inizio != nil {
		v.Inizio, v.Durata = *w.Inizio, max(0, w.Ora-*w.Inizio)
	}
	v.Dispositivi, v.Reti = len(w.Dispositivi), len(w.Vlan)
	for _, x := range w.Switch {
		if !x.Annunciato {
			v.Switch++
		}
		v.dentro = append(v.dentro, x.Nome, x.IP)
	}
	for _, d := range w.Dispositivi {
		v.dentro = append(append(v.dentro, d.Nome, d.Mac), d.IP...)
	}
	v.Rotta = false
	return
}

func (s *sessione) elenco(cerca string) []voceSessione {
	s.Lock()
	qui, origine := s.dir, s.origine
	s.Unlock()
	nomi, file := s.salvate()
	s.indice.Lock()
	defer s.indice.Unlock()
	nuovo := map[string]letta{}
	var mu sync.Mutex
	var g sync.WaitGroup
	posti := make(chan struct{}, runtime.NumCPU())
	for _, n := range nomi {
		f := file[n]
		i, err := os.Stat(f)
		if err != nil {
			continue
		}
		if x, ok := s.indice.m[f]; ok && x.quando.Equal(i.ModTime()) && x.quanto == i.Size() {
			mu.Lock()
			nuovo[f] = x
			mu.Unlock()
			continue
		}
		g.Add(1)
		go func() {
			defer g.Done()
			posti <- struct{}{}
			x := letta{i.ModTime(), i.Size(), leggiVoce(n, f)}
			<-posti
			mu.Lock()
			nuovo[f] = x
			mu.Unlock()
		}()
	}
	g.Wait()
	s.indice.m = nuovo
	parole := strings.Fields(strings.ToLower(cerca))
	out := []voceSessione{}
	for _, n := range nomi {
		x, ok := nuovo[file[n]]
		if !ok {
			continue
		}
		v := x.v
		v.Aperta = n == origine || filepath.Dir(file[n]) == qui
		if v.risponde(parole) {
			out = append(out, v)
		}
	}
	slices.SortStableFunc(out, func(a, b voceSessione) int { // dalla più recente
		switch {
		case a.Inizio > b.Inizio:
			return -1
		case a.Inizio < b.Inizio:
			return 1
		}
		return 0
	})
	return out
}

// risponde: ogni parola deve trovarsi nell'intestazione della sessione o in un suo apparato.
func (v *voceSessione) risponde(parole []string) bool {
	t := time.Unix(int64(v.Inizio), 0)
	testa := strings.ToLower(strings.Join([]string{v.Cliente, v.Sede, v.Titolo, v.Nome, t.Format("2 Jan 2006 15:04 January 02/01/2006")}, " "))
	for _, p := range parole {
		if strings.Contains(testa, p) {
			continue
		}
		i := slices.IndexFunc(v.dentro, func(x string) bool { return strings.Contains(strings.ToLower(x), p) })
		if i < 0 {
			return false
		}
		// un indirizzo scritto intero vince su uno che lo contiene: 10.0.0.1 prima di 10.0.0.10
		if j := slices.IndexFunc(v.dentro, func(x string) bool { return strings.EqualFold(x, p) }); j >= 0 {
			i = j
		}
		if !strings.Contains(v.Trovato, v.dentro[i]) {
			v.Trovato = strings.Trim(v.Trovato+", "+v.dentro[i], ", ")
		}
	}
	return true
}

// etichetta scrive cliente e sede nella sessione aperta (nome vuoto) o in una salvata, senza toccare il resto.
func (s *sessione) etichetta(nome string, e etichetta) error {
	s.Lock()
	defer s.Unlock()
	nomi, file := s.salvate()
	if nome != "" && !slices.Contains(nomi, nome) { // solo i nomi dell'elenco, mai un percorso
		return errors.New("session not found")
	}
	inCorso := s.dir != "" && (nome == "" || filepath.Dir(file[nome]) == s.dir)
	if nome == "" || inCorso || nome == s.origine {
		s.stato.Lock()
		s.stato.S.etichetta = e
		s.stato.Unlock()
		s.giro++
	}
	if inCorso {
		_, err := s.scrivi()
		return err
	}
	if nome == "" {
		nome = s.origine
	}
	if file[nome] == "" {
		return nil // non ancora scritta: ci va al primo salvataggio
	}
	return etichettaFile(file[nome], e)
}

func etichettaFile(f string, e etichetta) error {
	b, err := os.ReadFile(f)
	if err != nil {
		return err
	}
	var d map[string]json.RawMessage
	if err := json.Unmarshal(b, &d); err != nil || d["mac"] == nil {
		return errors.New("that session cannot be read")
	}
	for k, v := range map[string]string{"cliente": e.Cliente, "sede": e.Sede} {
		delete(d, k)
		if v != "" {
			d[k], _ = json.Marshal(v)
		}
	}
	if b, err = json.Marshal(d); err != nil {
		return err
	}
	if err := os.WriteFile(f+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(f+".tmp", f)
}
