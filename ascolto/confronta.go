package main

// Confronto fra l'ascolto che si sta guardando e uno salvato: chi è nuovo, chi manca, che cosa è cambiato.

import (
	"cmp"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

type differenza struct {
	Cosa  string `json:"cosa"` // nuovo, manca, cambiato
	ID    string `json:"id"`   // nell'ascolto di adesso
	Chi   string `json:"chi"`
	IP    string `json:"ip"`
	Mac   string `json:"mac"`
	Tipo  string `json:"tipo"`
	Prima string `json:"prima"`
	Ora   string `json:"ora"`
}

type confronto struct {
	Con    string       `json:"con"`
	Quando float64      `json:"quando"`
	Uguali int          `json:"uguali"`
	Nuovi  int          `json:"nuovi"`
	Mancan int          `json:"mancano"`
	Cambi  int          `json:"cambiati"`
	Casual int          `json:"casuali"` // indirizzi casuali lasciati fuori
	Righe  []differenza `json:"righe"`
	di     *stato
}

// salvati: le cartelle degli ascolti, dalla più recente.
func (s *sessione) salvati() []string {
	s.Lock()
	qui := s.dir
	s.Unlock()
	out := []string{}
	var l []string
	for _, c := range []string{s.base, s.vecchia} { // fino alla 0.5.0 cartella e file avevano un nome italiano
		for _, n := range []string{fileSessione, "ascolto.json"} {
			x, _ := filepath.Glob(filepath.Join(c, "*", n))
			l = append(l, x...)
		}
	}
	for _, f := range l {
		if d := filepath.Dir(f); d != qui && !slices.Contains(out, filepath.Base(d)) {
			out = append(out, filepath.Base(d))
		}
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(b, a) })
	return out[:min(len(out), 200)]
}

func (s *sessione) confronta(nome string) (c *confronto, err error) {
	if !slices.Contains(s.salvati(), nome) { // solo i nomi dell'elenco, mai un percorso
		return nil, errors.New("session not found")
	}
	b, err := s.leggiSalvato(nome)
	if err != nil {
		return nil, err
	}
	defer func() {
		if recover() != nil {
			c, err = nil, errors.New("that session cannot be read")
		}
	}()
	p, err := caricaStato(b)
	if err != nil {
		return nil, err
	}
	prima := vista(p.S)
	s.Lock()
	defer s.Unlock()
	s.stato.Lock()
	ora := vista(s.stato.S)
	s.stato.Unlock()
	if len(ora.Dispositivi) == 0 {
		return nil, errors.New("there is nothing to compare yet")
	}
	if c = differenze(prima, ora); c.Uguali+c.Cambi == 0 {
		return nil, errors.New("no device in common: these look like two different networks")
	}
	c.Con, c.di = nome, s.stato
	s.conf = c
	return c, nil
}

func perMac(v *vistaRete) (map[string]*dispositivo, []string, int) {
	m, ordine, casuali := map[string]*dispositivo{}, []string{}, 0
	for _, d := range v.Dispositivi {
		if d.Mac == "" {
			continue
		}
		if d.Prod == "local or random MAC" {
			casuali++
			continue
		}
		if x, ok := m[d.Mac]; !ok {
			m[d.Mac] = d
			ordine = append(ordine, d.Mac)
		} else if len(d.IP) > len(x.IP) {
			m[d.Mac] = d
		}
	}
	return m, ordine, casuali
}

func differenze(prima, ora *vistaRete) *confronto {
	c := &confronto{Quando: prima.Ora, Righe: []differenza{}}
	p, pk, _ := perMac(prima)
	o, ok, cas := perMac(ora)
	c.Casual = cas
	riga := func(cosa string, d *dispositivo) differenza {
		x := differenza{Cosa: cosa, Chi: d.chi(), Mac: d.Mac, Tipo: d.Tipo}
		if len(d.IP) > 0 {
			x.IP = d.IP[0]
		}
		return x
	}
	for _, m := range ok {
		d, v := o[m], p[m]
		if v == nil {
			r := riga("nuovo", d)
			r.ID = d.ID
			c.Righe = append(c.Righe, r)
			c.Nuovi++
			continue
		}
		n := len(c.Righe)
		cambia := func(che, a, b string) {
			if a != "" && b != "" && a != b { // ciò che una delle due volte non si è visto non è un cambiamento
				r := riga("cambiato", d)
				r.ID, r.Prima, r.Ora = d.ID, che+": "+a, che+": "+b
				c.Righe = append(c.Righe, r)
			}
		}
		if !slices.ContainsFunc(d.IP, func(ip string) bool { return slices.Contains(v.IP, ip) }) {
			cambia("address", strings.Join(v.IP[:min(3, len(v.IP))], ", "), strings.Join(d.IP[:min(3, len(d.IP))], ", "))
		}
		if v.Vlan != d.Vlan {
			cambia("network", nomeVlan(v.Vlan), nomeVlan(d.Vlan))
		}
		if v.Attacco != nil && d.Attacco != nil && v.Attacco.Certo && d.Attacco.Certo {
			cambia("switch port", v.Attacco.Switch+" "+v.Attacco.Porta, d.Attacco.Switch+" "+d.Attacco.Porta)
		}
		if v.Porte != nil && d.Porte != nil && v.Porte.Con == d.Porte.Con {
			el := func(e *esitoPorte) string {
				var l []string
				for _, q := range e.Aperte {
					l = append(l, q.Porta)
				}
				slices.Sort(l)
				return cmp.Or(strings.Join(l, ", "), "none")
			}
			cambia("open ports", el(v.Porte), el(d.Porte))
		}
		if len(c.Righe) > n {
			c.Cambi++
		} else {
			c.Uguali++
		}
	}
	for _, m := range pk {
		if o[m] == nil {
			c.Righe = append(c.Righe, riga("manca", p[m]))
			c.Mancan++
		}
	}
	ord := map[string]int{"nuovo": 0, "cambiato": 1, "manca": 2}
	slices.SortStableFunc(c.Righe, func(a, b differenza) int { return ord[a.Cosa] - ord[b.Cosa] })
	return c
}

const fileSessione = "session.json"

func (s *sessione) leggiSalvato(nome string) (b []byte, err error) {
	for _, c := range []string{s.base, s.vecchia} {
		for _, n := range []string{fileSessione, "ascolto.json"} {
			if b, err = os.ReadFile(filepath.Join(c, nome, n)); err == nil {
				return
			}
		}
	}
	return
}
