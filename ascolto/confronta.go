package main

// Confronto fra l'ascolto che si sta guardando e uno salvato: chi è nuovo, chi manca, che cosa è cambiato.

import (
	"cmp"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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
	etichetta
	Inizio     *float64     `json:"inizio"`
	Condizioni []condizione `json:"condizioni"`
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
	ora, di := vista(s.stato.S), padroniDiSchede(p.S, s.stato.S)
	stessoNome(di, prima, ora)
	s.stato.Unlock()
	if len(ora.Dispositivi) == 0 {
		return nil, errors.New("there is nothing to compare yet")
	}
	if c = differenze(prima, ora, di); c.Uguali+c.Cambi == 0 {
		return nil, errors.New("no device in common: these look like two different networks")
	}
	c.Con, c.di, c.Cliente, c.Sede, c.Inizio = nome, s.stato, prima.Cliente, prima.Sede, prima.Inizio
	s.conf = c
	return c, nil
}

// apparato: tutte le schede di rete che sappiamo essere dello stesso oggetto. Un router ne ha una per rete, e ogni volta se ne può sentire una diversa.
type apparato struct {
	d    *dispositivo // quello che lo racconta meglio
	ip   []string
	vlan []int
	rete bool // switch o router: un altro indirizzo o un'altra VLAN non sono un cambiamento
}

// padroniDiSchede: indirizzo fisico → apparato, dalle porte degli switch letti in una delle due volte.
func padroniDiSchede(l ...*dati) map[string]string {
	m := map[string]string{}
	for _, s := range l {
		if s.Switch == nil {
			continue
		}
		for _, k := range s.Switch.chiavi {
			x := s.Switch.m[k]
			var mac []string
			for _, q := range append([]string{x.Mac}, macDellePorte(x)...) {
				if b, err := strconv.ParseUint(q[:min(2, len(q))], 16, 8); err == nil && b&3 == 0 && q != "00:00:00:00:00:00" && !strings.HasPrefix(q, "00:00:5e:00:0") {
					mac = append(mac, q)
				}
			}
			di := ""
			for _, q := range mac {
				di = cmp.Or(di, m[q])
			}
			for _, q := range mac {
				if m[q] == "" {
					m[q] = cmp.Or(di, "switch "+mac[0])
				}
			}
		}
	}
	return m
}

// stessoNome: uno switch non letto si annuncia con lo stesso nome da più schede, con indirizzi fisici vicini.
func stessoNome(di map[string]string, l ...*vistaRete) {
	per := map[string][]string{}
	for _, v := range l {
		for _, d := range v.Dispositivi {
			if d.Nome == "" || len(d.Mac) != 17 || d.Tipo != "Switches and routers" {
				continue
			}
			if k := d.Nome + "|" + d.Mac[:14]; !slices.Contains(per[k], d.Mac) {
				per[k] = append(per[k], d.Mac)
			}
		}
	}
	for k, mac := range per {
		if len(mac) < 2 {
			continue
		}
		chi := ""
		for _, q := range mac {
			chi = cmp.Or(chi, di[q])
		}
		for _, q := range mac {
			di[q] = cmp.Or(di[q], chi, k)
		}
	}
}

func macDellePorte(x *switchLetto) (l []string) {
	for _, p := range x.Porte {
		l = append(l, p.Mac)
	}
	return
}

func perApparato(v *vistaRete, di map[string]string) (map[string]*apparato, []string, int) {
	m, ordine, casuali := map[string]*apparato{}, []string{}, 0
	for _, d := range v.Dispositivi {
		if d.Mac == "" {
			continue
		}
		k := di[d.Mac]
		if k == "" && d.Prod == "local or random MAC" {
			casuali++
			continue
		}
		x := m[cmp.Or(k, d.Mac)]
		if x == nil {
			x = &apparato{d: d, rete: k != ""}
			m[cmp.Or(k, d.Mac)] = x
			ordine = append(ordine, cmp.Or(k, d.Mac))
		} else if meglio := func(d *dispositivo) int {
			n := len(d.IP)
			if d.Nome != "" {
				n += 1000
			}
			return n
		}; meglio(d) > meglio(x.d) {
			x.d = d
		}
		x.ip = append(x.ip, d.IP...)
		x.vlan = append(x.vlan, d.Vlan)
	}
	return m, ordine, casuali
}

func comuni[T comparable](a, b []T) bool {
	return slices.ContainsFunc(a, func(x T) bool { return slices.Contains(b, x) })
}

func differenze(prima, ora *vistaRete, di map[string]string) *confronto {
	c := &confronto{Quando: prima.Ora, Righe: []differenza{}}
	p, pk, _ := perApparato(prima, di)
	o, ok, cas := perApparato(ora, di)
	c.Casual = cas
	riga := func(cosa string, d *dispositivo) differenza {
		x := differenza{Cosa: cosa, Chi: d.chi(), Mac: d.Mac, Tipo: d.Tipo}
		if len(d.IP) > 0 {
			x.IP = d.IP[0]
		}
		return x
	}
	for _, m := range ok {
		a, b := o[m], p[m]
		d := a.d
		if b == nil {
			r := riga("nuovo", d)
			r.ID = d.ID
			c.Righe = append(c.Righe, r)
			c.Nuovi++
			continue
		}
		v := b.d
		n := len(c.Righe)
		cambia := func(che, a, b string) {
			if a != "" && b != "" && a != b { // ciò che una delle due volte non si è visto non è un cambiamento
				r := riga("cambiato", d)
				r.ID, r.Prima, r.Ora = d.ID, che+": "+a, che+": "+b
				c.Righe = append(c.Righe, r)
			}
		}
		if !a.rete && !comuni(a.ip, b.ip) {
			cambia("address", strings.Join(b.ip[:min(3, len(b.ip))], ", "), strings.Join(a.ip[:min(3, len(a.ip))], ", "))
		}
		if !a.rete && !comuni(a.vlan, b.vlan) {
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
			c.Righe = append(c.Righe, riga("manca", p[m].d))
			c.Mancan++
		}
	}
	ord := map[string]int{"nuovo": 0, "cambiato": 1, "manca": 2}
	slices.SortStableFunc(c.Righe, func(a, b differenza) int { return ord[a.Cosa] - ord[b.Cosa] })
	c.Condizioni = condizioni(prima, ora)
	return c
}

// condizione: una cosa da cui dipende quanto si è visto, com'era nelle due sessioni. Nota vuota: uguale.
type condizione struct {
	Cosa  string `json:"cosa"`
	Prima string `json:"prima"`
	Ora   string `json:"ora"`
	Nota  string `json:"nota"`
}

func condizioni(prima, ora *vistaRete) []condizione {
	const meno, piu = "Less was heard this time", "More was heard this time: “new” may not be new"
	scegli := func(a, b float64) string {
		switch {
		case b*2 < a:
			return meno
		case a*2 < b:
			return piu
		}
		return ""
	}
	durata := func(v *vistaRete) (float64, string) {
		m := 0.0
		if v.Inizio != nil {
			m = math.Max(0, (v.Ora-*v.Inizio)/60)
		}
		switch {
		case m < 1:
			return m, "under a minute"
		case m < 90:
			return m, fmt.Sprintf("%.0f min", m)
		}
		return m, fmt.Sprintf("%.1f hours", m/60)
	}
	a, ta := durata(prima)
	b, tb := durata(ora)
	l := []condizione{{"Listened for", ta, tb, scegli(a, b)}}
	modo := func(v *vistaRete) (float64, string) {
		if v.Tutto {
			return 3, "Everything (mirror port)"
		}
		return 1, "Announcements (normal port)"
	}
	a, ta = modo(prima)
	b, tb = modo(ora)
	l = append(l, condizione{"Mode", ta, tb, scegli(a, b)})
	ricerca := func(v *vistaRete) string {
		if slices.ContainsFunc(v.Controlli, func(c controllo) bool { return c.Cosa == "Find devices" && c.Trovati > 0 }) {
			return "done"
		}
		return "not done"
	}
	x := condizione{"Device search", ricerca(prima), ricerca(ora), ""}
	if x.Prima != x.Ora {
		x.Nota = "Silent devices were not looked for this time"
		if x.Ora == "done" {
			x.Nota = "Silent devices were not looked for before: “new” may not be new"
		}
	}
	letti := func(v *vistaRete) (l []string) {
		for _, x := range v.Switch {
			if !x.Annunciato {
				l = append(l, cmp.Or(x.Nome, x.IP))
			}
		}
		slices.Sort(l)
		return
	}
	p, o := letti(prima), letti(ora)
	quanti := func(l []string) string {
		if len(l) == 0 {
			return "none"
		}
		return strconv.Itoa(len(l))
	}
	y := condizione{"Switches read", quanti(p), quanti(o), ""}
	if !slices.Equal(p, o) {
		y.Nota = "Not the same switches"
		if len(p) == 0 || len(o) == 0 {
			y.Nota = "Ports and links cannot be compared"
		}
	}
	return append(l, x, y)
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
