package main

import (
	"context"
	"maps"
	"strings"
	"testing"
	"time"
)

// Le letture in più: VLAN col tag, porta spenta, da quando, duplex, PoE, traffico. Senza queste tabelle la lettura riesce lo stesso.
func TestDettagliDellePorte(t *testing.T) {
	attesaTraffico = 10 * time.Millisecond
	f := switchFinto("SW", s1, 8)
	n := func(x int) []byte { return berNumero(uint32(x)) }
	f["1.3.6.1.2.1.1.3.0"] = n(100 * 86400 * 50)
	for p, d := range map[string]int{"101": 0, "102": 100 * 86400 * 10, "103": 100 * 86400 * 49} {
		f[oIF+"9."+p] = n(d)
	}
	f[oIF+"7.101"], f[oIF+"8.101"] = n(1), n(2)
	f[oIF+"7.102"], f[oIF+"8.102"] = n(2), n(2)
	f[oDot3+"19.103"] = n(2)
	f[oPon+"7.1.4.3.1.1.20"] = ber(4, []byte("Office"))
	f[oPon+"7.1.4.2.1.4.0.10"], f[oPon+"7.1.4.2.1.5.0.10"] = ber(4, []byte{0xff}), ber(4, []byte{0xfe})
	f[oPon+"7.1.4.2.1.4.0.20"], f[oPon+"7.1.4.2.1.5.0.20"] = ber(4, []byte{0x21}), ber(4, []byte{0})
	f[oPoE+"1.1.6.1.3"], f[oPoE+"1.1.10.1.3"], f[oPoE+"1.1.6.1.4"] = n(3), n(5), n(2)
	f[oPoE+"3.1.1.2.1"], f[oPoE+"3.1.1.4.1"] = n(95), n(38)
	f[wattDi[0]+".1.3"] = n(11800)
	x := leggiFinto(t, f, "10.0.0.11")
	uguale(t, x.porta(103).Tag, []int{20})
	uguale(t, x.porta(103).SoloTag, false)
	uguale(t, x.porta(108).Tag, []int{10, 20})
	uguale(t, x.porta(108).SoloTag, true)
	uguale(t, x.NomiVlan, map[string]string{"20": "Office"})
	uguale(t, []bool{x.porta(101).Spenta, x.porta(102).Spenta}, []bool{false, true})
	uguale(t, x.porta(103).Duplex, "half")
	if g := (float64(time.Now().Unix()) - x.porta(101).Da) / 86400; g < 49.9 || g > 50.1 {
		t.Error("libera da", g)
	}
	if x.porta(105).Da != 0 {
		t.Error("inventata una data per una porta che non la dice")
	}
	if p := x.porta(103); !p.Poe || p.PoeWatt != 11.8 || p.PoeClasse != "4" || x.porta(104).Poe {
		t.Errorf("%+v", p)
	}
	uguale(t, []int{x.PoeMax, x.PoeUsati}, []int{95, 38})
}

// Lo stesso valore su tutte le porte vuol dire che lo switch non tiene il conto.
func TestUltimoCambioNonTenuto(t *testing.T) {
	attesaTraffico = 10 * time.Millisecond
	f := switchFinto("SW", s1, 3)
	f["1.3.6.1.2.1.1.3.0"] = berNumero(500000)
	for _, p := range []string{"101", "102", "103"} {
		f[oIF+"9."+p] = berNumero(0)
	}
	for _, p := range leggiFinto(t, f, "10.0.0.11").Porte {
		uguale(t, p.Da, 0.0)
	}
}

func TestChiStaDavanti(t *testing.T) {
	d := func(tipo, nome, mac string) *dispositivo {
		return &dispositivo{ID: mac, Tipo: tipo, Nome: nome, Mac: mac}
	}
	pc := func(n string) *dispositivo { return d("PCs and laptops", "PC-"+n, "00:11:22:00:00:0"+n) }
	vm := func(n string) *dispositivo { return d("Virtual machines", "VM-"+n, "00:50:56:00:00:0"+n) }
	ospite := d("Physical servers", "PVE", "00:11:22:00:00:99")
	ospite.Px = &postoPx{Nodo: "PVE"}
	for _, x := range []struct {
		nome, capo, perche string
		ignoto             bool
		l                  []*dispositivo
	}{
		{"uno solo", "", "", false, []*dispositivo{pc("1")}},
		{"due PC", "", "", false, []*dispositivo{pc("1"), pc("2")}},
		{"tre PC", "", "", true, []*dispositivo{pc("1"), pc("2"), pc("3")}},
		{"access point", "AP", "access point", false, []*dispositivo{pc("1"), pc("2"), pc("3"), d(tipoRadio, "AP", "00:11:22:00:00:55")}},
		{"hypervisor letto", "PVE", "hypervisor", false, []*dispositivo{vm("1"), vm("2"), ospite, pc("4")}},
		{"server con macchine virtuali", "PC-1", "virtual machines", false, []*dispositivo{vm("1"), vm("2"), pc("1")}},
		{"telefono e PC", "TEL", "phone", false, []*dispositivo{pc("1"), d("Phones", "TEL", "00:11:22:00:00:66")}},
		{"NAS con tre schede", "NAS", "same device", false, []*dispositivo{d("NAS", "NAS", "00:11:22:00:00:71"), d("NAS", "nas", "00:11:22:00:00:72"), d("NAS", "NAS", "00:11:22:00:00:73")}},
		{"indirizzi casuali", "", "", false, []*dispositivo{d("Smartphones", "a", "02:00:00:00:00:01"), d("Smartphones", "b", "02:00:00:00:00:02"), d("Smartphones", "c", "02:00:00:00:00:03")}},
	} {
		c, p, i := davanti(x.l)
		n := ""
		if c != nil {
			n = c.Nome
		}
		if n != x.capo || p != x.perche || i != x.ignoto {
			t.Errorf("%s: %q %q %v", x.nome, n, p, i)
		}
	}
}

// contatori finti: un fondo che cresce sempre, e i numeri che lo switch aggiorna solo ogni tanto.
type contaFinta struct {
	vero, detto map[int]contatore
	ogni        time.Duration
	ultimo      time.Time
	fondo       map[int]uint64 // pacchetti al secondo
	passo       time.Time
}

func (c *contaFinta) metti(p int, n uint64) {
	q := c.vero[p]
	q.n, q.si = q.n+n, true
	c.vero[p] = q
}

func (c *contaFinta) leggi(context.Context) (map[int]contatore, error) {
	ora := time.Now()
	if !c.passo.IsZero() {
		for p, n := range c.fondo {
			c.metti(p, uint64(float64(n)*ora.Sub(c.passo).Seconds()+.5))
		}
	}
	c.passo = ora
	if c.detto == nil || ora.Sub(c.ultimo) >= c.ogni {
		c.detto, c.ultimo = maps.Clone(c.vero), ora
	}
	return maps.Clone(c.detto), nil
}

func TestTrovaLaPortaColTraffico(t *testing.T) {
	prova := func(fondo map[int]uint64, porte ...int) (int, bool) {
		c := &contaFinta{vero: map[int]contatore{}, ogni: 30 * time.Millisecond, fondo: fondo}
		for p := 1; p <= 8; p++ {
			c.metti(p, 1000)
		}
		p, certo, err := portaDelTraffico(context.Background(), c.leggi, func(context.Context) (int, error) {
			for _, p := range porte {
				c.metti(p, raffica)
			}
			return raffica, nil
		}, 50*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		return p, certo
	}
	for _, x := range []struct {
		nome  string
		fondo map[int]uint64
		porte []int
		p     int
		certo bool
	}{
		{"rete calma", map[int]uint64{1: 100}, []int{5}, 5, true},
		{"altra porta carica ma costante", map[int]uint64{2: 40000}, []int{5}, 5, true},
		{"la stessa porta ha già traffico", map[int]uint64{5: 5000}, []int{5}, 5, false},
		{"non passa di qui", map[int]uint64{1: 100}, nil, 0, false},
		{"mandato a tutte le porte", nil, []int{1, 2, 3, 4, 5}, 0, false},
	} {
		if p, c := prova(x.fondo, x.porte...); p != x.p || c != x.certo {
			t.Errorf("%s: porta %d, certo %v", x.nome, p, c)
		}
	}
}

func TestRitmoDeiContatori(t *testing.T) {
	c := &contaFinta{vero: map[int]contatore{1: {1, false, true}}, ogni: 60 * time.Millisecond, fondo: map[int]uint64{1: 100000}}
	r, err := ritmoContatori(context.Background(), c.leggi, 5*time.Millisecond)
	if err != nil || r < 50*time.Millisecond || r > 400*time.Millisecond {
		t.Error(r, err)
	}
}

// Uno switch senza tabella degli indirizzi: la porta trovata col traffico vale, resta dopo una rilettura, e non vale dove c'è un altro switch.
func TestPortaTrovataNellaMappa(t *testing.T) {
	attesaTraffico = 10 * time.Millisecond
	a, b := switchFinto("SW-A", s1, 8), switchFinto("SW-B", s2, 8)
	a.vicino(8, "SW-B", s2, "ge1")
	a.vede(s2, 10, 8)
	a.vede(mP, 10, 8)
	a.vede(mQ, 10, 8)
	s, _ := prova(t, arp(mP, "10.0.0.2", "10.0.0.1", 0), arp(mQ, "10.0.0.3", "10.0.0.1", 0))
	leggi := func() {
		s.aggiungiSwitch([]*switchLetto{leggiFinto(t, a, "10.0.0.11"), leggiFinto(t, b, "10.0.0.12")})
	}
	leggi()
	s.S.switchCon("10.0.0.12").Trovati = []trovata{{mP, 104, 1, true}, {mQ, 101, 1, true}}
	leggi()
	j, _ := s.json()
	q, err := caricaStato(j)
	if err != nil {
		t.Fatal(err)
	}
	v := vista(q.S)
	w := v.Switch[1]
	if w.Nome != "SW-B" || !w.SenzaMac {
		t.Fatal(w.Nome, w.SenzaMac)
	}
	p := w.Porte[3]
	uguale(t, len(p.Apparati), 1)
	uguale(t, strings.Join(p.Come, "+"), "traffic test")
	uguale(t, len(w.Porte[0].Apparati), 0)
	uguale(t, len(w.Dietro), 1)
	for _, d := range v.Dispositivi {
		if d.Mac == mP && (d.Attacco == nil || d.Attacco.Switch != "SW-B" || d.Attacco.Porta != "ge4" || !d.Attacco.Certo) {
			t.Errorf("%+v", d.Attacco)
		}
	}
}
