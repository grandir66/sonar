package main

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

func c32(n uint32) []byte {
	b := berNumero(n)
	b[0] = 0x41
	return b
}

func (f finto) metti(porta int, coppie map[string]uint32) finto {
	for k, n := range coppie {
		f[k+"."+strconv.Itoa(porta)] = c32(n)
	}
	return f
}

// due letture: prima e dopo, sulla stessa lista di porte
func dueLetture(t *testing.T, prima, dopo finto) *letturaErrori {
	t.Helper()
	x := leggiFinto(t, prima, "10.0.0.2")
	l := &lettoreErrori{nomi: map[string]int{}}
	for _, p := range x.Porte {
		l.nomi[p.Nome] = p.I
	}
	var s [2]scattoErrori
	for i, f := range []finto{prima, dopo} {
		c, err := trovaStrada(t.Context(), f.ascolta(t, "prova"), "prova")
		if err != nil {
			t.Fatal(err)
		}
		defer c.c.Close()
		l.s = c
		if err := l.prepara(t.Context()); err != nil {
			t.Fatal(err)
		}
		if s[i], err = l.scatta(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	s[1].ora = s[0].ora.Add(time.Minute)
	return giudica(x, s[0], s[1], map[int]bool{})
}

func voci(e *letturaErrori, porta string) (l []string) {
	for _, p := range e.Porte {
		if p.Nome == porta {
			for _, v := range p.Voci {
				l = append(l, v.Tipo+" "+strconv.FormatUint(v.Piu, 10)+"/"+strconv.FormatUint(v.Tot, 10))
			}
		}
	}
	return
}

func TestErroriPerTipo(t *testing.T) {
	fai := func(dopo bool) finto {
		f := switchFinto("SW", s1, 8)
		f["1.3.6.1.2.1.1.3.0"] = ber(0x43, []byte{1, 0, 0, 0})
		p := func(a, b uint32) uint32 {
			if dopo {
				return b
			}
			return a
		}
		for i := 101; i <= 108; i++ {
			f.metti(i, map[string]uint32{oIFX + "7": p(1e6, 1001000), oIF + "14": 0, oIF + "13": 0, oIF + "19": 0, oDot3 + "3": 0})
			f[oDot3+"19."+strconv.Itoa(i)] = berNumero(3)
		}
		f.metti(101, map[string]uint32{oDot3 + "3": p(500, 520), oIF + "14": p(500, 520)})     // CRC che crescono
		f.metti(102, map[string]uint32{oDot3 + "3": 5000, oIF + "14": 5000})                   // CRC vecchi, fermi
		f.metti(103, map[string]uint32{oIF + "19": p(10, 60)})                                 // scarti in uscita
		f.metti(104, map[string]uint32{oDot3 + "8": p(1, 4)})                                  // collisioni tardive
		f[oDot3+"19.104"] = berNumero(2)                                                       // half duplex
		f.metti(105, map[string]uint32{oIF + "14": p(7, 9)})                                   // errori senza tipo
		f[oIFX+"15.106"] = berNumero(100)                                                      // lenta
		f.metti(107, map[string]uint32{oDot3 + "3": p(1<<32-5, 5), oIF + "14": p(1<<32-5, 5)}) // il contatore fa il giro
		f.metti(108, map[string]uint32{oDot3 + "3": 3, oIF + "14": 3})                         // tre errori vecchi: non si dice
		return f
	}
	e := dueLetture(t, fai(false), fai(true))
	uguale(t, voci(e, "ge1"), []string{"CRC / FCS 20/520"})
	uguale(t, voci(e, "ge2"), []string{"CRC / FCS 0/5000"})
	uguale(t, voci(e, "ge3"), []string{"Discarded on departure 50/60"})
	uguale(t, voci(e, "ge4"), []string{"Late collisions 3/4", "Half duplex 0/0"})
	uguale(t, voci(e, "ge5"), []string{"Type not given 2/9"})
	uguale(t, voci(e, "ge6"), []string{"Slow: 100 Mbit/s 0/0"})
	uguale(t, voci(e, "ge7"), []string{"CRC / FCS 10/5"})
	uguale(t, e.Sane, 1)
	if e.Porte[len(e.Porte)-1].Cresce || !e.Porte[0].Cresce {
		t.Error("prima le porte che peggiorano")
	}
	for _, p := range e.Porte {
		if p.Nome == "ge3" && (p.Cresce || !strings.Contains(p.Voci[0].Causa, "not the cable")) {
			t.Errorf("gli scarti non sono un guasto del cavo: %+v", p)
		}
	}
	if !strings.Contains(strings.Join(e.Mancano, ","), "Alignment") {
		t.Error("ciò che lo switch non conta si dice:", e.Mancano)
	}
}

// RMON e MikroTik numerano le righe a modo loro, e contano gli stessi errori degli altri: non si sommano.
func TestErroriDaPiuFonti(t *testing.T) {
	fai := func(n uint32) finto {
		f := switchFinto("SW", s1, 2)
		f[oRMON+"2.7"] = ber(6, berOID(oIF + "1.101")[2:])
		f[oMK+"2.55"] = ber(4, []byte("ge2"))
		f.metti(101, map[string]uint32{oDot3 + "3": n, oDot3 + "2": 0, oIF + "14": n, oIFX + "7": 1000})
		f.metti(7, map[string]uint32{oRMON + "8": n, oRMON + "11": n})
		f.metti(55, map[string]uint32{oMK + "45": 2 * n, oMK + "90": n})
		f.metti(102, map[string]uint32{oIFX + "7": 1000})
		return f
	}
	e := dueLetture(t, fai(100), fai(130))
	uguale(t, voci(e, "ge1"), []string{"CRC / FCS 30/130", "Fragments / too short 30/130"})
	uguale(t, voci(e, "ge2"), []string{"CRC / FCS 60/260", "Link drops 30/130"})
}

func TestMisuraErroriDaCapoAFondo(t *testing.T) {
	f := switchFinto("SW", s1, 3)
	for i, tipo := range []uint32{6, 6, 209} {
		f[oIF+"3."+strconv.Itoa(101+i)] = berNumero(tipo)
	}
	f.metti(103, map[string]uint32{oIF + "14": 9e6}) // un ponte non ha cavo
	x := leggiFinto(t, f, "10.0.0.2")
	s, err := trovaStrada(t.Context(), f.ascolta(t, "prova"), "prova")
	if err != nil {
		t.Fatal(err)
	}
	defer s.c.Close()
	e, err := misuraErrori(t.Context(), s, x, 50*time.Millisecond, func(int) {})
	if err != nil || len(e.Porte) != 0 || e.Sane != 2 {
		t.Fatalf("%v %+v", err, e)
	}
	ctx, basta := context.WithCancel(t.Context())
	basta()
	if _, err := misuraErrori(ctx, s, x, time.Minute, func(int) {}); err == nil {
		t.Error("fermata a metà non dà un risultato")
	}
}
