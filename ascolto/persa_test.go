package main

import (
	"context"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// reteFinta: 0 collegata, 1 staccata, 2 un'altra rete.
func reteFinta(t *testing.T) *atomic.Int32 {
	var come atomic.Int32
	c, r, p := collegata, retiDi, passo
	t.Cleanup(func() { collegata, retiDi, passo = c, r, p })
	passo = 10 * time.Millisecond
	collegata = func(string) bool { return come.Load() != 1 }
	retiDi = func(string) []netip.Prefix {
		if come.Load() == 2 {
			return []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}
		}
		return []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	}
	return &come
}

func TestGuardiaDellaRete(t *testing.T) {
	come := reteFinta(t)
	ora := time.Now()
	g := nuovaGuardia("en0")
	uguale(t, g.persa(ora), "")
	come.Store(1)
	uguale(t, g.persa(ora), "") // un istante non basta
	come.Store(0)
	uguale(t, g.persa(ora), "")
	come.Store(1)
	g.persa(ora)
	uguale(t, g.persa(ora), "The network on en0 was lost")
	if nuovaGuardia("en0") != nil {
		t.Error("una porta già staccata non si sorveglia")
	}
	come.Store(0)
	g = nuovaGuardia("en0")
	come.Store(2)
	g.persa(ora)
	uguale(t, g.persa(ora), "The network on en0 has changed, it is now 10.9.0.0/24")
	uguale(t, nuovaGuardia("en0").persa(ora.Add(time.Minute)), "This computer went to sleep")
}

func TestRicercaFermaSenzaRete(t *testing.T) {
	come := reteFinta(t)
	s := nuovaSessione(t.TempDir())
	s.porta = "en0"
	s.Lock()
	s.comincia(controllo{Cosa: "Find devices", Quanti: 9}, func(ctx context.Context, a *attivita, st *stato) error {
		<-ctx.Done()
		return ctx.Err()
	})
	a := s.att
	s.Unlock()
	time.Sleep(50 * time.Millisecond)
	come.Store(1)
	select {
	case <-a.chiusa:
	case <-time.After(3 * time.Second):
		t.Fatal("la ricerca continua senza rete")
	}
	come.Store(0)
	time.Sleep(50 * time.Millisecond)
	s.Lock()
	defer s.Unlock()
	if s.inControllo() || s.att != a || !strings.Contains(a.Errore, "was lost") || !strings.Contains(a.Esito, "network lost") {
		t.Error(a.Errore, a.Esito)
	}
}

func TestAscoltoFermoSenzaRete(t *testing.T) {
	come := reteFinta(t)
	s, c := conPasswordFinta(t, `exec 3>"$F"; printf '\xd4\xc3\xb2\xa1\x02\0\x04\0\0\0\0\0\0\0\0\0\0\0\x04\0\x01\0\0\0' >&3; sleep 2`)
	g := nuovaGuardia("en0")
	come.Store(1)
	go s.custode(c, time.Time{}, g)
	aspetta(t, c)
	if !strings.Contains(s.errore, "was lost") || s.vivo() {
		t.Error(s.errore)
	}
}
