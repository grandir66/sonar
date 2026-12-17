package main

// La rete che cade mentre Sonar lavora. Ascolto e ricerche si fermano e non ripartono da soli: quando torna può essere un'altra rete,
// e i suoi apparati finirebbero nella mappa di prima.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Nelle prove si cambiano.
var (
	collegata = func(p string) bool { // c'è il cavo, o il Wi-Fi è agganciato
		if suMac { // qui il sistema lascia «running» anche a cavo staccato
			return strings.Contains(uscita(5, "ifconfig", p), "status: active")
		}
		i, err := net.InterfaceByName(p)
		return err == nil && i.Flags&net.FlagUp != 0 && i.Flags&net.FlagRunning != 0
	}
	retiDi = func(p string) (out []netip.Prefix) {
		i, err := net.InterfaceByName(p)
		if err != nil {
			return nil
		}
		l, _ := i.Addrs()
		for _, a := range l {
			if x, err := netip.ParsePrefix(a.String()); err == nil && x.Addr().Is4() && !x.Addr().IsLinkLocalUnicast() {
				out = append(out, x.Masked())
			}
		}
		return
	}
	passo = time.Second
)

const sonnoMax = 20 * time.Second

// guardia ricorda com'era la rete all'inizio. Una porta senza indirizzo (mirror) si giudica solo dal collegamento.
type guardia struct {
	porta string
	reti  []netip.Prefix
	prima time.Time
	male  int
}

func nuovaGuardia(p string) *guardia {
	if p == "" {
		if l := porte(); len(l) > 0 {
			p = l[0].ID
		}
	}
	if p == "" || !collegata(p) { // già giù: si lavora da un'altra parte, e non c'è niente da perdere
		return nil
	}
	return &guardia{porta: p, reti: retiDi(p), prima: time.Now().Round(0)}
}

// persa dice che cosa è successo, o niente. Due letture di fila, perché un istante di vuoto non è una rete persa.
func (g *guardia) persa(ora time.Time) string {
	ora = ora.Round(0) // l'orologio vero: quello interno si ferma mentre il computer dorme
	dormito := ora.Sub(g.prima) > sonnoMax
	g.prima = ora
	if dormito {
		return "This computer went to sleep"
	}
	testo := ""
	if !collegata(g.porta) {
		testo = fmt.Sprintf("The network on %s was lost", g.porta)
	} else if len(g.reti) > 0 {
		adesso := retiDi(g.porta)
		if !slices.ContainsFunc(g.reti, func(n netip.Prefix) bool { return slices.Contains(adesso, n) }) {
			testo = fmt.Sprintf("The network on %s was lost", g.porta)
			if len(adesso) > 0 {
				testo = fmt.Sprintf("The network on %s has changed, it is now %s", g.porta, adesso[0])
			}
		}
	}
	if testo == "" {
		g.male = 0
		return ""
	}
	if g.male++; g.male < 2 {
		return ""
	}
	return testo
}

// sorveglia ferma una ricerca se la rete cade.
func (s *sessione) sorveglia(ctx context.Context, a *attivita, p string) {
	g := nuovaGuardia(p)
	if g == nil {
		return
	}
	t := time.NewTicker(passo)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if x := g.persa(time.Now()); x != "" {
			s.Lock()
			if ctx.Err() == nil {
				a.persa = x
				a.basta()
			}
			s.Unlock()
			return
		}
	}
}
