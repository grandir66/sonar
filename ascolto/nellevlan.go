package main

// «Identify» e «Scan ports» dentro le VLAN col tag: una pila per VLAN, aperta per il tempo del controllo.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// colTag: come raggiungere gli apparati delle VLAN. Spento: si passa dal router, come fa il sistema.
type colTag struct {
	Tag       bool
	Indirizzi map[string]string // VLAN → indirizzo da usare là; vuoto: lo si chiede al DHCP
}

type chiavePila struct{}

func conPila(ctx context.Context, p *pila) context.Context {
	return context.WithValue(ctx, chiavePila{}, p)
}

// allaccia apre un collegamento dalla VLAN, se il contesto ne ha una, o nel modo normale.
func allaccia(ctx context.Context, rete, dove string, attesa time.Duration) (net.Conn, error) {
	if p, _ := ctx.Value(chiavePila{}).(*pila); p != nil {
		return p.allaccia(ctx, rete, dove, attesa)
	}
	if rete == "udp4" {
		ip, _, _ := net.SplitHostPort(dove)
		return chiama(ip, attesa).Dial(rete, dove)
	}
	return (&net.Dialer{Timeout: attesa}).DialContext(ctx, rete, dove)
}

// controlla rilegge gli indirizzi scritti a mano.
func (q colTag) controlla() (map[int]netip.Prefix, error) {
	out := map[int]netip.Prefix{}
	for k, t := range q.Indirizzi {
		if t = strings.TrimSpace(t); t == "" {
			continue
		}
		n, err := netip.ParsePrefix(t)
		if err != nil {
			a, e := netip.ParseAddr(t)
			if n, err = netip.PrefixFrom(a, 24), e; err != nil {
				return nil, fmt.Errorf("VLAN %s: '%s' is not an address", taglia(k, 5), taglia(t, 40))
			}
		}
		if !n.Addr().Is4() || !interno(n.Addr().String()) || n.Bits() < 8 || n.Bits() > 30 {
			return nil, fmt.Errorf("VLAN %s: '%s' is not an internal address", taglia(k, 5), taglia(t, 40))
		}
		out[intero(k)] = n
	}
	return out, nil
}

// apriVlan apre una pila per VLAN. Chi non si può aprire finisce nelle note e gli altri proseguono.
func apriVlan(ctx context.Context, scheda string, vlan []int, miei map[int]netip.Prefix) (map[int]*pila, []string) {
	out := map[int]*pila{}
	var note []string
	var m sync.Mutex
	var g sync.WaitGroup
	for _, v := range vlan {
		g.Go(func() {
			p, err := apriPila(ctx, scheda, v, miei[v])
			m.Lock()
			defer m.Unlock()
			if err != nil {
				note = append(note, fmt.Sprintf("VLAN %d: %v", v, err))
			} else {
				out[v] = p
			}
		})
	}
	g.Wait()
	slices.Sort(note)
	return out, note
}

func apriPila(ctx context.Context, scheda string, vlan int, mio netip.Prefix) (*pila, error) {
	i, err := net.InterfaceByName(scheda)
	if err != nil {
		return nil, errors.New("unknown interface")
	}
	if len(i.HardwareAddr) != 6 {
		return nil, errors.New("not an Ethernet network")
	}
	var c *filo
	pronto := make(chan struct{})
	p := nuovaPila(i.HardwareAddr, vlan, func(b []byte) error { <-pronto; return c.manda(b) })
	c, err = apriCavo(scheda, perMe(i.HardwareAddr), p.riceve)
	if err != nil {
		return nil, err
	}
	close(pronto)
	p.chiusa = c.chiudi
	if mio.IsValid() {
		err = p.usa(ctx, mio, netip.Addr{}, netip.Addr{})
	} else {
		err = p.chiediIndirizzo(ctx)
	}
	if err != nil {
		c.chiudi()
		return nil, err
	}
	return p, nil
}

// smista prepara le strade per un elenco di apparati: per ognuno, da dove passare. ok falso: di là non ci si arriva.
func smista(ctx context.Context, scheda string, l []bersaglio, usaTag bool, miei map[int]netip.Prefix) (via func(bersaglio) (context.Context, bool), note []string, chiudi func()) {
	if !usaTag {
		return func(bersaglio) (context.Context, bool) { return ctx, true }, nil, func() {}
	}
	vlan := map[int]bool{}
	for _, b := range l {
		if v := b.vlan(); v != 0 {
			vlan[v] = true
		}
	}
	pile, note := apriVlan(ctx, scheda, slices.Sorted(maps.Keys(vlan)), miei)
	fuori := map[int]int{}
	for _, b := range l {
		if p := pile[b.vlan()]; p != nil && !p.rete.Contains(netip.MustParseAddr(b.ip)) {
			fuori[b.vlan()]++
		}
	}
	for _, v := range slices.Sorted(maps.Keys(fuori)) {
		note = append(note, fmt.Sprintf("VLAN %d: %s outside network %s, skipped", v, plurale(fuori[v], "device"), pile[v].rete))
	}
	via = func(b bersaglio) (context.Context, bool) {
		if b.vlan() == 0 {
			return ctx, true
		}
		p := pile[b.vlan()]
		if p == nil || !p.rete.Contains(netip.MustParseAddr(b.ip)) {
			return ctx, false
		}
		return conPila(ctx, p), true
	}
	return via, note, func() {
		var g sync.WaitGroup
		for _, p := range pile {
			g.Go(p.chiudi)
		}
		g.Wait()
	}
}

func (b bersaglio) vlan() int { v, _ := divisa(b.chiave); return intero(v) }

// insegna: ciò che un servizio dice appena ci si allaccia, o in testa alla sua pagina. Nient'altro che ascoltare e chiedere la pagina iniziale.
func insegna(ctx context.Context, ip string, porta int) string {
	dove := net.JoinHostPort(ip, strconv.Itoa(porta))
	switch porta {
	case 80, 8080, 443, 8443:
		s := "http://"
		if porta%1000 == 443 {
			s = "https://"
		}
		if _, h := scarica(ctx, s+dove+"/"); h != nil {
			return pulisci([]byte(h.Get("Server")))
		}
	case 21, 22, 25, 110, 143, 587, 5900:
		c, err := allaccia(ctx, "tcp4", dove, time.Second)
		if err != nil {
			return ""
		}
		defer c.Close()
		c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		b := make([]byte, 200)
		n, _ := c.Read(b)
		t, _, _ := strings.Cut(string(b[:n]), "\n")
		return pulisci([]byte(strings.TrimSpace(t)))
	}
	return ""
}
