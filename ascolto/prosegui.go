package main

// Da uno switch agli altri: chi si annuncia ai vicini si legge a sua volta, finché ce n'è. E da ciò che i router sanno
// (indirizzi, maschere, ARP) si ricostruiscono le reti che da qui non si sentono.

import (
	"cmp"
	"context"
	"errors"
	"log"
	"maps"
	"net/netip"
	"regexp"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	switchMax = 200
	oIndirizz = "1.3.6.1.2.1.4.20.1."
	// vicini secondo MikroTik. L'annuncio attraversa gli altri switch: dice che l'apparato c'è, non che il cavo è diretto.
	oMikro = "1.3.6.1.4.1.14988.1.1.11.1.1."
)

// reteSwitch: un indirizzo che l'apparato ha in una rete.
type reteSwitch struct {
	IP    string `json:"ip"`
	Bit   int    `json:"bit"`
	Porta int    `json:"porta"`
	Vlan  int    `json:"vlan"`
	N     int    `json:"n"` // quanti apparati ci ha visto
}

func (r reteSwitch) rete() netip.Prefix {
	return netip.PrefixFrom(netip.MustParseAddr(r.IP), r.Bit).Masked()
}

type voceARP struct {
	ip, mac string
	porta   int
}

func (x *switchLetto) reti(per func(string) map[string]voce) {
	arp := per("1.3.6.1.2.1.4.22.1.2")
	for _, k := range ordinate(arp) {
		i, ip, ok := strings.Cut(k, ".")
		if a, e := netip.ParseAddr(ip); !ok || arp[k].mac() == "" || e != nil || !a.Is4() || !interno(ip) {
			continue
		}
		n, _ := strconv.Atoi(i)
		x.arp = append(x.arp, voceARP{ip, arp[k].mac(), n})
	}
	porta, masc := per(oIndirizz+"2"), per(oIndirizz+"3")
	for _, ip := range ordinate(masc) {
		a, e := netip.ParseAddr(ip)
		if e != nil || !a.Is4() || a.IsLoopback() || !interno(ip) || len(masc[ip].b) != 4 {
			continue
		}
		b, ok := maschera(ip4(masc[ip].b))
		if !ok || b < 8 || b > 30 {
			continue
		}
		r := reteSwitch{IP: ip, Bit: b, Porta: int(porta[ip].numero())}
		for _, v := range x.arp {
			if r.rete().Contains(netip.MustParseAddr(v.ip)) {
				r.N++
			}
		}
		x.Reti = append(x.Reti, r)
	}
	ips, macs, nomi, marche := per(oMikro+"2"), per(oMikro+"3"), per(oMikro+"6"), per(oMikro+"5")
	for _, k := range ordinate(macs) {
		v := vicinoSwitch{Nome: nomi[k].testo(), Mac: macs[k].mac(), Modello: marche[k].testo(), Da: "MNDP"}
		if b := ips[k].b; len(b) == 4 && b[0] != 0 {
			v.IP = ip4(b)
		}
		x.Annunciati = append(x.Annunciati, v)
	}
}

func ordinate(m map[string]voce) []string {
	l := []string{}
	for k := range m {
		l = append(l, k)
	}
	slices.Sort(l)
	return l
}

// prossimi: gli indirizzi dei vicini che sono switch o router e che nessuno ha ancora letto.
func prossimi(letti []*switchLetto, fatti map[string]bool, noti map[string]string) (out []string) {
	nostri, ipDi := map[string]bool{}, maps.Clone(noti)
	if ipDi == nil {
		ipDi = map[string]string{}
	}
	for _, x := range letti {
		nostri[x.Mac] = true
		for _, p := range x.Porte {
			nostri[p.Mac] = true
		}
		for _, r := range x.Reti {
			nostri[r.IP] = true
		}
		for _, v := range x.arp {
			ipDi[v.mac] = v.ip
		}
	}
	for _, x := range letti {
		for _, v := range slices.Concat(x.Vicini, x.Annunciati) {
			if !v.eSwitch() || v.Mac != "" && nostri[v.Mac] {
				continue
			}
			ip := v.IP
			if a, err := netip.ParseAddr(ip); err != nil || !a.Is4() || !interno(ip) {
				ip, _ = ipDelMac(ipDi, v.Mac)
			}
			if ip != "" && !strings.HasPrefix(ip, "127.") && !fatti[ip] && !nostri[ip] && !slices.Contains(out, ip) {
				out = append(out, ip)
			}
		}
	}
	slices.SortFunc(out, confrontaIP)
	return
}

type esitoLettura struct {
	letti                  []*switchLetto
	muti, rifiuti, seguiti []string // seguiti: i vicini provati, oltre agli indirizzi chiesti
	vicini                 []string // di questi, chi non ha risposto
	oltre                  int      // vicini lasciati fuori: si è arrivati al massimo per volta
	perche                 error    // versione 3: ciò che l'apparato ha detto rifiutando
}

// senzaCadere: uno switch che risponde in modo assurdo vale come uno che non risponde, e gli altri si leggono lo stesso.
func senzaCadere(leggi func(context.Context, string, string) (*switchLetto, error)) func(context.Context, string, string) (*switchLetto, error) {
	return func(ctx context.Context, ip, com string) (x *switchLetto, err error) {
		defer func() {
			if p := recover(); p != nil {
				log.Printf("switch: %v\n%s", p, debug.Stack())
				x, err = nil, errForma
			}
		}()
		return leggi(ctx, ip, com)
	}
}

// noti: indirizzo fisico → IP, per i vicini che si annunciano senza il loro IP.
// salta: chi non va riletto se lo annuncia un vicino; un indirizzo chiesto in l si legge comunque.
// percorri legge gli indirizzi dati e, se richiesto, prosegue coi vicini finché ne trova.
func percorri(ctx context.Context, l []string, com string, prosegui bool, noti map[string]string, salta []string, leggi func(context.Context, string, string) (*switchLetto, error), dillo func(quanti, fatti, letti int)) (e esitoLettura) {
	fatti, quanti, n := map[string]bool{}, 0, 0
	for _, ip := range salta {
		fatti[ip] = true
	}
	for giro := 0; len(l) > 0 && ctx.Err() == nil; giro++ {
		if n := switchMax - quanti; len(l) > n {
			e.oltre, l = len(l)-n, l[:n]
		}
		if len(l) == 0 {
			break
		}
		quanti += len(l)
		for _, x := range l {
			fatti[x], fatti[strings.Split(x, ":")[0]] = true, true
		}
		dillo(quanti, n, len(e.letti))
		var g squadra
		var m sync.Mutex
		posti := make(chan struct{}, 16) // ognuno ha la sua conversazione: a uno switch non arriva più lavoro di prima
		for _, x := range l {
			g.Go(func() {
				posti <- struct{}{}
				defer func() { <-posti }()
				if ctx.Err() != nil {
					return
				}
				c, basta := context.WithTimeout(ctx, 4*time.Minute)
				defer basta()
				w, err := senzaCadere(leggi)(c, x, com)
				m.Lock()
				defer m.Unlock()
				switch {
				case err == nil:
					e.letti = append(e.letti, w)
				case giro > 0:
					e.vicini = append(e.vicini, x)
				case errors.Is(err, errRifiuta):
					e.rifiuti = append(e.rifiuti, x)
					if errors.As(err, new(errV3)) {
						e.perche = err
					}
				default:
					e.muti = append(e.muti, x)
				}
				n++
				dillo(quanti, n, len(e.letti))
			})
		}
		g.Wait()
		e.letti = senzaDoppi(e.letti)
		if giro > 0 {
			e.seguiti = append(e.seguiti, l...)
		}
		if !prosegui {
			break
		}
		l = prossimi(e.letti, fatti, noti)
	}
	slices.Sort(e.muti)
	slices.Sort(e.rifiuti)
	slices.SortFunc(e.vicini, confrontaIP)
	return
}

var reVlan = regexp.MustCompile(`(?i)vlan[^0-9]{0,3}(\d{1,4})`)

// vlanDelleReti: in quale VLAN sta ogni rete di un router. Lo dicono gli apparati già noti che ci abitano; se non ce n'è, il nome della porta.
func (x *switchLetto) vlanDelleReti(noti map[string][]string, nostra int, altrove func(string, netip.Prefix) bool) {
	for i := range x.Reti {
		r := &x.Reti[i]
		conti := map[int]int{}
		for _, v := range x.arp {
			if l := noti[v.mac]; len(l) == 1 && r.rete().Contains(netip.MustParseAddr(v.ip)) && !altrove(l[0], r.rete()) {
				if k, _ := divisa(l[0]); intero(k) >= 0 {
					conti[intero(k)]++
				}
			}
		}
		r.Vlan = vlanIgnota
		for v, n := range conti {
			if n > conti[r.Vlan] || n == conti[r.Vlan] && v < r.Vlan {
				r.Vlan = v
			}
		}
		if p := x.porta(r.Porta); len(conti) == 0 && p != nil {
			if m := reVlan.FindStringSubmatch(p.Nome); m != nil && intero(m[1]) < 4095 {
				r.Vlan = intero(m[1])
				if r.Vlan == nostra {
					r.Vlan = 0
				}
			}
		}
	}
}

func (x *switchLetto) vlanDi(ip string) (int, bool) {
	a := netip.MustParseAddr(ip)
	for _, r := range x.Reti {
		if r.rete().Contains(a) {
			return r.Vlan, true
		}
	}
	return 0, false
}

// daiRouter: le maschere vere e, per le reti che non hanno ancora un gateway, chi le unisce alle altre.
func (a *analisi) daiRouter() {
	type posto struct {
		r    reteSwitch
		peso int
	}
	meglio, ord := map[annunciata]posto{}, []annunciata{}
	for _, x := range a.letti {
		for _, r := range x.Reti {
			if netip.MustParseAddr(r.IP).IsLoopback() {
				continue
			}
			q := annunciata{strconv.Itoa(r.Vlan), r.rete()}
			if !slices.Contains(a.vere, q) {
				a.vere = append(a.vere, q)
			}
			if len(x.Reti) < 2 || r.N == 0 {
				continue
			}
			p := r.N
			if primoOUltimo(q.n, r.IP) {
				p += 100000
			}
			m, ok := meglio[q]
			if !ok {
				ord = append(ord, q)
			}
			if p > m.peso || p == m.peso && cmp.Compare(numeroIP(r.IP), numeroIP(m.r.IP)) < 0 {
				meglio[q] = posto{r, p}
			}
		}
	}
	for _, q := range ord {
		if !a.haGateway(q.v, q.n) {
			a.gateway(q.v).metti(meglio[q].r.IP, "likely: it has an address in several networks")
		}
	}
}
