package main

// Di quale VLAN è una rete che da qui non si sente. Se nessuno lo dice resta «non nota»: scriverci 0 vorrebbe dire
// «senza tag», cioè la nostra, e gli apparati di un'altra rete ci finirebbero in mezzo.

import (
	"net/netip"
	"slices"
	"strconv"
)

const vlanIgnota = -1

// debole: un apparato che qui non si è mai sentito, noto solo perché ne parla uno switch o un router.
func (r *record) debole() bool { return r.N == 0 && r.Cercato == 0 }

func dentro(n netip.Prefix, ip string) bool {
	x, err := netip.ParseAddr(ip)
	return err == nil && n.Contains(x)
}

// sposta cambia VLAN a un apparato; se di là c'è già, i due diventano uno.
func (s *stato) sposta(da, a string) {
	l := s.S.Mac
	r, ok := l.prendi(da)
	if !ok || da == a {
		return
	}
	i := slices.Index(l.chiavi, da)
	delete(l.m, da)
	if q, gia := l.prendi(a); gia {
		l.chiavi = slices.Delete(l.chiavi, i, i+1)
		for _, ip := range r.IP.chiavi {
			if !q.IP.ha(ip) && q.IP.n() < 64 {
				q.IP.metti(ip, r.IP.m[ip])
			}
		}
		for _, k := range r.Info.chiavi {
			for _, t := range r.Info.m[k] {
				s.info(q, k, t)
			}
		}
		q.Primo, q.Ultimo, q.Tabella = min(q.Primo, r.Primo), max(q.Ultimo, r.Ultimo), max(q.Tabella, r.Tabella)
	} else {
		l.chiavi[i], l.m[a] = a, r
	}
	for i := range s.S.Eventi {
		if e := &s.S.Eventi[i]; e.Chiave != nil && *e.Chiave == da {
			k := a
			e.Chiave = &k
		}
	}
}

// vlanSentita: la VLAN in cui si sono sentiti davvero indirizzi di questa rete.
func (s *stato) vlanSentita(n netip.Prefix) (int, bool) {
	conti, meglio := map[int]int{}, vlanIgnota
	if g := s.S.Gateway; len(g) > 0 && dentro(n, g[0]) {
		conti[0]++
	}
	for _, k := range s.S.Mac.chiavi {
		r := s.S.Mac.m[k]
		v, _ := divisa(k)
		if r.debole() || intero(v) < 0 {
			continue
		}
		for _, ip := range r.IP.chiavi {
			if via := r.IP.m[ip].Via; via != "router" && via != "suo" && dentro(n, ip) {
				conti[intero(v)]++
				break
			}
		}
	}
	for v, c := range conti {
		if c > conti[meglio] || c == conti[meglio] && v < meglio {
			meglio = v
		}
	}
	return meglio, conti[meglio] > 0
}

// riordinaReti rimette al suo posto ciò che non ha una VLAN certa: le reti dei router, poi gli apparati che stanno lì dentro.
// vecchia: una sessione salvata quando «non so» si scriveva 0.
func (s *stato) riordinaReti(vecchia bool) {
	per := map[netip.Prefix]int{}
	var dubbie []*reteSwitch
	visti := map[string]bool{}
	conVlan := false
	for _, k := range s.S.Switch.chiavi {
		for _, v := range s.S.Switch.m[k].Visti {
			visti[v.Mac] = true
			conVlan = conVlan || v.Vlan > 1
		}
	}
	for _, k := range s.S.Switch.chiavi {
		x := s.S.Switch.m[k]
		for i := range x.Reti {
			r := &x.Reti[i]
			if r.Vlan == 0 && vecchia {
				_, sentita := s.vlanSentita(r.rete())
				tabella := slices.ContainsFunc(s.S.Mac.chiavi, func(k string) bool {
					v, m := divisa(k)
					return v == "0" && visti[m] && slices.ContainsFunc(s.S.Mac.m[k].IP.chiavi, func(ip string) bool { return ip != r.IP && dentro(r.rete(), ip) })
				})
				if p := x.porta(r.Porta); !sentita && !tabella && (p == nil || !reVlan.MatchString(p.Nome)) {
					r.Vlan = vlanIgnota
				}
			}
			if r.Vlan == vlanIgnota {
				dubbie = append(dubbie, r)
			} else if _, gia := per[r.rete()]; !gia {
				per[r.rete()] = r.Vlan
			}
		}
	}
	for _, r := range dubbie {
		if v, ok := s.vlanSentita(r.rete()); ok {
			r.Vlan = v
		} else if v, ok := per[r.rete()]; ok { // un altro router la conosce
			r.Vlan = v
		}
		if _, gia := per[r.rete()]; !gia {
			per[r.rete()] = r.Vlan
		}
	}
	posto := func(ip string) (v int, ok bool) {
		b := -1
		for n, w := range per {
			if n.Bits() > b && dentro(n, ip) {
				v, ok, b = w, true, n.Bits()
			}
		}
		return
	}
	for _, k := range slices.Clone(s.S.Mac.chiavi) {
		v, m := divisa(k)
		r := s.S.Mac.di(k)
		if r == nil || !r.debole() || v != "0" && v != strconv.Itoa(vlanIgnota) {
			continue
		}
		if r.IP.n() > 0 {
			if w, ok := posto(r.IP.chiavi[0]); ok {
				s.sposta(k, strconv.Itoa(w)+"|"+m)
			}
		} else if vecchia && v == "0" && conVlan && s.senzaVlan(m) {
			s.sposta(k, strconv.Itoa(vlanIgnota)+"|"+m)
		}
	}
}

// senzaVlan: nessuno switch dice in quale VLAN vede questo indirizzo.
func (s *stato) senzaVlan(m string) bool {
	trovato := false
	for _, k := range s.S.Switch.chiavi {
		for _, v := range s.S.Switch.m[k].Visti {
			if v.Mac == m {
				if v.Vlan != 0 {
					return false
				}
				trovato = true
			}
		}
	}
	return trovato
}
