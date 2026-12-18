package main

// Oggetti che la rete non ha mai fatto sentire, ma che un hypervisor o Active Directory dichiarano: macchine spente, portatili fuori sede, reti non
// ascoltate. Stanno in un elenco a parte e non entrano nei conti di ciò che si è sentito. Si ricavano a ogni disegno.

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

func (a *analisi) dichiarati(px []*proxmoxLetto, dom []*dominioLetto) []*dispositivo {
	out := []*dispositivo{}
	perNome := map[string]*dispositivo{}
	nuovo := func(id, nome, tipo, da, nota string) *dispositivo {
		d := &dispositivo{ID: id, Vlan: vlanIgnota, Nome: nome, Tipo: tipo, TipoDa: "certain, from " + da, Dichiarato: da, Nota: nota,
			IP: []string{}, Ruoli: []string{}, Proto: []string{}, Annuncia: []string{}, Info: nuova[[]string]()}
		out = append(out, d)
		return d
	}
	for i, p := range px {
		for _, v := range p.Macchine {
			if v == nil || v.Apparato != "" {
				continue
			}
			nota := "powered off"
			if v.Modello {
				nota = "template"
			} else if v.Accesa {
				nota = "on"
			}
			d := nuovo(fmt.Sprintf("px|%d|%d", i, v.ID), v.Nome, "Virtual machines", p.chi(), nota)
			d.Px = &postoPx{Px: i, Vm: v.ID, Sistema: v.Sistema}
			for _, s := range v.Schede {
				d.Mac = cmpOr(d.Mac, s.Mac)
				if d.Vlan == vlanIgnota && s.Vlan > 0 {
					d.Vlan = s.Vlan
				}
				for _, ip := range s.IP {
					if x, err := netip.ParseAddr(ip); err == nil && x.Is4() && !x.IsLinkLocalUnicast() && !x.IsLoopback() && !slices.Contains(d.IP, ip) {
						d.IP = append(d.IP, ip)
					}
				}
			}
			v.Apparato = d.ID
			if v.Nome != "" {
				perNome[strings.ToUpper(strings.SplitN(v.Nome, ".", 2)[0])] = d
			}
		}
	}
	for i, m := range dom {
		for _, c := range m.Computer {
			// chi non accede da mesi è un problema del dominio, e sta nella sua pagina: qui riempirebbe la mappa di computer che non esistono più
			if c.Apparato != "" || c.Spento || c.Ultimo == 0 || (m.Ora-c.Ultimo)/86400 > giorniFermo {
				continue
			}
			d := perNome[strings.ToUpper(c.Nome)]
			if d == nil || d.Ad != nil {
				tipo := "PCs and laptops"
				if strings.Contains(strings.ToLower(c.Sistema), "server") {
					tipo = "Server"
				}
				d = nuovo(fmt.Sprintf("ad|%d|%s", i, c.Nome), c.Nome, tipo, "Active Directory", "")
				for _, ip := range c.IP {
					if x, err := netip.ParseAddr(ip); err == nil && x.Is4() {
						d.IP = append(d.IP, ip)
					}
				}
			}
			d.Ad = &postoAD{i, c.Nome, true, c.Sistema}
			g := int((m.Ora - c.Ultimo) / 86400)
			d.Nota = strings.TrimPrefix(d.Nota+fmt.Sprintf(", signed in %d days before the domain was read", g), ", ")
			c.Apparato = d.ID
		}
	}
	// nella sua rete, se la si conosce
	for _, d := range out {
		for _, k := range a.reti.chiavi {
			r := a.reti.m[k]
			if len(d.IP) > 0 && r.prefix.IsValid() && r.prefix.Contains(netip.MustParseAddr(d.IP[0])) && (d.Vlan == vlanIgnota || d.Vlan == r.Vlan) {
				id := r.ID
				d.Rete, d.Vlan = &id, r.Vlan
				break
			}
		}
	}
	return out
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
