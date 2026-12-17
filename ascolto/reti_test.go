package main

import (
	"net/netip"
	"slices"
	"testing"
)

func dovE(v *vistaRete, mac string) (l []int) {
	for _, d := range v.Dispositivi {
		if d.Mac == mac {
			l = append(l, d.Vlan)
		}
	}
	return
}

// 17/12/2026: dieci apparati di una rete che da qui non si sente erano finiti in «Untagged», cioè nella nostra.
func TestReteSenzaVlanNonDiventaLaNostra(t *testing.T) {
	const x1 = "00:aa:00:00:01:01"
	r := switchFinto("R", s1, 4)
	r.vede(mP, 10, 1)
	r.vede(mQ, 20, 2)
	r.indirizzo("10.0.0.254", 101, "255.255.255.0")
	r.indirizzo("10.0.9.254", 103, "255.255.255.0")
	r.conosce(101, "10.0.0.2", mP)
	r.conosce(103, "10.0.9.1", x1)
	r.conosce(103, "10.0.9.2", mP) // lo stesso apparato in due reti
	s, _ := prova(t, arp(mP, "10.0.0.2", "10.0.0.254", 0))
	s.aggiungiSwitch([]*switchLetto{leggiFinto(t, r, "10.0.0.254")})
	v := vista(s.S)
	uguale(t, dovE(v, x1), []int{vlanIgnota})
	l := dovE(v, mP)
	slices.Sort(l)
	uguale(t, l, []int{vlanIgnota, 0})
	uguale(t, v.Vlan[len(v.Vlan)-1].ID, vlanIgnota)
	i := slices.IndexFunc(v.Reti, func(x *rete) bool { return x.Cidr == "10.0.9.0/24" })
	uguale(t, v.Reti[i].Vlan, vlanIgnota)
	uguale(t, nomeVlan(vlanIgnota), "VLAN not known")

	// cercando in una VLAN col tag risponde uno solo: si sa di che VLAN è tutta la rete
	s.trovatoIn(30, netip.MustParseAddr("10.0.9.1"), x1)
	s.riordinaReti(false)
	v = vista(s.S)
	uguale(t, dovE(v, x1), []int{30})
	l = dovE(v, mP)
	slices.Sort(l)
	uguale(t, l, []int{0, 30})
	if slices.ContainsFunc(v.Reti, func(x *rete) bool { return x.Vlan < 0 }) {
		t.Error("la rete è rimasta senza VLAN")
	}
	j, _ := s.json()
	q, err := caricaStato(j)
	if err != nil {
		t.Fatal(err)
	}
	uguale(t, dovE(vista(q.S), x1), []int{30})
}

// Le sessioni salvate prima scrivevano 0 per «non so»: riaprendole si mette a posto, e la nostra rete resta la nostra.
func TestSessioneVecchia(t *testing.T) {
	const x1 = "00:aa:00:00:01:01"
	s, _ := prova(t, arp(mP, "10.0.0.2", "10.0.0.254", 0))
	for ip, m := range map[string]string{"10.0.9.1": x1, "10.0.0.7": mQ} {
		r, _ := s.rec(0, m)
		r.IP.metti(ip, &vistoIP{Via: "router"})
	}
	s.S.Switch.metti("10.0.0.254", &switchLetto{IP: "10.0.0.254", Nome: "R", Reti: []reteSwitch{{IP: "10.0.0.254", Bit: 24}, {IP: "10.0.9.254", Bit: 24}}})
	j, _ := s.json()
	q, err := caricaStato(j)
	if err != nil {
		t.Fatal(err)
	}
	v := vista(q.S)
	uguale(t, dovE(v, x1), []int{vlanIgnota})
	uguale(t, dovE(v, mQ), []int{0})
}

// Uno switch che non dice le VLAN, in una rete che ne ha: l'apparato si mette dove lo dice un altro, o resta «non nota».
func TestSwitchSenzaVlan(t *testing.T) {
	const x1, x2 = "00:aa:00:00:01:01", "00:aa:00:00:01:02"
	s, _ := prova(t, arp(mP, "10.0.0.2", "10.0.0.254", 0))
	s.aggiungiSwitch([]*switchLetto{{IP: "10.0.0.11", Visti: []vistoSwitch{{x1, 0, 1}, {x2, 0, 2}, {mP, 0, 3}}}, {IP: "10.0.0.12", Visti: []vistoSwitch{{x1, 20, 1}, {mP, 10, 2}}}})
	v := vista(s.S)
	uguale(t, dovE(v, x1), []int{20})
	uguale(t, dovE(v, x2), []int{vlanIgnota})
	s.arrivo(30, x2)
	uguale(t, dovE(vista(s.S), x2), []int{30})
}
