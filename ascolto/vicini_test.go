package main

import (
	"context"
	"fmt"
	"slices"
	"testing"
)

// Alla prima lettura vera (16/12/2026) gli UniFi, annunciati senza il segno «sono un ponte», restavano fuori dall'albero.
func TestViciniArricchiscono(t *testing.T) {
	for _, q := range []struct {
		v  vicinoSwitch
		si bool
	}{
		{vicinoSwitch{Nome: "piano-1", Modello: "USM25G8P - 10 GE, 2.1.8"}, true},
		{vicinoSwitch{Nome: "SW-PROVA-1"}, true},
		{vicinoSwitch{Nome: "pve-1", Modello: "Debian GNU/Linux 13 Linux 7.0-pve", Ponte: true}, false},
		{vicinoSwitch{Nome: "SIP-T46G", Modello: "28.83.0.136"}, false},
	} {
		if q.v.eSwitch() != q.si {
			t.Errorf("%s: eSwitch %v", q.v.Nome, !q.si)
		}
	}
	mac := "02:00:00:00:00:09"
	s, _ := prova(t)
	s.rec(0, mac)
	s.S.Switch.metti("10.0.0.1", &switchLetto{Ora: 1, IP: "10.0.0.1", Nome: "centro", Porte: []portaSwitch{{I: 1, Nome: "p1", Accesa: true}},
		Visti:  []vistoSwitch{{Mac: mac, Porta: 1}},
		Vicini: []vicinoSwitch{{Porta: 1, Nome: "SW-PROVA-1", LoroP: "Port 8", Mac: mac, Modello: "USM25G8P", Da: "LLDP"}}})
	v := vista(s.S)
	if len(v.Dispositivi) == 0 || v.Dispositivi[0].Tipo != tipoSwitch || v.Dispositivi[0].Nome != "SW-PROVA-1" {
		t.Fatalf("apparato non arricchito: %+v", v.Dispositivi)
	}
	if len(v.Switch) != 2 || !v.Switch[1].Annunciato || len(v.Cavi) != 1 || v.Cavi[0].B != 1 {
		t.Fatalf("switch annunciato fuori dall'albero: %+v %+v", v.Switch, v.Cavi)
	}
}

// Mappa parziale dal vero (16/12/2026): l'aggregatore si annunciava col MAC accanto a quello che ha l'IP, e gli apparati stavano su un fascio
// che il router non dichiara. Risultava «senza indirizzo» e con zero apparati.
func TestMappaParziale(t *testing.T) {
	const annunciato, conIP, bond, pc = "02:00:00:00:01:00", "02:00:00:00:00:ff", "02:00:00:00:02:01", "02:00:00:00:03:01"
	s, _ := prova(t)
	r, _ := s.rec(40, conIP)
	s.addIP(r, bip("10.0.0.43"), "arp")
	s.rec(1, pc)
	s.S.Switch.metti("10.0.0.1", &switchLetto{Ora: 1, IP: "10.0.0.1", Nome: "centro",
		Porte:      []portaSwitch{{I: 1, Nome: "sfp1", Mac: bond}, {I: 2, Nome: "sfp2", Mac: "02:00:00:00:02:02"}, {I: 9, Nome: "bond1", Mac: bond}},
		Visti:      []vistoSwitch{{Mac: annunciato, Porta: 9}, {Mac: pc, Porta: 9}},
		Vicini:     []vicinoSwitch{{Porta: 1, Nome: "SW-AGG", LoroP: "Port 32", Da: "LLDP"}, {Porta: 2, Nome: "SW-AGG", LoroP: "Port 31", Da: "LLDP"}},
		Annunciati: []vicinoSwitch{{Nome: "SW-AGG", Mac: annunciato, Modello: "USW-Pro-Aggregation", Da: "MNDP"}}})
	v := vista(s.S)
	if len(v.Switch) != 2 {
		t.Fatalf("switch: %+v", v.Switch)
	}
	x := v.Switch[1]
	if x.IP != "10.0.0.43" || !x.IPVicino || !slices.Contains(x.Dietro, "1|"+pc) {
		t.Fatalf("aggregatore incompleto: %+v", x)
	}
	if l := prossimi(a1(s), map[string]bool{}, map[string]string{conIP: "10.0.0.43"}); !slices.Equal(l, []string{"10.0.0.43"}) {
		t.Fatalf("prossimi: %v", l)
	}
}

func a1(s *stato) []*switchLetto { return []*switchLetto{s.S.Switch.di("10.0.0.1")} }

// Continuando una mappa, chi è già stato letto non si rilegge.
func TestRiprende(t *testing.T) {
	var chiesti []string
	leggi := func(_ context.Context, ip, _ string) (*switchLetto, error) {
		chiesti = append(chiesti, ip)
		return &switchLetto{IP: ip, Nome: ip, Annunciati: []vicinoSwitch{{Nome: "SW-1", IP: "10.0.0.1"}, {Nome: "SW-3", IP: "10.0.0.3"}}}, nil
	}
	percorri(context.Background(), []string{"10.0.0.2"}, "x", true, nil, []string{"10.0.0.1"}, leggi, func(int, int, int) {})
	if !slices.Equal(chiesti, []string{"10.0.0.2", "10.0.0.3"}) {
		t.Fatalf("chiesti %v", chiesti)
	}
}

// Rete vera del 16/12, coi nomi cambiati: al centro un gateway UniFi che si presenta come «Debian», e noi attaccati a uno switch mai letto.
func TestCentroNonLettoENostroSwitch(t *testing.T) {
	const gw, flex, io = "94:2a:6f:00:00:e8", "84:78:48:00:00:02", "00:e0:4c:00:00:80"
	st := nuovoStato("")
	centro := func(p int, loro string) vicinoSwitch {
		return vicinoSwitch{Porta: p, Nome: "GW-FIBER", LoroD: loro, IP: "10.0.0.250", Modello: "Debian GNU/Linux 13 (trixie) Linux 5.4.213-ui-ipq9574", Ponte: true, Da: "LLDP"}
	}
	st.S.Switch = nuova[*switchLetto]()
	for i, n := range []string{"SW-A", "SW-B"} {
		ip := fmt.Sprintf("10.0.0.%d", 11+i)
		st.S.Switch.metti(ip, &switchLetto{IP: ip, Nome: n, Modello: "RouterOS", Mac: fmt.Sprintf("78:9a:18:00:00:0%d", i+1),
			Porte:  []portaSwitch{{I: 1, Nome: "ether1", Accesa: true, Mac: fmt.Sprintf("78:9a:18:00:00:0%d", i+1)}, {I: 2, Nome: "ether2", Accesa: true}},
			Visti:  []vistoSwitch{{Mac: io, Porta: 1}, {Mac: gw, Porta: 1}, {Mac: fmt.Sprintf("02:00:00:00:00:0%d", i+1), Porta: 2}},
			Vicini: []vicinoSwitch{centro(1, fmt.Sprintf("eth%d", i))}})
	}
	r := func(m, ip string) *record {
		st.pacchetto(slices.Clip(arp(m, ip, "10.0.0.1", 0)), 1000, 60)
		return st.S.Mac.di("0|" + m)
	}
	r(io, "10.0.0.100")
	r(gw, "10.0.0.250")
	f := r(flex, "10.0.0.68")
	f.proto("LLDP")
	x := nuova[string]()
	x.metti("nome", "USW-Flex")
	x.metti("modello", "USM25G5")
	x.metti("porta", "Port 2")
	st.vicino(f, 0, flex, x)
	// un router lontano manda CDP, che gli switch non Cisco lasciano passare: non è lui all'altro capo del nostro cavo
	w := r("bc:24:11:00:00:47", "10.0.0.253")
	w.proto("CDP")
	y := nuova[string]()
	y.metti("nome", "LONTANO")
	y.metti("modello", "MikroTik")
	st.vicino(w, 0, "bc:24:11:00:00:47", y)
	st.S.Mio = io
	v := vista(st.S)
	var l []string
	for _, c := range v.Cavi {
		l = append(l, v.Switch[c.A].Nome+">"+c.NomeB)
	}
	uguale(t, l, []string{"SW-A>GW-FIBER", "SW-B>GW-FIBER", "GW-FIBER>USW-Flex"})
	for _, d := range v.Dispositivi {
		if d.Mac == io && (d.Attacco == nil || d.Attacco.Switch != "USW-Flex" || d.Attacco.Porta != "Port 2") {
			t.Errorf("il nostro computer: %+v", d.Attacco)
		}
	}
}

// WinBox su un PC cerca i MikroTik con lo stesso protocollo: il PC non diventa un router.
func TestChiCercaMikroTikNonEUnRouter(t *testing.T) {
	st, v := prova(t, eth(mP, "ff:ff:ff:ff:ff:ff", 0x800, 0, ipv4(mP, "ff:ff:ff:ff:ff:ff", "10.0.0.5", "255.255.255.255", 17, udp(5678, 5678, []byte{0, 0, 0, 0}))))
	_ = st
	for _, d := range v.Dispositivi {
		if d.Tipo == tipoSwitch {
			t.Error(d.Tipo, d.TipoDa)
		}
	}
	if !ripete([]string{"a.local", "b.local", "c.local", "d.local"}) || ripete([]string{"a.local", "sede"}) {
		t.Error("ripetitore di nomi")
	}
}
