package main

import (
	"context"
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
