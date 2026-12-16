package main

import "testing"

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
