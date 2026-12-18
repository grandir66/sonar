package main

import (
	"strings"
	"testing"
)

func TestDichiarati(t *testing.T) {
	ora := 1.8e9
	px := []*proxmoxLetto{{Prodotto: prodVMware, Macchine: []*macchinaPx{
		{ID: 7, Nome: "SQL-TEST", Nodo: "ESX-01", Schede: []schedaPx{{Mac: "00:50:56:00:00:01", Vlan: 10, IP: []string{"10.10.10.18", "fe80::1"}}}},
		{ID: 8, Nome: "VISTA", Nodo: "ESX-01", Accesa: true, Apparato: "10|aa"}}}}
	dom := []*dominioLetto{{Nome: "example.local", Ora: ora, Computer: []*computerAD{
		{Nome: "sql-test", Sistema: "Windows Server 2019", Ultimo: ora - 86400},
		{Nome: "NB-ROSSI", Sistema: "Windows 11", Ultimo: ora - 2*86400},
		{Nome: "SPARITO", Sistema: "Windows 10", Ultimo: ora - 300*86400},
		{Nome: "SPENTO", Ultimo: ora, Spento: true},
		{Nome: "VISTO", Ultimo: ora, Apparato: "10|bb"}}}}
	a := &analisi{reti: nuova[*rete]()}
	l := a.dichiarati(px, dom)
	sunti(l, px, dom)
	if len(l) != 2 {
		t.Fatal(len(l))
	}
	d := l[0] // la macchina spenta e il suo computer nel dominio sono un oggetto solo
	if d.Nome != "SQL-TEST" || d.Dichiarato != "VMware" || d.Vlan != 10 || len(d.IP) != 1 || d.Ad == nil || !strings.HasPrefix(d.Nota, "powered off, signed in 1 days") {
		t.Errorf("%+v", d)
	}
	if s := d.sunto(); s.Host != "ESX-01" || s.Dominio != "example.local" || s.Sistema != "Windows Server 2019" {
		t.Errorf("%+v", s)
	}
	if l[1].Nome != "NB-ROSSI" || l[1].Dichiarato != "Active Directory" || l[1].Vlan != vlanIgnota || l[1].Tipo != "PCs and laptops" {
		t.Errorf("%+v", l[1])
	}
	uguale(t, l[1].comeTrovato(), "not heard, from Active Directory: signed in 2 days before the domain was read")
}
