package main

import "testing"

func TestSunti(t *testing.T) {
	ora := 1.8e9
	px := []*proxmoxLetto{{Prodotto: prodVMware, Macchine: []*macchinaPx{{ID: 7, Nodo: "ESX-01", Sistema: "Windows guest"}}}}
	dom := []*dominioLetto{{Nome: "example.local", Ora: ora, Computer: []*computerAD{
		{Nome: "SRV", Sistema: "Windows Server 2022", Ultimo: ora - 86400},
		{Nome: "OLD", Sistema: "Windows 10", Ultimo: ora - 200*86400},
		{Nome: "FORSE", Sistema: "Windows 11", Ultimo: ora}}}}
	a := &analisi{disp: []*dispositivo{
		{ID: "a", Px: &postoPx{Vm: 7, Sistema: "Windows guest"}, Ad: &postoAD{0, "SRV", true, "Windows Server 2022"}},
		{ID: "b", Ad: &postoAD{0, "OLD", true, "Windows 10"}},
		{ID: "c", Ad: &postoAD{0, "FORSE", false, "Windows 11"}}, // legato solo per indirizzo: non si riporta
		{ID: "d"}}}
	sunti(a.disp, px, dom)
	s := a.disp[0].sunto()
	if s.Sistema != "Windows Server 2022" || s.SistemaDa != "Active Directory" || s.Host != "ESX-01" || !s.Virtuale || s.Dominio != "example.local" || s.Male != "" {
		t.Errorf("%+v", s)
	}
	uguale(t, a.disp[1].sunto().Male, "no sign-in to the domain for 200 days")
	if a.disp[2].Sunto != nil || a.disp[3].Sunto != nil {
		t.Error("sunto senza fonte certa")
	}
}
