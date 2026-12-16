package main

import (
	"os"
	"path/filepath"
	"testing"
)

func scriviProva(t *testing.T, base, nome string, pp ...[]byte) {
	t.Helper()
	s, _ := prova(t, pp...)
	j, _ := s.json()
	os.MkdirAll(filepath.Join(base, nome), 0o700)
	if err := os.WriteFile(filepath.Join(base, nome, fileSessione), j, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestElencoEtichettaRicerca(t *testing.T) {
	base := t.TempDir()
	uno, due := "2026-03-01 10.00.00", "2026-03-02 10.00.00 magazzino"
	scriviProva(t, base, uno, arp(mP, "10.0.0.10", "10.0.0.1", 0))
	scriviProva(t, base, due, arp(mQ, "10.0.0.1", "10.0.0.3", 0))
	os.MkdirAll(filepath.Join(base, "rotta"), 0o700)
	os.WriteFile(filepath.Join(base, "rotta", fileSessione), []byte("{"), 0o600)
	s := nuovaSessione(base)
	uguale(t, len(s.elenco("")), 3)
	if err := s.etichetta(uno, etichetta{" Rossi Spa ", "Sede"}.pulita()); err != nil {
		t.Fatal(err)
	}
	nomi := func(q string) (l []string) {
		for _, v := range s.elenco(q) {
			l = append(l, v.Nome)
		}
		return
	}
	uguale(t, nomi("rossi SEDE"), []string{uno})
	uguale(t, nomi("magazzino"), []string{due})
	uguale(t, nomi("rossi "+mQ), []string(nil))
	uguale(t, len(nomi("10.0.0.1")), 2)
	for _, v := range s.elenco("10.0.0.1") { // l'indirizzo intero si riconosce anche se un altro lo contiene
		uguale(t, v.Trovato, map[string]string{uno: "10.0.0.10", due: "10.0.0.1"}[v.Nome])
	}
	if s.etichetta("../"+uno, etichetta{}) == nil || s.etichetta("rotta", etichetta{}) == nil {
		t.Error("accettato un percorso o un file rovinato")
	}
	// Il resto del file non cambia e cliente e sede tornano riaprendo.
	b, _ := s.leggiSalvato(uno)
	if err := s.apri(b, uno); err != nil {
		t.Fatal(err)
	}
	v := vista(s.stato.S)
	uguale(t, []string{v.Cliente, v.Sede, v.Titolo, v.Dispositivi[0].IP[0]}, []string{"Rossi Spa", "Sede", "Rossi Spa, Sede", "10.0.0.10"})
	// Sulla sessione aperta da un salvataggio si corregge quel file, senza crearne un altro.
	s.origine = uno
	if err := s.etichetta("", etichetta{Cliente: "Bianchi"}); err != nil {
		t.Fatal(err)
	}
	uguale(t, nomi("bianchi"), []string{uno})
	uguale(t, len(nomi("")), 3)
}

// Un gateway ha una scheda per rete: sentirne ieri una e oggi un'altra non è un cambiamento, e sparito vale una volta sola.
func TestConfrontoPerApparato(t *testing.T) {
	const a, b, c = "00:11:22:00:00:01", "00:11:22:00:00:02", "00:11:22:00:00:03"
	ieri, _ := prova(t, arp(a, "10.0.0.1", "10.0.0.9", 0), arp(b, "10.0.1.1", "10.0.1.9", 5), arp(mP, "10.0.0.9", "10.0.0.1", 0))
	oggi, _ := prova(t, arp(c, "10.0.2.1", "10.0.2.9", 7), arp(mP, "10.0.0.9", "10.0.0.1", 0))
	nulla, _ := prova(t, arp(mP, "10.0.0.9", "10.0.0.1", 0))
	ieri.S.completa()
	metti(&ieri.S.Switch)
	ieri.S.Switch.metti("10.0.0.1", &switchLetto{IP: "10.0.0.1", Nome: "GW", Porte: []portaSwitch{{I: 1, Nome: "eth0", Mac: a}, {I: 2, Nome: "eth1", Mac: b}, {I: 3, Nome: "eth2", Mac: c}}})
	di := padroniDiSchede(ieri.S, oggi.S)
	uguale(t, []bool{di[a] != "", di[a] == di[b], di[b] == di[c]}, []bool{true, true, true})
	conta := func(s *stato) []int {
		x := differenze(vista(ieri.S), vista(s.S), di)
		return []int{x.Nuovi, x.Cambi, x.Mancan, x.Uguali}
	}
	uguale(t, conta(oggi), []int{0, 0, 0, 2})
	uguale(t, conta(nulla), []int{0, 0, 1, 1})
	// Non letto, ma con lo stesso nome da due schede vicine: è uno solo.
	solo := map[string]string{}
	v := &vistaRete{Dispositivi: []*dispositivo{{Mac: a, Nome: "GW", Tipo: "Switches and routers"}, {Mac: b, Nome: "GW", Tipo: "Switches and routers"}, {Mac: mP, Nome: "GW", Tipo: "Switches and routers"}}}
	stessoNome(solo, v)
	uguale(t, []bool{solo[a] != "", solo[a] == solo[b], solo[mP] == ""}, []bool{true, true, true})
	x := condizioni(vista(ieri.S), vista(oggi.S))
	uguale(t, x[3].Nota, "Ports and links cannot be compared")
}

func TestDrawioBuono(t *testing.T) {
	for s, vuole := range map[string]bool{
		`<mxfile><diagram><mxCell value="&lt;b&gt;PC&lt;/b&gt;"/></diagram></mxfile>`:  true,
		`<mxfile><mxCell value="&lt;b&gt;&amp;lt;script&amp;gt;&lt;/b&gt;"/></mxfile>`: true, // un nome ostile, protetto
		`<mxfile><mxCell value="&lt;script&gt;x&lt;/script&gt;"/></mxfile>`:            false,
		`<mxfile><object label="&lt;img src=x onerror=alert(1)&gt;"/></mxfile>`:        false,
		`<html></html>`: false, `<mxfile>`: false, ``: false,
	} {
		if drawioBuono(s) != vuole {
			t.Error(s)
		}
	}
}
