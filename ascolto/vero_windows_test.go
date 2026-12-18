package main

import (
	"net/netip"
	"os"
	"testing"
	"time"
)

// TestWindowsVero gira solo su un Windows con Wireshark e Npcap: ascolta davvero, e chiede il gateway con ARP.
func TestWindowsVero(t *testing.T) {
	if os.Getenv("SONAR_VERO") == "" {
		t.Skip("serve SONAR_VERO e una rete")
	}
	l := porte()
	t.Logf("porte: %+v", l)
	p := l[0].ID
	gw := gatewayLocale(p)
	t.Log("gateway:", gw)
	s := nuovaSessione(t.TempDir())
	if err := s.avvia(p, 0, etichetta{Cliente: "prova"}, true, false); err != nil {
		t.Fatal(err)
	}
	io, _, err := reteDi(p)
	if err != nil {
		t.Fatal(err)
	}
	a, err := apriARP(p, io)
	if err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if err := a.chiedi(0, netip.MustParseAddr(gw[0])); err != nil {
			t.Fatal(err)
		}
		if err := a.chiedi(5, netip.MustParseAddr("10.0.5.1")); err != nil {
			t.Fatal("col tag:", err)
		}
		time.Sleep(time.Second)
	}
	if t.Log("risposte:", a.vicini()); len(a.vicini()) == 0 {
		t.Error("il gateway non ha risposto")
	}
	a.chiudi()
	time.Sleep(3 * time.Second)
	t.Log("pacchetti ascoltati:", s.stato.S.Pacchetti, "errore:", s.errore)
	inizio := time.Now()
	s.ferma()
	if time.Since(inizio) > 5*time.Second || s.vivo() {
		t.Error("l'ascolto non si ferma")
	}
	if s.stato.S.Pacchetti == 0 {
		t.Error("nessun pacchetto ascoltato")
	}
	if err := s.percorso(); err != nil {
		t.Log("percorso:", err) // le macchine di prova in rete spesso bloccano i ping
	}
	t.Log("percorso:", s.stato.S.Percorso)
}
