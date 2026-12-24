package main

// Difetti trovati rileggendo tutto il codice il 25/12/2026.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// Oltre il massimo di switch per volta restavano vicini da leggere e il giro non finiva più.
func TestTroppiViciniSiFerma(t *testing.T) {
	leggi := func(_ context.Context, ip, _ string) (*switchLetto, error) {
		var a, b int
		fmt.Sscanf(ip, "10.0.%d.%d", &a, &b)
		x := &switchLetto{IP: ip, Mac: fmt.Sprintf("00:0c:29:01:%02x:%02x", a, b)}
		for i := 1; a == 0 && i <= 230; i++ {
			x.Vicini = append(x.Vicini, vicinoSwitch{Porta: i, IP: fmt.Sprintf("10.0.1.%d", i), Mac: fmt.Sprintf("00:0c:29:01:01:%02x", i), Ponte: true, Da: "LLDP"})
		}
		return x, nil
	}
	ctx, basta := context.WithTimeout(context.Background(), 5*time.Second)
	defer basta()
	e := percorri(ctx, []string{"10.0.0.1"}, "x", true, nil, nil, leggi, func(int, int, int) {})
	if ctx.Err() != nil {
		t.Fatal("non si è fermato da solo")
	}
	uguale(t, len(e.letti), switchMax)
	uguale(t, e.oltre, 31)
}

// Un errore imprevisto dentro una scansione chiudeva tutto Sonar.
func TestScansioneCheCade(t *testing.T) {
	s := nuovaSessione(t.TempDir())
	s.stato = nuovoStato("x")
	s.Lock()
	s.comincia(controllo{Cosa: "prova"}, func(context.Context, *attivita, *stato) error {
		var g squadra
		g.Go(func() { intero("non un numero") })
		g.Wait()
		return nil
	})
	a := s.att
	s.Unlock()
	select {
	case <-a.chiusa:
	case <-time.After(5 * time.Second):
		t.Fatal("la scansione non si è chiusa")
	}
	if a.Errore == "" || a.Esito != "failed" {
		t.Errorf("esito %q, errore %q", a.Esito, a.Errore)
	}
	x, err := senzaCadere(func(context.Context, string, string) (*switchLetto, error) { panic("storto") })(context.Background(), "", "")
	if x != nil || err == nil {
		t.Error("uno switch storto deve valere come muto")
	}
}

// La password della versione 3 è l'ultimo pezzo: uno spazio in fondo è suo.
func TestSpazioInFondo(t *testing.T) {
	uguale(t, pulisciCom(" public \n"), "public")
	v3 := segnoV3 + "u\x01cifra\x01sha1\x01prima-password\x01aes\x01seconda "
	uguale(t, pulisciCom(v3), v3)
}

// Se si è chiesta la firma, una risposta senza firma può averla mandata chiunque.
func TestRispostaNonFirmata(t *testing.T) {
	motore := []byte{0x80, 0, 0x1f, 0x88, 1, 2, 3, 4}
	pdu := ber(0xa2, berNumero(42), berNumero(0), berNumero(0), ber(0x30, ber(0x30, berOID("1.3.6.1.2.1.1.1.0"), ber(4, []byte("falso")))))
	nudo := &usm{utente: "u"}
	nudo.conosce(motore, 7, 1000)
	firma := &usm{utente: "u", liv: 1, am: "sha1", pa: "password-firma"}
	firma.conosce(motore, 7, 1000)
	cifra := &usm{utente: "u", liv: 2, am: "sha1", pa: "password-firma", pm: "aes", pp: "password-cifra"}
	cifra.conosce(motore, 7, 1000)
	if _, _, err := nudo.leggi(nudo.messaggio(42, pdu), 42); err != nil {
		t.Errorf("senza password: %v", err)
	}
	if _, _, err := firma.leggi(firma.messaggio(42, pdu), 42); err != nil {
		t.Errorf("firmata: %v", err)
	}
	if _, _, err := firma.leggi(nudo.messaggio(42, pdu), 42); err == nil {
		t.Error("accettata una risposta senza firma")
	}
	if _, _, err := cifra.leggi(firma.messaggio(42, pdu), 42); err == nil {
		t.Error("accettata una risposta in chiaro")
	}
}

// A mappa piena ogni pacchetto di un apparato non tenuto diventava un «New device».
func TestMappaPiena(t *testing.T) {
	s := nuovoStato("x")
	for i := range massimo {
		s.rec(0, testoMac([]byte{0, 0x50, 0x56, byte(i >> 16), byte(i >> 8), byte(i)}))
	}
	n := len(s.S.Eventi)
	s.S.Vlan.metti("0", 1)
	for range 3 {
		s.arrivo(0, "00:50:57:00:00:01")
	}
	uguale(t, len(s.S.Eventi), n)
	if v := vista(s.S); len(v.Avvisi) == 0 || !strings.HasPrefix(v.Avvisi[0].Testo, "The map is full") {
		t.Error("manca l'avviso")
	}
}

// La pagina riceve la vista mentre una scansione aggiorna gli switch: con -race si vede se condividono qualcosa.
func TestVistaStaccata(t *testing.T) {
	s := nuovoStato("x")
	s.pacchetto(arp("00:50:56:00:00:09", "10.0.7.9", "10.0.7.1", 0), 1.7e9, 60)
	sw := func() *switchLetto {
		return &switchLetto{IP: "10.0.0.1", Mac: "00:0c:29:00:00:01", Porte: []portaSwitch{{I: 1, Nome: "1"}, {I: 2, Nome: "2"}},
			Visti: []vistoSwitch{{"00:50:56:00:00:09", 7, 1}}, Reti: []reteSwitch{{IP: "10.0.7.1", Bit: 24, Porta: 1, Vlan: vlanIgnota}}}
	}
	s.aggiungiSwitch([]*switchLetto{sw()})
	var g sync.WaitGroup
	g.Go(func() {
		for i := range 200 {
			s.aggiungiSwitch([]*switchLetto{{IP: "10.0.0.2", Mac: "00:0c:29:00:00:02", Porte: []portaSwitch{{I: 1, Nome: "1"}}}})
			s.Lock()
			s.S.Switch.m[s.S.Switch.chiavi[0]].Reti[0].Vlan = i
			s.Unlock()
		}
	})
	for range 200 {
		s.Lock()
		v := vista(s.S)
		s.Unlock()
		if _, err := json.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	g.Wait()
}
