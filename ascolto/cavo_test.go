package main

import (
	"net/netip"
	"testing"
)

// Con una VPN accesa la strada verso la rete locale può passare dal tunnel, e non si trova quasi nessuno.
func TestDomandaERispostaARP(t *testing.T) {
	d := domandaARP(bm(mP), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.9"), 0)
	uguale(t, len(d), 60)
	if _, ip, _ := risposteARP(d); ip != "" {
		t.Error("una domanda non è una risposta", ip)
	}
	// la stessa trama vista dal motore è una richiesta ARP ben fatta
	s, _ := prova(t, d)
	uguale(t, vista(s.S).Dispositivi[0].IP, []string{"10.0.0.2"})
	r := append([]byte{}, d...)
	r[21] = 2
	_, ip, m := risposteARP(r)
	uguale(t, ip+" "+m, "10.0.0.2 "+mP)
	if _, ip, _ := risposteARP(r[:30]); ip != "" {
		t.Error("accettata una risposta tronca")
	}
}

// Col tag: 4 byte in più, si chiede a nome di nessuno, e la risposta dice da quale VLAN arriva.
func TestARPColTag(t *testing.T) {
	d := domandaARP(bm(mP), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.5.9"), 300)
	uguale(t, len(d), 64)
	uguale(t, d[12:18], []byte{0x81, 0, 1, 44, 8, 6})
	uguale(t, d[32:36], []byte{0, 0, 0, 0})
	s, _ := prova(t)
	s.mio, s.zitto = mP, 1
	s.pacchetto(d, 1, 64)
	uguale(t, len(vista(s.S).Dispositivi), 0)
	r := append([]byte{}, d...)
	r[25] = 2
	copy(r[32:], []byte{10, 0, 5, 9})
	vlan, ip, m := risposteARP(r)
	uguale(t, chiaveARP(vlan, ip)+" "+m, "300|10.0.5.9 "+mP)
	if _, _, err := controllaReti([]reteCerca{{Vlan: 5, Rete: "8.8.8.0/24"}}); err == nil {
		t.Error("accettata una rete di Internet")
	}
	if _, _, err := controllaReti([]reteCerca{{Vlan: 5, Rete: "10.0.0.0/20"}, {Vlan: 6, Rete: "10.1.0.0/24"}}); err == nil {
		t.Error("superato il tetto degli indirizzi")
	}
	s.trovatoIn(300, netip.MustParseAddr("10.0.5.9"), mQ)
	uguale(t, vista(s.S).Dispositivi[0].Vlan, 300)
}

// Alla conferma si propongono le VLAN della mappa, con la rete dedotta da chi ci abita; quelle sentite senza indirizzi restano da completare.
func TestVlanProposte(t *testing.T) {
	s := nuovaSessione(t.TempDir())
	s.porta = "x"
	s.stato.pacchetto(arp(mP, "10.0.5.2", "10.0.5.1", 5), 1, 46)
	s.stato.pacchetto(arp(mQ, "8.8.8.2", "8.8.8.1", 666), 1, 46)
	q := s.daCercare("x")
	if q.Nota == "" || len(q.Vlan) != 2 || q.Vlan[0].Vlan != 5 || q.Vlan[0].Rete != "10.0.5.0/24" || !q.Vlan[0].Sentita || q.Vlan[1].Rete != "" {
		t.Fatalf("%+v", q)
	}
	if len(s.daCercare("altra").Vlan) != 0 {
		t.Error("proposte le VLAN di un'altra porta")
	}
}
