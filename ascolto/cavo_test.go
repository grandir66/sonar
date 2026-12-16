package main

import (
	"net/netip"
	"testing"
)

// Con una VPN accesa la strada verso la rete locale può passare dal tunnel, e non si trova quasi nessuno.
func TestDomandaERispostaARP(t *testing.T) {
	d := domandaARP(bm(mP), netip.MustParseAddr("10.0.0.2"), netip.MustParseAddr("10.0.0.9"))
	uguale(t, len(d), 60)
	if ip, _ := risposteARP(d); ip != "" {
		t.Error("una domanda non è una risposta", ip)
	}
	// la stessa trama vista dal motore è una richiesta ARP ben fatta
	s, _ := prova(t, d)
	uguale(t, vista(s.S).Dispositivi[0].IP, []string{"10.0.0.2"})
	r := append([]byte{}, d...)
	r[21] = 2
	ip, m := risposteARP(r)
	uguale(t, ip+" "+m, "10.0.0.2 "+mP)
	if ip, _ := risposteARP(r[:30]); ip != "" {
		t.Error("accettata una risposta tronca")
	}
}
