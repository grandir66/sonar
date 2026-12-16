package main

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func bip(x string) []byte { b := netip.MustParseAddr(x).As4(); return b[:] }

func (f finto) indirizzo(ip string, porta int, masc string) {
	f[oIndirizz+"2."+ip], f[oIndirizz+"3."+ip] = berNumero(uint32(porta)), ber(0x40, bip(masc))
}

func (f finto) conosce(porta int, ip, mac string) {
	f["1.3.6.1.2.1.4.22.1.2."+strconv.Itoa(porta)+"."+ip] = ber(4, bm(mac))
}

func (f finto) mikrotik(n, nome, mac, ip string) {
	if ip != "" {
		f[oMikro+"2."+n] = ber(0x40, bip(ip))
	}
	f[oMikro+"3."+n], f[oMikro+"5."+n], f[oMikro+"6."+n] = ber(4, bm(mac)), ber(4, []byte("MikroTik")), ber(4, []byte(nome))
}

// R instrada due reti e conosce M2 solo per indirizzo fisico; M2 annuncia lo switch C; C annuncia di nuovo R. Dietro R c'è mN, mai sentito da qui.
func TestProsegueDaiVicini(t *testing.T) {
	const pc5 = "00:50:56:00:00:55"
	r, m2, c := switchFinto("R", s1, 3), switchFinto("M2", s2, 3), switchFinto("C", s3, 3)
	for i, f := range []finto{r, m2, c} {
		for p := 1; p <= 3; p++ {
			f[oIF+"6."+strconv.Itoa(100+p)] = ber(4, bm([]string{s1, s2, s3}[i]))
		}
	}
	r[oIFX+"1.102"] = ber(4, []byte("vlan5-uffici"))
	r.indirizzo("10.0.0.254", 101, "255.255.255.0")
	r.indirizzo("10.0.5.254", 102, "255.255.254.0")
	r.conosce(101, "10.0.0.2", mP)
	r.conosce(101, "10.0.0.20", s2)
	r.conosce(102, "10.0.4.9", mN)
	r.conosce(102, "10.0.5.8", pc5)
	r.mikrotik("1", "M2", s2, "")
	r.mikrotik("2", "pubblico", "00:aa:00:00:00:77", "8.8.8.8") // fuori dalle reti interne: non si tocca
	m2.indirizzo("10.0.0.20", 101, "255.255.255.0")
	m2.vicino(3, "C", s3, "ge1")
	m2.conosce(101, "10.0.0.30", s3)
	c.mikrotik("1", "R", s1, "10.0.5.254")
	c.mikrotik("2", "spento", "00:aa:00:00:00:66", "10.0.0.66")

	finti := map[string]string{"10.0.0.254": r.ascolta(t, "x"), "10.0.0.20": m2.ascolta(t, "x"), "10.0.0.30": c.ascolta(t, "x")}
	var chiesti []string
	leggi := func(ctx context.Context, ip, com string) (*switchLetto, error) {
		chiesti = append(chiesti, ip)
		d, ok := finti[ip]
		if !ok {
			return nil, errMuto
		}
		x, err := leggiSwitch(ctx, d, com)
		if x != nil {
			x.IP = ip
		}
		return x, err
	}
	niente := func(int, int, int) {}
	uguale(t, len(percorri(context.Background(), []string{"10.0.0.254"}, "x", false, nil, nil, leggi, niente).letti), 1)
	chiesti = nil
	e := percorri(context.Background(), []string{"10.0.0.254"}, "x", true, nil, nil, leggi, niente)
	uguale(t, chiesti, []string{"10.0.0.254", "10.0.0.20", "10.0.0.30", "10.0.0.66"})
	uguale(t, len(e.letti), 3)
	uguale(t, e.vicini, []string{"10.0.0.66"})

	s, _ := prova(t, arp(mP, "10.0.0.2", "10.0.0.254", 0))
	s.aggiungiSwitch(e.letti)
	v := vista(s.S)
	i := slices.IndexFunc(v.Reti, func(x *rete) bool { return x.Vlan == 5 })
	if i < 0 {
		t.Fatal("la rete dietro il router non c'è")
	}
	uguale(t, v.Reti[i].Cidr, "10.0.4.0/23")
	uguale(t, v.Reti[i].N, 3)
	uguale(t, v.Reti[i].Gateway[0].IP, "10.0.5.254")
	for _, d := range v.Dispositivi {
		if d.Mac == mN && (d.Vlan != 5 || !slices.Equal(d.IP, []string{"10.0.4.9"})) {
			t.Error(d.Vlan, d.IP)
		}
		if slices.Contains(d.IP, "10.0.5.254") && d.Nome != "R" {
			t.Error("il router non ha nome", d.Nome)
		}
	}
	uguale(t, len(v.Cavi), 1) // solo quello LLDP: l'annuncio MikroTik non prova un cavo
	if strings.Contains(strings.Join(chiesti, " "), "8.8.8.8") {
		t.Error("interrogato un indirizzo di Internet")
	}
	j, _ := s.json()
	if q, err := caricaStato(j); err != nil || len(vista(q.S).Reti) != len(v.Reti) {
		t.Error("riaperto non è uguale", err)
	}
}
