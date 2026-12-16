package main

// Uno switch finto che risponde via SNMP: la forma è quella delle MIB standard, nomi e indirizzi sono inventati.

import (
	"cmp"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

type finto map[string][]byte // OID → valore già in BER

func numeri(oid string) (l []int) {
	for _, x := range strings.Split(oid, ".") {
		n, _ := strconv.Atoi(x)
		l = append(l, n)
	}
	return
}

func (f finto) ascolta(t *testing.T, com string) string {
	c, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	var ord []string
	for k := range f {
		ord = append(ord, k)
	}
	slices.SortFunc(ord, func(a, b string) int { return slices.Compare(numeri(a), numeri(b)) })
	go func() {
		b := make([]byte, 9000)
		for {
			n, chi, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			if versioneSNMP(b[:n:n]) == 3 {
				c.WriteTo(ber(0x30, berNumero(3)), chi)
				continue
			}
			l := lettoreBER(b[:n])
			_, m := l.prossimo()
			q := lettoreBER(m)
			q.prossimo()
			_, detta := q.prossimo()
			tipo, p := q.prossimo()
			z := lettoreBER(p)
			_, id := z.prossimo()
			z.prossimo()
			_, quante := z.prossimo()
			_, vv := z.prossimo()
			w := lettoreBER(vv)
			_, u := w.prossimo()
			w = lettoreBER(u)
			_, o := w.prossimo()
			oid := testoOID(o)
			if string(detta) != com {
				continue
			}
			var out []byte
			if tipo == 0xa0 {
				out = ber(0x30, berOID(oid), []byte(cmp.Or(string(f[oid]), "\x80\x00")))
			} else {
				i, _ := slices.BinarySearchFunc(ord, oid, func(a, b string) int { return slices.Compare(numeri(a), numeri(b)) })
				for i < len(ord) && ord[i] == oid {
					i++
				}
				for _, k := range ord[i:min(len(ord), i+int(voce{b: quante}.numero()))] {
					out = append(out, ber(0x30, berOID(k), f[k])...)
				}
				if len(out) == 0 {
					out = ber(0x30, berOID(oid), []byte{0x82, 0})
				}
			}
			c.WriteTo(ber(0x30, berNumero(1), ber(4, detta), ber(0xa2, ber(2, id), berNumero(0), berNumero(0), ber(0x30, out))), chi)
		}
	}()
	return c.LocalAddr().String()
}

func macOID(m string) string {
	var l []string
	for _, b := range bm(m) {
		l = append(l, strconv.Itoa(int(b)))
	}
	return strings.Join(l, ".")
}

// porte 1..n con ifIndex 101.. : il numero del ponte e quello dell'interfaccia sono diversi apposta
func switchFinto(nome, mac string, n int) finto {
	s, i := func(x string) []byte { return ber(4, []byte(x)) }, func(x int) []byte { return berNumero(uint32(x)) }
	f := finto{"1.3.6.1.2.1.1.1.0": s("Switch di prova"), "1.3.6.1.2.1.1.5.0": s(nome), oPon + "1.1.0": ber(4, bm(mac))}
	for p := 1; p <= n; p++ {
		k := strconv.Itoa(100 + p)
		f[oIF+"2."+k], f[oIFX+"1."+k] = s("GigabitEthernet "+strconv.Itoa(p)), s("ge"+strconv.Itoa(p))
		f[oIF+"8."+k], f[oIFX+"15."+k] = i(1), i(1000)
		f[oIFX+"7."+k] = ber(0x46, []byte{1, 0, 0})
		f[oPon+"1.4.1.2."+strconv.Itoa(p)] = i(100 + p)
		f[oPon+"7.1.4.5.1.1."+strconv.Itoa(p)] = i(10)
		f[oLLDP+"3.7.1.3."+strconv.Itoa(p)] = s("ge" + strconv.Itoa(p))
	}
	return f
}

func (f finto) vede(mac string, vlan, porta int) {
	f[fmt.Sprintf("%s7.1.2.2.1.2.%d.%s", oPon, vlan, macOID(mac))] = berNumero(uint32(porta))
}

func (f finto) vicino(porta int, nome, mac, loro string) {
	k := fmt.Sprintf("0.%d.1", porta)
	f[oLLDP+"4.1.1.4."+k], f[oLLDP+"4.1.1.5."+k] = berNumero(4), ber(4, bm(mac))
	f[oLLDP+"4.1.1.6."+k], f[oLLDP+"4.1.1.7."+k] = berNumero(5), ber(4, []byte(loro))
	f[oLLDP+"4.1.1.9."+k], f[oLLDP+"4.1.1.12."+k] = ber(4, []byte(nome)), ber(4, []byte{0x28, 0})
}

const (
	s1, s2, s3 = "00:aa:00:00:00:01", "00:aa:00:00:00:02", "00:aa:00:00:00:03"
	mN         = "00:50:56:00:00:99"
)

func TestOIDAndataERitorno(t *testing.T) {
	for _, o := range []string{"1.0.8802.1.1.2.1.4", "1.3.6.1.2.1.17.7.1.2.2.1.2.4094.0.80.255", "1.3.6.1.4.1.4294967295"} {
		l := lettoreBER(berOID(o))
		_, b := l.prossimo()
		uguale(t, testoOID(b), o)
	}
}

func leggiFinto(t *testing.T, f finto, ip string) *switchLetto {
	t.Helper()
	x, err := leggiSwitch(context.Background(), f.ascolta(t, "prova"), "prova")
	if err != nil {
		t.Fatal(err)
	}
	x.IP = ip
	return x
}

// Catena A(ge8)–(ge1)B(ge2)–(ge1)C. A e B si annunciano; fra B e C non c'è LLDP e il cavo si deduce dalle tabelle.
func TestCaviEPorte(t *testing.T) {
	a, b, c := switchFinto("SW-A", s1, 30), switchFinto("SW-B", s2, 8), switchFinto("SW-C", s3, 8)
	a.vicino(8, "SW-B", s2, "ge1")
	b.vicino(1, "SW-A", s1, "ge8")
	a.vede(s2, 10, 8)
	a.vede(s3, 10, 8)
	b.vede(s1, 10, 1)
	b.vede(s3, 10, 2)
	c.vede(s1, 10, 1)
	c.vede(s2, 10, 1)
	// mP su A porta 3; mQ su C porta 5; mN mai sentito da qui, su B porta 4 in VLAN 20
	for _, x := range []struct {
		f finto
		m string
		v int
		p int
	}{{a, mP, 10, 3}, {b, mP, 10, 1}, {c, mP, 10, 1}, {a, mQ, 10, 8}, {b, mQ, 10, 2}, {c, mQ, 10, 5}, {a, mN, 20, 8}, {b, mN, 20, 4}} {
		x.f.vede(x.m, x.v, x.p)
	}
	b[oIF+"14.104"] = berNumero(50000)
	a["1.3.6.1.2.1.4.22.1.2.1.10.20.0.9"] = ber(4, bm(mN))

	s, _ := prova(t, arp(mP, "10.0.0.2", "10.0.0.1", 0), arp(mQ, "10.0.0.3", "10.0.0.1", 0))
	s.aggiungiSwitch([]*switchLetto{leggiFinto(t, a, "10.0.0.11"), leggiFinto(t, b, "10.0.0.12"), leggiFinto(t, c, "10.0.0.13")})
	v := vista(s.S)
	var cavi []string
	for _, q := range v.Cavi {
		cavi = append(cavi, fmt.Sprintf("%s %s - %s %s (%s)", v.Switch[q.A].Nome, q.PortaA, q.NomeB, q.PortaB, q.Da))
	}
	uguale(t, strings.Join(cavi, "; "), "SW-A ge8 - SW-B ge1 (LLDP); SW-B ge2 - SW-C ge1 (deduced from switch tables)")
	dove := map[string]string{}
	for _, d := range v.Dispositivi {
		if d.Attacco != nil {
			dove[d.Mac] = fmt.Sprint(d.dove(0), " ", d.dove(1), " ", d.Vlan, " ", d.IP)
		}
	}
	uguale(t, dove, map[string]string{mP: "SW-A ge3 0 [10.0.0.2]", mQ: "SW-C ge5 0 [10.0.0.3]", mN: "SW-B ge4 20 [10.20.0.9]"})
	if !slices.ContainsFunc(v.Avvisi, func(x avviso) bool { return strings.HasPrefix(x.Testo, "SW-B, port ge4: 50000 errors") }) {
		t.Error(v.Avvisi)
	}
	// salvato e riaperto dà la stessa cosa, e la comunità non c'è
	j, _ := s.json()
	q, err := caricaStato(j)
	if err != nil {
		t.Fatal(err)
	}
	uguale(t, len(vista(q.S).Cavi), 2)
	if strings.Contains(report(v, "", nil), "SW-C") == false {
		t.Error("switch assenti dal report")
	}
}

func TestSwitchConTabellaSemplice(t *testing.T) {
	f := switchFinto("SW", s1, 4)
	f[oPon+"4.3.1.2."+macOID(mP)] = berNumero(2)
	x := leggiFinto(t, f, "10.0.0.11")
	uguale(t, x.Visti, []vistoSwitch{{mP, 0, 102}})
}

func TestComunitaSbagliata(t *testing.T) {
	dove := switchFinto("SW", s1, 2).ascolta(t, "giusta")
	s := nuovaSessione(t.TempDir())
	s.porta = "x"
	s.stato.pacchetto(arp(mP, "10.0.0.2", "10.0.0.1", 0), 1, 42)
	if s.leggiGliSwitch([]string{"8.8.8.8"}, "x", false, false) == nil {
		t.Error("accettato un indirizzo di Internet")
	}
	if err := s.leggiGliSwitch([]string{dove}, "segretissima", false, false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.att.chiusa:
	case <-time.After(15 * time.Second):
		t.Fatal("non finisce")
	}
	if !strings.HasPrefix(s.att.Errore, "SNMP is on but 1 of 1 did not answer this community") {
		t.Error(s.att.Errore)
	}
	b, _ := os.ReadFile(filepath.Join(s.dir, fileSessione))
	if len(b) == 0 || strings.Contains(string(b), "segretissima") {
		t.Error("file assente, o con dentro la comunità")
	}
}

func TestSNMPStortoNonFerma(t *testing.T) {
	b := ber(0x30, berNumero(1), ber(4, []byte("x")), ber(0xa2, berNumero(7), berNumero(0), berNumero(0), ber(0x30, ber(0x30, berOID("1.3.6.1"), ber(4, []byte("abc"))))))
	if r, err := leggiRisposta(b, 7); err != nil || len(r.voci) != 1 {
		t.Fatal(r, err)
	}
	for n := range b {
		if _, err := leggiRisposta(b[:n:n], 7); err == nil {
			t.Error("accettata una risposta tronca", n)
		}
	}
}

// --- riconoscimento ---

func TestMDNSDiceNomeEModello(t *testing.T) {
	nome := func(n string) (b []byte) {
		for _, p := range strings.Split(n, ".") {
			b = append(append(b, byte(len(p))), p...)
		}
		return append(b, 0)
	}
	rr := func(n string, ty int, d []byte) []byte { return cat(nome(n), d16(ty, 1, 0, 60, len(d)), d) }
	testo := "ty=HP LaserJet M404"
	d := cat(d16(0, 0x8400, 0, 4, 0, 0), rr("_services._dns-sd._udp.local", 12, nome("_ipp._tcp.local")), rr("_services._dns-sd._udp.local", 12, nome("male.example.com")),
		rr("stampante.local", 1, bi("10.0.0.2")), rr("x._ipp._tcp.local", 16, cat([]byte{byte(len(testo))}, []byte(testo))))
	var x scoperta
	var tipi []string
	leggiMDNS(d, &x, &tipi)
	uguale(t, tipi, []string{"_ipp._tcp.local"})
	uguale(t, []any{x.nomi, x.modelli}, []any{[]string{"stampante.local"}, []string{"HP LaserJet M404"}})

	s, _ := prova(t, arp(mP, "10.0.0.2", "10.0.0.1", 0))
	s.riconosciuto("0|"+mP, &x)
	z := vista(s.S).Dispositivi[0]
	uguale(t, z.Nome+" "+z.Tipo, "stampante.local Printers")
}

func TestNetbiosNomeDelComputer(t *testing.T) {
	voce := func(n string, suf, fl byte) []byte { return cat([]byte(fmt.Sprintf("%-15s", n)), []byte{suf, fl, 0}) }
	d := cat(make([]byte, 12), []byte{32}, make([]byte, 33), d16(0x21, 1, 0, 0, 55), []byte{3}, voce("DITTA", 0, 0x84), voce("PC-UFFICIO", 0, 4), voce("PC-UFFICIO", 0x20, 4))
	for i := 13; i < 45; i++ {
		d[i] = 'A'
	}
	var x scoperta
	leggiNetbios(d, &x)
	uguale(t, x.nomi, []string{"PC-UFFICIO"})
}

// --- confronto ---

func TestConfronto(t *testing.T) {
	base := t.TempDir()
	salva := func(nome string, pp ...[]byte) {
		s, _ := prova(t, pp...)
		j, _ := s.json()
		os.MkdirAll(filepath.Join(base, nome), 0o700)
		os.WriteFile(filepath.Join(base, nome, "ascolto.json"), j, 0o600)
	}
	salva("ieri", arp(mP, "10.0.0.2", "10.0.0.1", 0), arp(mQ, "10.0.0.3", "10.0.0.1", 0), arp(mR, "10.0.0.1", "10.0.0.3", 0))
	salva("altrove", arp(s1, "10.7.0.2", "10.7.0.1", 0))
	s := nuovaSessione(base)
	s.stato, _ = prova(t, arp(mP, "10.0.0.20", "10.0.0.1", 0), arp(mN, "10.0.0.4", "10.0.0.1", 0), arp(mR, "10.0.0.1", "10.0.0.4", 0))
	c, err := s.confronta("ieri")
	if err != nil {
		t.Fatal(err)
	}
	uguale(t, []int{c.Nuovi, c.Cambi, c.Mancan, c.Uguali}, []int{1, 1, 1, 1})
	uguale(t, c.Righe[1].Prima+" → "+c.Righe[1].Ora, "address: 10.0.0.2 → address: 10.0.0.20")
	for _, x := range []string{"altrove", "../" + filepath.Base(base) + "/ieri", "manca"} {
		if _, err := s.confronta(x); err == nil {
			t.Error("accettato", x)
		}
	}
}

// Un router ha un indirizzo in ogni rete: letto da due, resta uno.
func TestStessoRouterDaPiuIndirizzi(t *testing.T) {
	f := switchFinto("R", s1, 2)
	f[oIF+"6.101"] = ber(4, bm(s1))
	l := senzaDoppi([]*switchLetto{leggiFinto(t, f, "10.0.1.254"), leggiFinto(t, f, "10.0.0.254"), leggiFinto(t, switchFinto("S", s2, 2), "10.0.0.3")})
	uguale(t, len(l), 2)
	uguale(t, l[0].IP+" "+strings.Join(l[0].Altri, ","), "10.0.0.254 10.0.1.254")
}

// I MikroTik scartano senza dirlo i numeri con zeri in più davanti: la community sembrava sbagliata e non lo era.
func TestNumeriSenzaZeriInPiu(t *testing.T) {
	for n, atteso := range map[uint32]string{0: "020100", 1: "020101", 127: "02017f", 128: "02020080", 256: "02020100", 1 << 31: "02050080000000"} {
		uguale(t, hex.EncodeToString(berNumero(n)), atteso)
	}
}
