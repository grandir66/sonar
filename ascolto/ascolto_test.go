package main

// Pacchetti costruiti a mano, con la forma vera. Indirizzi e nomi sono inventati.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	mR = "00:1c:7f:00:00:01"
	mP = "00:50:56:00:00:02"
	mQ = "3c:52:82:00:00:03"
	tu = "ff:ff:ff:ff:ff:ff"
)

func bm(x string) []byte { b, _ := hex.DecodeString(strings.ReplaceAll(x, ":", "")); return b }
func bi(x string) []byte { b := netip.MustParseAddr(x).As4(); return b[:] }
func d16(n ...int) (b []byte) {
	for _, x := range n {
		b = binary.BigEndian.AppendUint16(b, uint16(x))
	}
	return
}
func cat(x ...[]byte) []byte { return slices.Concat(x...) }

func eth(src, dst string, tipo, vlan int, d []byte) []byte {
	tag := []byte{}
	if vlan > 0 {
		tag = d16(0x8100, vlan)
	}
	return cat(bm(dst), bm(src), tag, d16(tipo), d)
}
func arp(src, chi, cerca string, vlan int) []byte {
	return eth(src, tu, 0x806, vlan, cat(d16(1, 0x800), []byte{6, 4, 0, 1}, bm(src), bi(chi), make([]byte, 6), bi(cerca)))
}
func ipv4(src, dst, a, b string, proto byte, d []byte) []byte {
	return eth(src, dst, 0x800, 0, cat([]byte{0x45, 0}, d16(20+len(d), 0, 0), []byte{64, proto, 0, 0}, bi(a), bi(b), d))
}
func udp(sp, dp int, d []byte) []byte { return cat(d16(sp, dp, 8+len(d), 0), d) }
func tcp(sp, dp int, fl byte, d string) []byte {
	return cat(d16(sp, dp), make([]byte, 8), []byte{0x50, fl}, make([]byte, 6), []byte(d))
}
func tlv(t int, d string) []byte { return cat(d16(t<<9|len(d)), []byte(d)) }

func prova(t *testing.T, pp ...[]byte) (*stato, *vistaRete) {
	t.Helper()
	s := nuovoStato("")
	for i, p := range pp {
		s.pacchetto(slices.Clip(p), float64(1000+i), len(p))
	}
	if s.S.Illeggibili != 0 {
		t.Fatalf("%d pacchetti illeggibili", s.S.Illeggibili)
	}
	return s, vista(s.S)
}

func uguale(t *testing.T, avuto, atteso any) {
	t.Helper()
	if a, b := fmt.Sprint(avuto), fmt.Sprint(atteso); a != b {
		t.Errorf("avuto %s, atteso %s", a, b)
	}
}

func TestVlanEArp(t *testing.T) {
	_, v := prova(t, arp(mP, "10.0.0.2", "10.0.0.1", 0), arp(mQ, "10.9.0.3", "10.9.0.1", 59))
	uguale(t, v.Vlan, []conta{{0, 1}, {59, 1}})
	uguale(t, []string{v.Reti[0].Cidr, v.Reti[1].Cidr}, []string{"10.0.0.0/24", "10.9.0.0/24"})
}

func TestDhcpDaGatewayEMaschera(t *testing.T) {
	o := cat(make([]byte, 236), []byte("\x63\x82\x53\x63\x35\x01\x05\x01\x04"), bi("255.255.254.0"), []byte{3, 4}, bi("10.0.1.254"), []byte{6, 4}, bi("10.0.0.5"), []byte{255})
	_, v := prova(t, ipv4(mP, tu, "10.0.0.5", "255.255.255.255", 17, udp(67, 68, o)), arp(mR, "10.0.1.254", "10.0.0.9", 0), arp(mQ, "10.0.0.7", "10.0.1.254", 0))
	uguale(t, len(v.Reti), 1)
	uguale(t, v.Reti[0].Cidr, "10.0.0.0/23")
	uguale(t, v.Reti[0].N, 3)
	uguale(t, v.Router[0].Mac, mR)
}

func TestLldpDiceLaPorta(t *testing.T) {
	d := cat(tlv(1, "\x04"+string(bm(mR))), tlv(2, "\x0550"), tlv(5, "SW-CED"), tlv(6, "XGS3700"), []byte{0, 0})
	_, v := prova(t, eth(mR, "01:80:c2:00:00:0e", 0x88cc, 0, d))
	uguale(t, v.Vicini[0].di("nome")+" "+v.Vicini[0].di("porta"), "SW-CED 50")
}

func TestVrrpIndirizzoVirtuale(t *testing.T) {
	_, v := prova(t, ipv4(mR, "01:00:5e:00:00:12", "10.0.0.2", "224.0.0.18", 112, cat([]byte("\x21\x01\x64\x01\x00\x01\x00\x00"), bi("10.0.0.1"))))
	uguale(t, v.Reti[0].Gateway[0].IP, "10.0.0.1")
}

func TestIPDoppio(t *testing.T) {
	_, v := prova(t, arp(mP, "10.0.0.8", "10.0.0.1", 0), arp(mQ, "10.0.0.8", "10.0.0.1", 0), arp(mP, "10.0.0.8", "10.0.0.1", 0))
	if !slices.ContainsFunc(v.Avvisi, func(a avviso) bool { return a.Grave && strings.HasPrefix(a.Testo, "10.0.0.8 used by 2") }) {
		t.Error(v.Avvisi)
	}
}

// Il buffer di lettura è più lungo del pacchetto: leggere oltre la fine deve fallire, non prendere i byte di prima.
func TestPacchettiRottiNonFermano(t *testing.T) {
	for _, p := range [][]byte{
		ipv4(mP, "01:00:5e:00:00:fb", "10.0.0.5", "224.0.0.251", 17, udp(5353, 5353, []byte("\x00\x00\x84\x00\x00\x00\x00\x09\x00\x00\x00\x00\xc0\x0c"))),
		ipv4(mP, mQ, "10.0.0.5", "10.0.0.9", 6, tcp(50000, 23, 2, "abc")),
	} {
		s := nuovoStato("")
		for n := 14; n <= len(p); n++ {
			s.pacchetto(p[:n:n], 1, n)
		}
		vista(s.S)
		if s.S.Illeggibili == 0 {
			t.Error("i pacchetti tronchi non si contano")
		}
	}
}

func TestNomeOstileInnocuo(t *testing.T) {
	s, _ := prova(t, arp(mP, "10.0.0.2", "10.0.0.1", 0))
	r := s.S.Mac.di("0|" + mP)
	r.Info.metti("nome", []string{"<script>x</script>"})
	v := vista(s.S)
	if strings.Contains(report(v, "", nil), "<script>") {
		t.Error("nome non protetto nel report")
	}
	v.Dispositivi[0].Nome = "=1+1"
	if !strings.Contains(string(csvInventario(v)), "'=1+1") {
		t.Error("formula nel CSV")
	}
}

func TestFlussoPcapESalvataggio(t *testing.T) {
	p := arp(mP, "10.0.0.2", "10.0.0.1", 0)
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, []uint32{0xa1b2c3d4, 0x00040002, 0, 0, 1514, 1, 5, 0, uint32(len(p)), uint32(len(p))})
	b.Write(p)
	s := nuovoStato("")
	n, err := leggiPcap(&b, s, func() bool { return true })
	if n != 1 || err != nil {
		t.Fatal(n, err)
	}
	j, _ := s.json()
	q, err := caricaStato(j)
	if err != nil {
		t.Fatal(err)
	}
	uguale(t, q.S.Mac.n(), 1)
}

func TestFileVecchioEFileSbagliato(t *testing.T) {
	s, err := caricaStato([]byte(`{"mac":{"0|` + mP + `":{"primo":5,"n":2,"ip":{},"info":{},"proto":{}}},"cercati":{"0|10.0.0.9":2500}}`))
	if err != nil {
		t.Fatal(err)
	}
	uguale(t, vista(s.S).Avvisi[0].Testo, "10.0.0.9 requested 2500 times, never heard")
	for _, x := range []string{`{}`, `{"mac":3}`, `{"mac":null}`, `{"mac":{"0|x":null}}`} {
		if _, err := caricaStato([]byte(x)); err == nil {
			t.Error("accettato", x)
		}
	}
	if nuovaSessione(t.TempDir()).apri([]byte(`{"mac":{"rotto":{}}}`), "x") == nil {
		t.Error("accettato un apparato senza indirizzo")
	}
}

func TestClientEServer(t *testing.T) {
	_, v := prova(t, ipv4(mP, mQ, "10.0.0.5", "10.0.0.9", 6, tcp(50000, 445, 2, "")), ipv4(mQ, mP, "10.0.0.9", "10.0.0.5", 6, tcp(445, 50000, 0x12, "")))
	uguale(t, len(v.Servizi), 1)
	z := v.Servizi[0]
	uguale(t, []any{z.Nome, z.Server, z.Clienti}, []any{"SMB", "0|" + mQ, 1})
	uguale(t, len(v.Legami), 1)
}

func TestPortaInsolitaDalContenuto(t *testing.T) {
	_, v := prova(t, ipv4(mP, mQ, "10.0.0.5", "10.0.0.9", 6, tcp(50000, 2200, 0x18, "SSH-2.0-prova")))
	uguale(t, v.Servizi[0].Nome, "SSH")
}

func TestInternetUnaVoceSola(t *testing.T) {
	var pp [][]byte
	for i := range 5 {
		pp = append(pp, ipv4(mP, mR, "10.0.0.5", fmt.Sprintf("8.8.8.%d", i), 6, tcp(50000, 443, 2, "")))
	}
	_, v := prova(t, pp...)
	uguale(t, len(v.Legami), 1)
	uguale(t, v.Legami[0].B, "Internet")
	if j, _ := json.Marshal(v); strings.Contains(string(j), "8.8.8") {
		t.Error("indirizzo Internet nella vista")
	}
}

func TestRouterNonPrendeGliIndirizziAltrui(t *testing.T) {
	var pp [][]byte
	for i := 2; i < 6; i++ {
		pp = append(pp, ipv4(mR, mQ, fmt.Sprintf("10.5.0.%d", i), "10.0.0.9", 17, udp(50000, 53, make([]byte, 12))))
	}
	_, v := prova(t, pp...)
	n := 0
	for _, d := range v.Dispositivi {
		if d.Mac == mR {
			uguale(t, len(d.IP), 0)
		}
		if d.Prod == "MAC not seen" {
			n++
		}
	}
	uguale(t, n, 5)
}

func TestPortaNotaAltaNonSiPerde(t *testing.T) {
	_, v := prova(t, ipv4(mP, mQ, "10.0.0.5", "10.0.0.9", 17, udp(50000, 47808, make([]byte, 12))))
	uguale(t, v.Servizi[0].Nome+" "+v.Servizi[0].Server, "BACnet 0|ip 10.0.0.9")
}

func TestTelnetAvvisa(t *testing.T) {
	_, v := prova(t, ipv4(mP, mQ, "10.0.0.5", "10.0.0.9", 6, tcp(50000, 23, 2, "")))
	uguale(t, v.Avvisi[0].Testo, "Unencrypted Telnet to 10.0.0.9, from 1 device")
}

func TestPaginaSoloColGettone(t *testing.T) {
	g := gestore(nuovaSessione(t.TempDir()), "segno")
	for _, x := range []struct {
		host, g string
		cod     int
	}{{"127.0.0.1:80", "segno", 200}, {"127.0.0.1:80", "altro", 403}, {"127.0.0.1:80", "", 403}, {"sito.example:80", "segno", 403}} {
		r := httptest.NewRequest(http.MethodGet, "/?g="+x.g, nil)
		r.Host = x.host
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		uguale(t, w.Code, x.cod)
	}
}

// Su Mac la password la chiede osascript: qui lo sostituisce uno script, che scrive nel canale o rinuncia.
func conPasswordFinta(t *testing.T, corpo string) (*sessione, *cattura) {
	if !suMac {
		t.Skip("solo Mac")
	}
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "osascript"), []byte("#!/bin/bash\nF=$(echo \"$2\" | sed \"s/.*-w '\\([^']*\\)'.*/\\1/\")\n"+corpo), 0o755)
	t.Setenv("PATH", d+":"+os.Getenv("PATH"))
	c, err := avviaCattura("en0", filtro, "1514", false)
	if err != nil {
		t.Fatal(err)
	}
	s := nuovaSessione(t.TempDir())
	s.cat = c
	go s.ascolta(c, s.stato)
	return s, c
}

func aspetta(t *testing.T, c *cattura) {
	t.Helper()
	select {
	case <-c.finita:
	case <-time.After(6 * time.Second):
		t.Fatal("l'ascolto non si chiude")
	}
	if _, err := os.Stat(c.canale); err == nil {
		t.Error("canale rimasto")
	}
}

func TestPasswordDataPoiFerma(t *testing.T) {
	// intestazione, un pacchetto, e dopo due secondi un altro: come tcpdump, esce scrivendo in un canale chiuso
	p := `\x05\0\0\0\0\0\0\0\x0e\0\0\0\x0e\0\0\0\xff\xff\xff\xff\xff\xff\x02\0\0\0\0\x01\x88\x99`
	s, c := conPasswordFinta(t, `exec 3>"$F"; printf '\xd4\xc3\xb2\xa1\x02\0\x04\0\0\0\0\0\0\0\0\0\0\0\x04\0\x01\0\0\0' >&3; printf '`+p+`' >&3; sleep 2; printf '`+p+`' >&3; sleep 1; printf '`+p+`' >&3`)
	time.Sleep(time.Second)
	s.ferma()
	aspetta(t, c)
	if n := s.stato.S.Pacchetti; n < 1 || n > 2 || s.errore != "" {
		t.Error(n, s.errore)
	}
}

func TestPasswordRifiutata(t *testing.T) {
	s, c := conPasswordFinta(t, "sleep 1; echo 'execution error: (-128)' >&2; exit 1")
	aspetta(t, c)
	uguale(t, s.errore, "Password not entered: listening did not start.")
}

func TestFermaPrimaDellaPassword(t *testing.T) {
	s, c := conPasswordFinta(t, "sleep 2; exit 1")
	time.Sleep(300 * time.Millisecond)
	s.ferma()
	aspetta(t, c)
	uguale(t, s.errore, "")
}

func TestArpDelMacSoloChiHaRisposto(t *testing.T) {
	m := leggiARPMac("Neighbor  Linklayer Address Expire(O) Expire(I) Netif\n10.0.0.9 (incomplete) (none) (none) en0\n10.0.0.2 0:50:56:0:0:2 1m18s 1m18s en0 1\n10.0.0.3 3c:52:82:0:0:3 expired expired en0 1\n10.0.0.4 aa:7a:1:1:1:1 (none) (none) en0\n")
	uguale(t, m, map[string]string{"10.0.0.2": mP})
}

func TestTrovatoCercando(t *testing.T) {
	s := nuovoStato("")
	s.trovato(netip.MustParseAddr("10.0.0.2"), mP)
	s.trovato(netip.MustParseAddr("10.0.0.255"), tu)
	v := vista(s.S)
	uguale(t, len(v.Dispositivi), 1)
	uguale(t, v.Dispositivi[0].comeTrovato(), "searching")
	s.mio, s.zitto = mQ, 1
	s.pacchetto(arp(mQ, "10.0.0.3", "10.0.0.77", 0), 1, 42)
	if j, _ := s.json(); strings.Contains(string(j), "10.0.0.77") {
		t.Error("le domande della ricerca contano come collegamenti")
	}
}

func TestNmapLettoERipulito(t *testing.T) {
	l := []bersaglio{{"0|10.0.0.2", "10.0.0.2"}, {"0|10.0.0.3", "10.0.0.3"}}
	x := `<nmaprun><host><address addr="10.0.0.2" addrtype="ipv4"/><ports><port protocol="tcp" portid="23"><state state="open"/><service name="telnet" product="Prova" version="1"/></port><port protocol="tcp" portid="80"><state state="closed"/></port></ports></host><runstats/></nmaprun>`
	e := map[string]int{}
	s := nuovoStato("")
	s.trovato(netip.MustParseAddr("10.0.0.2"), mP)
	leggiNmap(strings.NewReader(x), l, func(ip string, p []portaAperta) {
		e[ip] = len(p)
		s.S.Porte.metti("0|"+ip, &esitoPorte{1, "nmap", p})
	})
	uguale(t, e, map[string]int{"10.0.0.2": 1, "10.0.0.3": 0})
	uguale(t, vista(s.S).Avvisi[0].Testo, "Telnet open on 10.0.0.2")
	// abbandonato da nmap: non e' «senza porte»
	e = map[string]int{}
	z := leggiNmap(strings.NewReader(`<nmaprun><host timedout="true"><address addr="10.0.0.2" addrtype="ipv4"/></host><runstats/></nmaprun>`), l[:1], func(ip string, p []portaAperta) { e[ip]++ })
	uguale(t, []any{len(e), z}, []any{0, []string{"10.0.0.2"}})
	// tagliato a meta': chi manca non e' «senza porte»
	e = map[string]int{}
	leggiNmap(strings.NewReader(`<nmaprun>`), l, func(ip string, p []portaAperta) { e[ip]++ })
	uguale(t, len(e), 0)
}

func TestProduzioneSoloDaSola(t *testing.T) {
	s := nuovaSessione(t.TempDir())
	s.porta = "x"
	for i, m := range []string{mP, mQ} {
		s.stato.trovato(netip.AddrFrom4([4]byte{10, 0, 0, byte(2 + i)}), m)
		s.stato.S.Mac.di("0|"+m).Proto.metti("Modbus", 1)
	}
	if s.controllaPorte([]string{"0|" + mP, "0|" + mQ}, colTag{}) == nil {
		t.Error("apparati di produzione accettati in gruppo")
	}
	a := strings.Join(argomentiNmap([]bersaglio{{ip: "10.0.0.2"}, {ip: "10.0.0.3"}}, false), " ")
	if !strings.Contains(a, "--exclude-ports") || !strings.Contains(a, "502") {
		t.Error(a)
	}
}

func TestAscoltoVecchioInItaliano(t *testing.T) {
	s, err := caricaStato([]byte(`{"mac":{"0|` + mP + `":{"primo":5,"n":2,"ip":{},"info":{"ruolo":["server DHCP"]},"proto":{}}},"correzioni":{"` + mP + `":{"nome":"x","tipo":"Stampanti"}},"eventi":[{"ora":1,"testo":"Riconosciuto: router VRRP"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	d := vista(s.S).Dispositivi[0]
	uguale(t, []string{d.Tipo, d.Ruoli[0], s.S.Eventi[0].Testo}, []string{"Printers", "DHCP server", "Identified: router (VRRP)"})
}

// Una sessione riaperta si prosegue solo dopo averlo detto, e l'originale non si tocca.
func TestRiapriEProsegui(t *testing.T) {
	st, _ := prova(t, arp(mP, "10.0.0.2", "10.0.0.1", 0))
	s := nuovaSessione(t.TempDir())
	s.stato = st
	s.stato.S.Titolo = "sede"
	f, err := s.salva()
	if err != nil || f == "" {
		t.Fatal(f, err)
	}
	prima, _ := os.ReadFile(f)
	nome := filepath.Base(filepath.Dir(f))
	b, err := s.leggiSalvato(nome)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.apri(b, nome); err != nil {
		t.Fatal(err)
	}
	if s.stessoPosto("") == nil {
		t.Error("controlli permessi su una sessione salvata senza averlo chiesto")
	}
	l := porte()
	if len(l) == 0 {
		t.Skip("nessuna porta")
	}
	if err := s.riprendi(l[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := s.stessoPosto(""); err != nil {
		t.Error(err)
	}
	time.Sleep(1100 * time.Millisecond)
	g, err := s.salva()
	if dopo, _ := os.ReadFile(f); err != nil || g == f || string(dopo) != string(prima) {
		t.Error("la sessione di partenza è cambiata", f, g, err)
	}
}

func TestTracert(t *testing.T) {
	for r, v := range map[string]string{
		"  1    <1 ms    <1 ms     1 ms  10.0.0.1 ":               "1 10.0.0.1",
		"  2     *        *        *     Richiesta scaduta.":      "2 ",
		"  3    12 ms     *       11 ms  198.51.100.7 ":           "3 198.51.100.7",
		"Traccia instradamento verso 1.1.1.1 su un massimo di 10": "",
	} {
		m := reSaltoWin.FindStringSubmatch(r)
		if got := strings.Join(m[min(len(m), 1):], " "); got != v {
			t.Errorf("%q: %q", r, got)
		}
	}
}

// Per la griglia: un indirizzo con due padroni, uno cercato da due apparati e mai sentito, uno cercato da uno solo (può essere una scansione).
func TestOccupazioneDellaRete(t *testing.T) {
	_, v := prova(t, arp(mP, "10.0.0.5", "10.0.0.77", 0), arp(mQ, "10.0.0.6", "10.0.0.77", 0), arp(mQ, "10.0.0.6", "10.0.0.88", 0),
		arp("02:00:00:00:00:0a", "10.0.0.9", "10.0.0.5", 0), arp("02:00:00:00:00:0b", "10.0.0.9", "10.0.0.5", 0))
	uguale(t, len(v.Reti), 1)
	r := v.Reti[0]
	uguale(t, r.Doppi, []string{"10.0.0.9"})
	uguale(t, r.Cercati, map[string]int{"10.0.0.77": 2})
	uguale(t, r.Vera, false)
}
