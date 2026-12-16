package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

const xmlAFondo = `<nmaprun><host><address addr="10.0.0.2" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server" tunnel="ssl"/>
<script id="rdp-ntlm-info" output="x"><elem key="NetBIOS_Computer_Name">FILE-01</elem><elem key="DNS_Domain_Name">example.local</elem><elem key="DNS_Computer_Name">FILE-01.example.local</elem><elem key="Product_Version">6.3.9600</elem></script>
<script id="ssl-cert" output="x"><table key="subject"><elem key="commonName">&lt;b&gt;file&#10;</elem></table><table key="validity"><elem key="notAfter">2027-01-04T10:00:00</elem></table></script></port>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp"/><script id="ftp-anon" output="Anonymous FTP login allowed (FTP code 230)"/></port>
</ports><hostscript><script id="smb-protocols" output="&#10;  dialects: &#10;    NT LM 0.12 (SMBv1) [dangerous, but default]"/>
<script id="smb2-security-mode" output="3:1:1: Message signing enabled but not required"/></hostscript>
<os><osmatch name="Microsoft Windows Server 2012" accuracy="94"/></os></host><runstats/></nmaprun>`

func TestAFondoLetto(t *testing.T) {
	e, cifrate := leggiAFondo([]byte(xmlAFondo), time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC))
	uguale(t, cifrate, []int{3389})
	uguale(t, []string{e.primo("Computer name"), e.primo("Domain"), e.Sistema}, []string{"FILE-01", "example.local", "Windows Server 2012 R2 or Windows 8.1"})
	uguale(t, e.elencoProblemi(), "Windows Server 2012 R2 or Windows 8.1: no longer supported by Microsoft; certificate expires on 04/01/2027; "+
		"FTP open to anyone, without a password; old file sharing SMBv1 is on; file sharing does not require signing")
	uguale(t, leggiSistemi([]byte(xmlAFondo)), map[string]string{"10.0.0.2": "Microsoft Windows Server 2012, 94% sure"})
	// sull'apparato: nome preso da lì, problemi fra gli avvisi, colonne nel CSV
	s := nuovoStato("")
	s.trovato(netip.MustParseAddr("10.0.0.2"), mP)
	s.S.AFondo.metti("0|10.0.0.2", e)
	v := vista(s.S)
	uguale(t, v.Dispositivi[0].Nome, "FILE-01")
	if len(v.Avvisi) != 5 || !strings.Contains(string(csvInventario(v)), "example.local") {
		t.Error(v.Avvisi)
	}
	// risposta vuota o tagliata: niente dati, nessun guasto
	e, _ = leggiAFondo([]byte("<nmaprun><host>"), time.Now())
	uguale(t, len(e.Dati)+len(e.Problemi), 0)
}

func TestPorteNostreInsiemeAQuelleDiNmap(t *testing.T) {
	l, _ := unisciPorte("1,3-4,502", false)
	ha := func(p string) bool { return strings.Contains(","+l+",", ","+p+",") }
	if !ha("4") || !ha("8006") || !ha("10050") || ha("502") || ha("102") {
		t.Error(l)
	}
	if l, _ = unisciPorte("1,3-4", true); !ha("502") {
		t.Error("da solo, anche le porte di produzione")
	}
	if l, n := unisciPorte("1,x", true); l != "" || n != 0 {
		t.Error("elenco storto accettato")
	}
}

func TestAFondoPochiEScelti(t *testing.T) {
	if trova("nmap") == "" {
		t.Skip("nmap non installato")
	}
	s := nuovaSessione(t.TempDir())
	s.porta = "x"
	var id []string
	for i := range 11 {
		m := mP[:len(mP)-2] + string("0123456789a"[i/10]) + string("0123456789a"[i%10])
		s.stato.trovato(netip.AddrFrom4([4]byte{10, 0, 0, byte(2 + i)}), m)
		id = append(id, "0|"+m)
	}
	s.stato.S.Mac.di(id[0]).Proto.metti("Modbus", 1)
	for _, q := range []domandaAFondo{{Apparati: id[:1], Identita: true}, {Apparati: id[1:2]}, {Apparati: id, Identita: true, Industriali: true}, {Apparati: id[1:3], Tutte: true}} {
		if s.aFondo(q) == nil {
			t.Errorf("accettato: %+v", q)
		}
	}
}
