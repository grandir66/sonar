package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"strings"
	"testing"
)

func testoP(p prodotto) string {
	return strings.Join([]string{p.Marca, p.Modello, p.Seriale, p.Firmware}, "|")
}

// Le descrizioni vere degli apparati: ciò che non è un prodotto deve restare vuoto.
func TestCapisciLaDescrizione(t *testing.T) {
	for d, a := range map[string]string{
		"RouterOS CCR2004-1G-12S+2XS 7.25.3":                              "MikroTik|CCR2004-1G-12S+2XS||7.25.3",
		"RouterOS RB5009UPr+S+ 7.26rc2":                                   "MikroTik|RB5009UPr+S+||7.26rc2",
		"MikroTik RouterOS 7.25.3 2026-12-07 12:09:26 CCR2004-1G-12S+2XS": "MikroTik|CCR2004-1G-12S+2XS||7.25.3",
		"MikroTik RouterOS 6.49.10 (stable) CRS326-24G-2S+":               "MikroTik|CRS326-24G-2S+||6.49.10",
		"MikroTik": "MikroTik|||",
		"USW-Pro-48-PoE, 7.6.11.17272, Linux 3.6.5":                           "Ubiquiti|USW-Pro-48-PoE||7.6.11.17272",
		"USW-Pro-Aggregation,":                                                "Ubiquiti|USW-Pro-Aggregation||",
		"USM25G8 - 10 GE, 2.1.8.971":                                          "Ubiquiti|USM25G8||2.1.8.971",
		"7.4.12.1073, USM25G5":                                                "Ubiquiti|USM25G5||7.4.12.1073",
		"UBNT-USPM48P":                                                        "Ubiquiti|USPM48P||",
		"Ubiquiti UniFi UCG-Fiber 6.1.7 Linux 5.4.213 ipq9574":                "Ubiquiti|UCG-Fiber||6.1.7",
		"Ubiquiti UniFi  6.1.7 Linux 6.6.46 cn10k":                            "Ubiquiti|||6.1.7",
		"Linux UBNT 4.4.153 #0 Thu Aug 30 12:10:54 2018 mips":                 "|||",
		"Debian GNU/Linux 13 (trixie) Linux 7.0.14-24-pve #1 SMP":             "|||",
		"Cisco SG300-10P (PID:SRW2008P-K9)-VSD":                               "Cisco|SG300-10P||",
		"cisco WS-C2960X-48TS-L":                                              "Cisco|WS-C2960X-48TS-L||",
		"HP LaserJet M404":                                                    "HP|LaserJet M404||",
		"MeetingBar A30":                                                      "|MeetingBar A30||",
		"28.83.0.136":                                                         "|||",
		"HP J9772A 2530-48G-PoEP Switch, revision YA.16.10.0003, ROM YA.15.2": "HP|2530-48G-PoEP (J9772A)||YA.16.10.0003",
		"Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8, RELEASE SOFTWARE (fc3)": "Cisco|C2960X||15.2(7)E8",
		"Hardware: Intel64 Family 6 Model 85 - Software: Windows Version 6.3":                                   "|||",
		"USB Printer": "|USB Printer||",
	} {
		if g := testoP(*capisci(d)); g != a {
			t.Errorf("%s: %s, atteso %s", d, g, a)
		}
	}
	uguale(t, versioneDa("7.25.3 2026-12-07 12:09:26"), "7.25.3")
	uguale(t, versioneDa("66.86.0.180"), "66.86.0.180")
	uguale(t, versioneDa("Linux 5.4"), "")
}

func conProdotto(f finto, azienda string) finto {
	s := func(x string) []byte { return ber(4, []byte(x)) }
	f["1.3.6.1.2.1.1.2.0"] = berOID("1.3.6.1.4.1." + azienda)
	const e = "1.3.6.1.2.1.47.1.1.1.1."
	for i, r := range [][]any{{"1001", 3, "Switch 1", "WS-TEST-48", "EX0000A0001", "15.2(7)E8"}, {"1002", 9, "Gi1/0/49", "SFP-TEST-SR", "EX0000A0090", ""}, {"1003", 6, "Power 1", "PWR-TEST", "", ""}, {"2001", 3, "Switch 2", "WS-TEST-24", "EX0000A0002", "15.2(7)E8"}} {
		k := "." + r[0].(string)
		f[e+"5"+k], f[e+"7"+k], f[e+"13"+k], f[e+"11"+k], f[e+"10"+k] = berNumero(uint32(r[1].(int))), s(r[2].(string)), s(r[3].(string)), s(r[4].(string)), s(r[5].(string))
		if i == 0 {
			f[e+"12"+k], f[e+"8"+k] = s("cisco"), s("V05")
		}
	}
	return f
}

// Una lettura dello switch porta con sé la sua etichetta, i moduli, il secondo della pila; e quella dei telefoni che ha attaccati.
func TestProdottoDelloSwitch(t *testing.T) {
	f := conProdotto(switchFinto("SW-A", s1, 4), "9.1.1")
	f.vicino(2, "TEL-1", mP, "x")
	for i, v := range []string{"", "1.2.3", "9.8.7", "EX31000007", "Yealink", "SIP-T46U"} {
		f[oMed+string(rune('1'+i))+".0.2.1"] = ber(4, []byte(v))
	}
	f.vede(mP, 10, 2)
	x := leggiFinto(t, f, "10.0.0.11")
	uguale(t, testoP(*x.Prodotto), "Cisco|WS-TEST-48|EX0000A0001|15.2(7)E8")
	uguale(t, x.Prodotto.Hardware, "V05")
	uguale(t, len(x.Prodotto.Moduli), 2)
	uguale(t, x.Prodotto.Moduli[1], moduloP{"Switch 2", "stack member", "", "WS-TEST-24", "EX0000A0002", "15.2(7)E8"})
	s, _ := prova(t, arp(mP, "10.0.0.2", "10.0.0.1", 0))
	s.aggiungiSwitch([]*switchLetto{x})
	j, _ := s.json()
	q, err := caricaStato(j)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	v := vista(q.S)
	for _, r := range v.Inventario {
		m[r.Nome] = testoP(r.Prodotto) + "|" + r.Stato
	}
	uguale(t, len(v.Inventario), 2)
	uguale(t, m["SW-A"], "Cisco|WS-TEST-48|EX0000A0001|15.2(7)E8|completo")
	uguale(t, m["TEL-1"], "Yealink|SIP-T46U|EX31000007|9.8.7|completo")
	r := righeProdotti(v.Inventario)
	uguale(t, len(r), 5)
	for _, x := range r {
		uguale(t, len(x), len(titoliProdotti))
	}
}

// Gli UniFi rispondono con un programma generico: si prova la tabella del costruttore dei loro circuiti. Nessuna tabella: niente di inventato.
func TestProdottoGenericoEStampante(t *testing.T) {
	s := func(x string) []byte { return ber(4, []byte(x)) }
	leggi := func(f finto) *prodotto {
		p, err := prodottoSNMP(context.Background(), f.ascolta(t, "prova"), "prova")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := leggi(finto{"1.3.6.1.2.1.1.1.0": s("USW-Pro-48-PoE, 7.6.11, Linux 3.6.5"), "1.3.6.1.2.1.1.2.0": berOID("1.3.6.1.4.1.8072.3.2.10"), "1.3.6.1.4.1.4413.1.1.1.1.1.4.0": s("EXUB0001")})
	uguale(t, testoP(*p), "Ubiquiti|USW-Pro-48-PoE|EXUB0001|7.6.11")
	p = leggi(finto{"1.3.6.1.2.1.1.1.0": s("Printer"), "1.3.6.1.2.1.1.2.0": berOID("1.3.6.1.4.1.2435.2.3"), "1.3.6.1.2.1.43.5.1.1.17.1": s("EXPRN0008"), "1.3.6.1.2.1.25.3.2.1.3.1": s("Brother HL-TEST series")})
	uguale(t, testoP(*p), "Brother|HL-TEST series|EXPRN0008|")
	if p = leggi(finto{"1.3.6.1.2.1.1.1.0": s("Linux host 6.1"), "1.3.6.1.2.1.1.2.0": berOID("1.3.6.1.4.1.8072.3.2.10")}); p != nil {
		t.Errorf("%+v", p)
	}
}

func TestSenzaCredenziali(t *testing.T) {
	b := []byte{1, 1, 0, 0, 0, 0, 0, 1, 4}
	for k, v := range map[string]string{"printer-make-and-model": "HP LaserJet M404", "printer-device-id": "MFG:HP;MDL:HP LaserJet M404;SN:EXPRN00008;", "printer-firmware-string-version": "002_2310A"} {
		b = binary.BigEndian.AppendUint16(append(b, 0x41), uint16(len(k)))
		b = binary.BigEndian.AppendUint16(append(b, k...), uint16(len(v)))
		b = append(b, v...)
	}
	uguale(t, testoP(*leggiIPP(append(b, 3))), "HP|LaserJet M404|EXPRN00008|002_2310A")
	uguale(t, testoP(*leggiILO([]byte(`<?xml version="1.0"?><RIMP><HSI><SBSN>EXILO001  </SBSN><SPN>ProLiant DL380 Gen10</SPN></HSI><MP><PN>iLO 5</PN><FWRI>2.72</FWRI></MP></RIMP>`))), "HPE|ProLiant DL380 Gen10|EXILO001|iLO 2.72")
	uguale(t, testoP(*leggiRedfish([]byte(`{"RedfishVersion":"1.9.0","Vendor":"Dell","Product":"Integrated Dell Remote Access Controller","Oem":{"Dell":{"ServiceTag":"EXSRV04"}}}`))), "Dell|Integrated Dell Remote Access Controller|EXSRV04|")
	uguale(t, testoP(*leggiONVIF([]byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:t="w"><s:Body><t:GetDeviceInformationResponse><t:Manufacturer>HIKVISION</t:Manufacturer><t:Model>DS-TEST</t:Model><t:FirmwareVersion>V5.6</t:FirmwareVersion><t:SerialNumber>EXCAM0001</t:SerialNumber></t:GetDeviceInformationResponse></s:Body></s:Envelope>`))), "Hikvision|DS-TEST|EXCAM0001|V5.6")
	for _, x := range [][]byte{nil, []byte("<html></html>"), []byte("{}"), {1, 1, 0, 0, 0, 0, 0, 1, 4, 0x41, 0xff, 0xff}} {
		if leggiIPP(x) != nil || leggiILO(x) != nil || leggiRedfish(x) != nil || leggiONVIF(x) != nil {
			t.Errorf("inventato da %q", x)
		}
	}
}

// La domanda IPP parte davvero come la vuole il servizio: POST col suo tipo e i nomi chiesti.
func TestDomandaIPP(t *testing.T) {
	c, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	visto := ""
	go http.Serve(c, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 4000)
		n, _ := r.Body.Read(b)
		visto = r.Method + " " + r.Header.Get("Content-Type") + " " + string(b[:n])
		w.Write([]byte("ok"))
	}))
	b, _ := scaricaCon(t.Context(), "http://"+c.Addr().String()+"/ipp/print", "application/ipp", domandaIPP("ipp://x/ipp/print"))
	uguale(t, string(b), "ok")
	if !strings.HasPrefix(visto, "POST application/ipp \x01\x01\x00\x0b") || !strings.Contains(visto, "printer-device-id") {
		t.Errorf("%q", visto)
	}
}

func TestRiunisci(t *testing.T) {
	mac := &prodotto{Da: daMAC, Marca: "Dell"}
	snmp := &prodotto{Da: daSNMP, Marca: "Dell", Modello: "PowerEdge R650", Seriale: "EXSRV04"}
	altro := &prodotto{Da: daUPnP, Marca: "Plex", Modello: "Server", Seriale: "99999", Firmware: "1"}
	p := riunisci([]*prodotto{mac, altro, snmp, nil})
	uguale(t, testoP(p), "Dell|PowerEdge R650|EXSRV04|")
	uguale(t, p.Da, "SNMP")
	uguale(t, riunisci([]*prodotto{mac}).Forse, true)
	uguale(t, testoP(riunisci([]*prodotto{snmp, {Da: daMano, Seriale: "MIO"}})), "Dell|PowerEdge R650|MIO|")
	for _, x := range []string{"0000000", "To Be Filled By O.E.M.", "123456789", "N/A", "ab"} {
		uguale(t, (&prodotto{Seriale: x}).pulito().Seriale, "")
	}
}

// Il server e la sua scheda di gestione hanno lo stesso seriale: una riga sola. Una macchina virtuale non è un prodotto.
func TestInventarioUnaRigaPerOggetto(t *testing.T) {
	s, _ := prova(t, arp(s1, "10.0.0.2", "10.0.0.1", 0), arp(s2, "10.0.0.3", "10.0.0.1", 0), arp("00:50:56:00:00:07", "10.0.0.4", "10.0.0.1", 0), arp("02:00:00:00:00:09", "10.0.0.5", "10.0.0.1", 0))
	for _, m := range []string{s1, s2} {
		s.mettiProdotti(m, &prodotto{Da: "iLO", Marca: "HPE", Modello: "ProLiant", Seriale: "EXILO001"})
	}
	v := vista(s.S)
	uguale(t, len(v.Inventario), 1)
	uguale(t, v.Inventario[0].IP, []string{"10.0.0.2", "10.0.0.3"})
	uguale(t, v.SenzaNome, 1)
	uguale(t, v.Dispositivi[1].Prodotto.Seriale, "EXILO001")
}
