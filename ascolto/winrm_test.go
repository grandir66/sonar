package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rc4"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// serverWinRM è un finto Windows: accesso NTLM vero, messaggi cifrati, risposta in due pezzi con un'attesa in mezzo.
func serverWinRM(t *testing.T, parola, scritto string) (porta string, azioni *[]string) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	azioni = &[]string{}
	sfida := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	av := append([]byte{2, 0, 8, 0}, utf16le("TEST")...)
	av = append(append(av, 7, 0, 8, 0), 1, 2, 3, 4, 5, 6, 7, 1)
	av = append(av, 0, 0, 0, 0)
	due := append([]byte(ntlmFirma), 2, 0, 0, 0, 0, 0, 0, 0, 48, 0, 0, 0)
	due = binary.LittleEndian.AppendUint32(due, ntlmSegni)
	due = append(append(due, sfida...), make([]byte, 8)...)
	due = binary.LittleEndian.AppendUint16(due, uint16(len(av)))
	due = binary.LittleEndian.AppendUint16(due, uint16(len(av)))
	due = append(binary.LittleEndian.AppendUint32(due, 48), av...)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		var s *sigilloNTLM
		ricevute := 0
		for {
			q, err := http.ReadRequest(r)
			if err != nil {
				return
			}
			b, _ := io.ReadAll(q.Body)
			dai := func(stato int, h, corpo string) {
				fmt.Fprintf(c, "HTTP/1.1 %d x\r\nContent-Length: %d\r\n%s\r\n%s", stato, len(corpo), h, corpo)
			}
			if k, si := strings.CutPrefix(q.Header.Get("Authorization"), "Negotiate "); si {
				x, _ := base64.StdEncoding.DecodeString(k)
				if x[8] == 1 {
					dai(401, "WWW-Authenticate: Negotiate "+base64.StdEncoding.EncodeToString(due)+"\r\n", "")
					continue
				}
				campo := func(n int) []byte {
					o := binary.LittleEndian.Uint32(x[12+n*8+4:])
					return x[o : o+uint32(binary.LittleEndian.Uint16(x[12+n*8:]))]
				}
				nt := campo(1)
				chiave := hmacMd5(md4(utf16le(parola)), utf16le("ADMIN"), campo(2))
				if !bytes.Equal(hmacMd5(chiave, sfida, nt[16:]), nt[:16]) {
					dai(401, "", "")
					continue
				}
				esp := make([]byte, 16)
				z, _ := rc4.NewCipher(hmacMd5(chiave, nt[:16]))
				z.XORKeyStream(esp, campo(5))
				s = nuovoSigillo(esp)
				s.firmaVa, s.firmaViene, s.cVa, s.cViene = s.firmaViene, s.firmaVa, s.cViene, s.cVa
				s.riparti()
				dai(200, "", "")
				continue
			}
			m, err := sbustaWinRM(s, b)
			if err != nil {
				t.Error(err)
				return
			}
			_, az, _ := strings.Cut(string(m), `<a:Action s:mustUnderstand="true">`)
			az, _, _ = strings.Cut(az, "<")
			az = az[strings.LastIndexByte(az, '/')+1:]
			*azioni = append(*azioni, az)
			const id = "11111111-2222-3333-4444-555555555555"
			stato, corpo := 200, ""
			flusso := func(p, fine string) string {
				return `<rsp:ReceiveResponse xmlns:rsp="r"><rsp:Stream Name="stdout">` + base64.StdEncoding.EncodeToString([]byte(p)) + `</rsp:Stream><rsp:Stream Name="stderr">!</rsp:Stream><rsp:CommandState State="x/` + fine + `"/></rsp:ReceiveResponse>`
			}
			switch az {
			case "Create":
				corpo = `<x:ResourceCreated xmlns:x="x"><a:ReferenceParameters xmlns:a="a"><w:SelectorSet xmlns:w="w"><w:Selector Name="ShellId">` + id + `</w:Selector></w:SelectorSet></a:ReferenceParameters></x:ResourceCreated>`
			case "Command":
				corpo = `<rsp:CommandResponse xmlns:rsp="r"><rsp:CommandId>` + id + `</rsp:CommandId></rsp:CommandResponse>`
			case "Receive":
				ricevute++
				switch ricevute {
				case 1:
					stato, corpo = 500, `<s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code><s:Reason><s:Text>late</s:Text></s:Reason><s:Detail><f:WSManFault xmlns:f="f" Code="2150858793"/></s:Detail></s:Fault>`
				case 2:
					corpo = flusso(scritto[:len(scritto)/2], "Running")
				default:
					corpo = flusso(scritto[len(scritto)/2:], "Done")
				}
			}
			dai(stato, "", string(imbustaWinRM(s, []byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>`+corpo+`</s:Body></s:Envelope>`))))
		}
	}()
	_, porta, _ = net.SplitHostPort(l.Addr().String())
	return
}

func TestWinRM(t *testing.T) {
	prima := portaWinRM
	defer func() { portaWinRM = prima }()
	risposta := base64.StdEncoding.EncodeToString([]byte(`{"build":"20348","lm":null,"ldap":2,"file":["a"],"audit":[],"stampa":false}`)) + "\r\n"
	var az *[]string
	portaWinRM, az = serverWinRM(t, "giusta", risposta)
	d, err := leggiDentro(context.Background(), "127.0.0.1", `TEST\admin`, "giusta")
	if err != nil || d.Build != "20348" || d.Lm != nil || *d.Ldap != 2 || *d.Stampa || len(d.File) != 1 {
		t.Fatal(err, d)
	}
	if x := fmt.Sprint(*az); x != "[Create Command Receive Receive Receive Signal Delete]" {
		t.Error(x)
	}
	portaWinRM, _ = serverWinRM(t, "giusta", risposta)
	if _, err := leggiDentro(context.Background(), "127.0.0.1", `TEST\admin`, "sbagliata"); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Error(err)
	}
}

func TestDentroRegole(t *testing.T) {
	n := func(x int64) *int64 { return &x }
	for _, x := range []struct {
		d        dentroAD
		a, b, c_ string
	}{
		{dentroAD{Build: "20348"}, "not required", "never", "accepted"},
		{dentroAD{Build: "20348", Ldap: n(2), Canale: n(2), Lm: n(5)}, "required", "always", "refused"},
		{dentroAD{Build: "20348", Canale: n(1), Lm: n(3)}, "not required", "when supported", "accepted"},
		{dentroAD{Build: "26100"}, "not set", "not set", "refused"},
	} {
		a, _ := x.d.firmaLdap()
		b, _ := x.d.canaleLdap()
		c, _ := x.d.ntlmUno()
		if a != x.a || b != x.b || c != x.c_ {
			t.Error(x.d.Build, a, b, c)
		}
	}
	d := dentroAD{Audit: []string{"0cce9215=Parola ignota", "0CCE9237=No Auditing"}}
	if m, o := d.mancanoAudit(); fmt.Sprint(m, o) != "[changes to the groups] 6" {
		t.Error(m, o)
	}
	if len(powershell(scriptDentro)) > 8000 {
		t.Error("il comando supera la riga massima di Windows")
	}
}

// TestWinRMVero gira su un Windows con la gestione remota accesa: lo accende windows.yml.
func TestWinRMVero(t *testing.T) {
	ut, pw := os.Getenv("SONAR_WINRM_UTENTE"), os.Getenv("SONAR_WINRM_PW")
	if ut == "" {
		t.Skip("solo con un Windows di prova")
	}
	if _, err := leggiDentro(context.Background(), "127.0.0.1", ut, pw+"x"); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Error("password sbagliata:", err)
	}
	da := time.Now()
	prova := func(come string) {
		d, err := leggiDentro(context.Background(), "127.0.0.1", ut, pw)
		if err != nil {
			t.Fatal(come, err)
		}
		g := &grezzoAD{dominioLetto: &dominioLetto{Ora: float64(da.Unix()), Controller: []controllerAD{{Nome: "X", Dentro: d}}}}
		g.problemiDentro(func(id string, _ byte, _, _ int, _ string, l []string, _ string) { t.Log(come, id, l) })
		for _, v := range d.Voci {
			t.Log(come, v)
		}
		t.Log(come, d.Audit, d.File, time.Since(da))
		if len(d.Audit) != 7 || d.Smb == nil || d.Agg == "" || len(d.File) != 1 {
			t.Errorf("%s: manca qualcosa: %+v", come, d)
		}
	}
	prova("http")
	portaWinRM = "1"
	defer func() { portaWinRM = "5985" }()
	prova("https")
}
