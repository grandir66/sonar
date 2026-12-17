package main

// Gestione remota di Windows (WinRM): si esegue un comando su un controller e si legge la risposta.
// Sulla porta 5985 ogni messaggio è cifrato con la chiave dell'accesso NTLM; sulla 5986 ci pensa TLS. La password non viaggia mai.

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var portaWinRM, portaWinRMS = "5985", "5986" // le cambiano solo le prove

const massimoWinRM = 32 << 20

type clienteWinRM struct {
	conn    net.Conn
	r       *bufio.Reader
	host    string
	url     string
	cifrato bool // su TLS il messaggio resta com'è
	sigillo *sigilloNTLM
}

var errChiusaWinRM = errors.New("it does not accept Windows Remote Management (ports 5985 and 5986 are closed)")

func apriWinRM(ctx context.Context, ip, utente, parola string) (*clienteWinRM, error) {
	c := &clienteWinRM{host: net.JoinHostPort(ip, portaWinRM), cifrato: true}
	c.url = "http://" + c.host + "/wsman"
	x, err := allaccia(ctx, "tcp4", c.host, 5*time.Second)
	if err != nil {
		c.host, c.cifrato = net.JoinHostPort(ip, portaWinRMS), false
		c.url = "https://" + c.host + "/wsman"
		if x, err = allaccia(ctx, "tcp4", c.host, 5*time.Second); err != nil {
			return nil, errChiusaWinRM
		}
		t := tls.Client(x, &tls.Config{InsecureSkipVerify: true}) // l'accesso NTLM non consegna la password a chi risponde
		x.SetDeadline(time.Now().Add(10 * time.Second))
		if err := t.HandshakeContext(ctx); err != nil {
			x.Close()
			return nil, errors.New("the secure connection for remote management failed")
		}
		x = t
	}
	c.conn, c.r = x, bufio.NewReader(x)
	if err := c.entra(utente, parola); err != nil {
		x.Close()
		return nil, err
	}
	return c, nil
}

// posta manda una richiesta sulla stessa connessione: l'accesso NTLM vale per quella e basta.
func (c *clienteWinRM) posta(ctx context.Context, tipo, accesso string, corpo []byte) (*http.Response, []byte, error) {
	q, err := http.NewRequestWithContext(ctx, "POST", c.url, bytes.NewReader(corpo))
	if err != nil {
		return nil, nil, err
	}
	q.Header.Set("User-Agent", "Sonar")
	if tipo != "" {
		q.Header.Set("Content-Type", tipo)
	}
	if accesso != "" {
		q.Header.Set("Authorization", "Negotiate "+accesso)
	}
	c.conn.SetDeadline(time.Now().Add(60 * time.Second))
	if err := q.Write(c.conn); err != nil {
		return nil, nil, err
	}
	a, err := http.ReadResponse(c.r, q)
	if err != nil {
		return nil, nil, errors.New("remote management closed the connection")
	}
	defer a.Body.Close()
	b, err := io.ReadAll(io.LimitReader(a.Body, massimoWinRM))
	return a, b, err
}

func (c *clienteWinRM) entra(utente, parola string) error {
	ctx := context.Background()
	uno := ntlmUno()
	a, _, err := c.posta(ctx, "", base64.StdEncoding.EncodeToString(uno), nil)
	if err != nil {
		return err
	}
	var due []byte
	for _, x := range a.Header.Values("WWW-Authenticate") {
		if k, v, _ := strings.Cut(x, " "); strings.EqualFold(k, "Negotiate") && v != "" {
			due, _ = base64.StdEncoding.DecodeString(strings.TrimSpace(v))
		}
	}
	if i := bytes.Index(due, []byte(ntlmFirma)); a.StatusCode == 401 && i >= 0 {
		due = due[i:]
	} else {
		return errors.New("its remote management does not accept the Windows sign-in (NTLM)")
	}
	tre, s, err := ntlmTre(uno, due, utente, parola)
	if err != nil {
		return err
	}
	a, _, err = c.posta(ctx, "", base64.StdEncoding.EncodeToString(tre), nil)
	if err != nil {
		return err
	}
	if a.StatusCode == 401 || a.StatusCode == 403 {
		return errors.New("its remote management rejected this user: it needs an administrator of the domain")
	}
	c.sigillo = s
	return nil
}

const (
	confineWinRM = "Encrypted Boundary"
	sigillatoHTT = "application/HTTP-SPNEGO-session-encrypted"
	tipoSoapWinR = "application/soap+xml;charset=UTF-8"
)

func imbustaWinRM(s *sigilloNTLM, m []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "--%s\r\n\tContent-Type: %s\r\n\tOriginalContent: type=%s;Length=%d\r\n--%s\r\n\tContent-Type: application/octet-stream\r\n", confineWinRM, sigillatoHTT, tipoSoapWinR, len(m), confineWinRM)
	b.Write(binary.LittleEndian.AppendUint32(nil, 16))
	b.Write(s.chiudi(m))
	b.WriteString("--" + confineWinRM + "--\r\n")
	return b.Bytes()
}

var reLunga = regexp.MustCompile(`(?i)OriginalContent:[^\r\n]*Length=(\d+)`)

func sbustaWinRM(s *sigilloNTLM, b []byte) ([]byte, error) {
	inizio := []byte("Content-Type: application/octet-stream\r\n")
	m := reLunga.FindSubmatch(b)
	i := bytes.Index(b, inizio)
	if m == nil || i < 0 {
		return nil, errBer
	}
	n, _ := strconv.Atoi(string(m[1]))
	b = b[i+len(inizio):]
	if n < 0 || n > massimoWinRM || len(b) < 20+n || binary.LittleEndian.Uint32(b) != 16 {
		return nil, errBer
	}
	return s.apri(b[4 : 20+n])
}

var reErrorePS = regexp.MustCompile(`<S S="Error">([^<]*)`)

type guastoWinRM struct{ codice, testo string }

func (g guastoWinRM) Error() string { return cmp.Or(g.testo, "remote management error "+g.codice) }

type bustaWinRM struct {
	Corpo struct {
		Guasto *struct {
			Sotto  string `xml:"Code>Subcode>Value"`
			Testo  string `xml:"Reason>Text"`
			Guasto struct {
				Codice string `xml:"Code,attr"`
			} `xml:"Detail>WSManFault"`
		} `xml:"Fault"`
		Creato struct {
			Scelta []string `xml:"ReferenceParameters>SelectorSet>Selector"`
		} `xml:"ResourceCreated"`
		Guscio   string `xml:"Shell>ShellId"`
		Comando  string `xml:"CommandResponse>CommandId"`
		Risposta struct {
			Pezzi []struct {
				Nome  string `xml:"Name,attr"`
				Testo string `xml:",chardata"`
			} `xml:"Stream"`
			Stato struct {
				Stato string `xml:"State,attr"`
			} `xml:"CommandState"`
		} `xml:"ReceiveResponse"`
	} `xml:"Body"`
}

func casoUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6], b[8] = b[6]&15|64, b[8]&63|128
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

const guscioCmd = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"

func (c *clienteWinRM) chiedi(ctx context.Context, azione, guscio, opzioni, corpo string) (*bustaWinRM, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	scelta := ""
	if guscio != "" {
		scelta = `<w:SelectorSet><w:Selector Name="ShellId">` + guscio + `</w:Selector></w:SelectorSet>`
	}
	m := []byte(`<?xml version="1.0" encoding="UTF-8"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd" xmlns:r="` + guscioCmd + `"><s:Header>` +
		`<a:To>` + c.url + `</a:To><a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>` +
		`<w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize><a:MessageID>uuid:` + casoUUID() + `</a:MessageID><w:Locale xml:lang="en-US" s:mustUnderstand="false"/><p:DataLocale xml:lang="en-US" s:mustUnderstand="false"/><w:OperationTimeout>PT20S</w:OperationTimeout>` +
		`<w:ResourceURI s:mustUnderstand="true">` + guscioCmd + `/cmd</w:ResourceURI><a:Action s:mustUnderstand="true">` + azione + `</a:Action>` + opzioni + scelta + `</s:Header><s:Body>` + corpo + `</s:Body></s:Envelope>`)
	tipo := tipoSoapWinR
	if c.cifrato {
		m, tipo = imbustaWinRM(c.sigillo, m), `multipart/encrypted;protocol="`+sigillatoHTT+`";boundary="`+confineWinRM+`"`
	}
	a, b, err := c.posta(ctx, tipo, "", m)
	if err != nil {
		return nil, err
	}
	if a.StatusCode == 401 || a.StatusCode == 403 {
		return nil, errors.New("its remote management rejected this user: it needs an administrator of the domain")
	}
	if c.cifrato && len(b) > 0 {
		if b, err = sbustaWinRM(c.sigillo, b); err != nil {
			return nil, err
		}
	}
	var x bustaWinRM
	if err := xml.Unmarshal(b, &x); err != nil {
		return nil, fmt.Errorf("remote management answered %d", a.StatusCode)
	}
	if g := x.Corpo.Guasto; g != nil {
		if g.Guasto.Codice == "5" || strings.HasSuffix(g.Sotto, "AccessDenied") {
			return nil, errors.New("access denied: it needs an administrator of the domain")
		}
		return nil, guastoWinRM{g.Guasto.Codice, testoAD(strings.Join(strings.Fields(g.Testo), " "), 160)}
	}
	return &x, nil
}

// comanda esegue un comando e ne rende ciò che scrive. Quello che resta aperto là si chiude sempre.
func (c *clienteWinRM) comanda(ctx context.Context, riga string) (string, error) {
	const cancella = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
	x, err := c.chiedi(ctx, "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create", "", `<w:OptionSet><w:Option Name="WINRS_NOPROFILE">TRUE</w:Option><w:Option Name="WINRS_CODEPAGE">65001</w:Option></w:OptionSet>`,
		`<r:Shell><r:InputStreams>stdin</r:InputStreams><r:OutputStreams>stdout stderr</r:OutputStreams></r:Shell>`)
	if err != nil {
		return "", err
	}
	g := x.Corpo.Guscio
	if len(x.Corpo.Creato.Scelta) > 0 {
		g = x.Corpo.Creato.Scelta[0]
	}
	if !regexp.MustCompile(`^[0-9A-Fa-f-]{36}$`).MatchString(g) {
		return "", errBer
	}
	defer func() {
		dopo, basta := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer basta()
		c.chiedi(dopo, cancella, g, "", "")
	}()
	var t bytes.Buffer
	xml.EscapeText(&t, []byte(riga))
	if x, err = c.chiedi(ctx, guscioCmd+"/Command", g, `<w:OptionSet><w:Option Name="WINRS_CONSOLEMODE_STDIN">TRUE</w:Option><w:Option Name="WINRS_SKIP_CMD_SHELL">FALSE</w:Option></w:OptionSet>`, `<r:CommandLine><r:Command>`+t.String()+`</r:Command></r:CommandLine>`); err != nil {
		return "", err
	}
	k := x.Corpo.Comando
	if !regexp.MustCompile(`^[0-9A-Fa-f-]{36}$`).MatchString(k) {
		return "", errBer
	}
	defer func() {
		dopo, basta := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer basta()
		c.chiedi(dopo, guscioCmd+"/Signal", g, "", `<r:Signal CommandId="`+k+`"><r:Code>`+guscioCmd+`/signal/terminate</r:Code></r:Signal>`)
	}()
	var out, errori bytes.Buffer
	for {
		x, err := c.chiedi(ctx, guscioCmd+"/Receive", g, "", `<r:Receive><r:DesiredStream CommandId="`+k+`">stdout stderr</r:DesiredStream></r:Receive>`)
		var lento guastoWinRM
		if errors.As(err, &lento) && lento.codice == "2150858793" { // niente di nuovo in 20 secondi: si richiede
			continue
		}
		if err != nil {
			return "", err
		}
		for _, p := range x.Corpo.Risposta.Pezzi {
			b, _ := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(p.Testo), ""))
			if p.Nome == "stdout" {
				out.Write(b)
			} else if errori.Len() < 1<<16 {
				errori.Write(b)
			}
		}
		if out.Len() > massimoWinRM {
			return "", errBer
		}
		if strings.HasSuffix(x.Corpo.Risposta.Stato.Stato, "/Done") {
			if out.Len() == 0 {
				if m := reErrorePS.FindAllStringSubmatch(errori.String(), 3); len(m) > 0 {
					t := ""
					for _, x := range m {
						t += x[1]
					}
					return "", errors.New("Windows says: " + testoAD(strings.Join(strings.Fields(strings.ReplaceAll(t, "_x000D__x000A_", " ")), " "), 160))
				}
			}
			return out.String(), nil
		}
	}
}

func powershell(script string) string {
	return "powershell -NoProfile -NonInteractive -EncodedCommand " + base64.StdEncoding.EncodeToString(utf16le(script))
}
