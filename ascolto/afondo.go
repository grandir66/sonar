package main

// «Deep scan»: domande in più di nmap su pochi apparati scelti a mano. Facoltativo, e solo con l'nmap già installato su questo computer.
// Nessuna password provata e nessuno script che possa bloccare un apparato. Ogni dato dice da cosa è ricavato.

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const afondoMax = 10

var (
	scriptIdentita = "http-title,http-generator,http-ntlm-info,ssl-cert,rdp-ntlm-info,ms-sql-info,ms-sql-ntlm-info,nbstat,smb-os-discovery,vmware-version,ldap-rootdse,mysql-info"
	scriptProblemi = "ssl-cert,smb-protocols,smb2-security-mode,smb-security-mode,ftp-anon,sshv1,ssh2-enum-algos,rdp-enum-encryption,sslv2"
)

type domandaAFondo struct {
	Apparati    []string
	Identita    bool
	Sistema     bool
	Problemi    bool
	Tutte       bool // tutte le porte, un apparato solo
	Industriali bool
}

type datoAFondo struct {
	Cosa   string `json:"cosa"`
	Valore string `json:"valore"`
	Da     string `json:"da"`
}

type problemaAFondo struct {
	Testo string `json:"testo"`
	Da    string `json:"da"`
	Grave bool   `json:"grave,omitempty"`
}

// esitoAFondo: tutto ciò che nmap ha detto di un indirizzo l'ultima volta.
type esitoAFondo struct {
	Ora      float64          `json:"ora"`
	Dati     []datoAFondo     `json:"dati"`
	Problemi []problemaAFondo `json:"problemi"`
	Cercati  bool             `json:"cercati,omitempty"` // i problemi sono stati cercati: «nessuno» allora vuol dire qualcosa
	Sistema  string           `json:"sistema,omitempty"`
	Nota     string           `json:"nota,omitempty"`
}

func (e *esitoAFondo) dato(cosa, valore, da string) {
	valore = taglia(pulisci([]byte(strings.Join(strings.Fields(valore), " "))), 160)
	if valore == "" || len(e.Dati) >= 40 || slices.ContainsFunc(e.Dati, func(d datoAFondo) bool { return d.Cosa == cosa && strings.EqualFold(d.Valore, valore) }) {
		return
	}
	e.Dati = append(e.Dati, datoAFondo{cosa, valore, da})
}

func (e *esitoAFondo) problema(testo, da string, grave bool) {
	testo = taglia(pulisci([]byte(testo)), 160)
	if !slices.ContainsFunc(e.Problemi, func(p problemaAFondo) bool { return p.Testo == testo }) && len(e.Problemi) < 30 {
		e.Problemi = append(e.Problemi, problemaAFondo{testo, da, grave})
	}
}

// voceNmap: gli script rispondono con tabelle dentro tabelle.
type voceNmap struct {
	ID     string `xml:"id,attr"`
	Chiave string `xml:"key,attr"`
	Testo  string `xml:"output,attr"`
	Elem   []struct {
		Chiave string `xml:"key,attr"`
		V      string `xml:",chardata"`
	} `xml:"elem"`
	Tab []voceNmap `xml:"table"`
}

func (v *voceNmap) di(k string) string {
	for _, e := range v.Elem {
		if e.Chiave == k {
			return strings.TrimSpace(e.V)
		}
	}
	return ""
}

func (v *voceNmap) tab(k string) *voceNmap {
	for i := range v.Tab {
		if v.Tab[i].Chiave == k {
			return &v.Tab[i]
		}
	}
	return &voceNmap{}
}

type hostAFondo struct {
	hostNmap
	Script []struct {
		Proto  string     `xml:"protocol,attr"`
		N      int        `xml:"portid,attr"`
		Script []voceNmap `xml:"script"`
		Serv   struct {
			Cifrato string `xml:"tunnel,attr"`
		} `xml:"service"`
	} `xml:"ports>port"`
	Intorno []voceNmap `xml:"hostscript>script"`
	Sistemi []struct {
		Nome     string `xml:"name,attr"`
		Certezza int    `xml:"accuracy,attr"`
	} `xml:"os>osmatch"`
}

var (
	unaVolta   sync.Once
	mille      string
	reScansite = regexp.MustCompile(`Ports scanned: TCP\(\d+;([0-9,-]+)\)`)
)

// porteDaProvare: le 1000 più comuni secondo nmap, più quelle che conosciamo noi. Da solo nmap ne ignora 25 delle nostre,
// fra cui Proxmox, Veeam e Zabbix: il 16/12/2026 la 8006 di un nodo era aperta e nessuno l'aveva vista.
func porteDaProvare(solo bool) (elenco string, quante int) {
	unaVolta.Do(func() {
		mille = gruppo(reScansite.String(), uscita(10, "nmap", "-sT", "--top-ports", "1000", "-v", "-oG", "-"))
	})
	return unisciPorte(mille, solo)
}

func unisciPorte(mille string, solo bool) (string, int) {
	if mille == "" {
		return "", 0
	}
	si := map[int]bool{}
	for _, t := range strings.Split(mille, ",") {
		da, a, tratto := strings.Cut(t, "-")
		x, e1 := strconv.Atoi(da)
		y := x
		if tratto {
			y, _ = strconv.Atoi(a)
		}
		if e1 != nil || y < x || y > 65535 {
			return "", 0
		}
		for ; x <= y; x++ {
			si[x] = true
		}
	}
	for n := range porteTCP {
		si[n] = true
	}
	if !solo {
		for _, n := range porteProduzione() {
			delete(si, n)
		}
	}
	var l []int
	for n := range si {
		l = append(l, n)
	}
	slices.Sort(l)
	t := make([]string, len(l))
	for i, n := range l {
		t[i] = strconv.Itoa(n)
	}
	return strings.Join(t, ","), len(l)
}

func (s *sessione) aFondo(q domandaAFondo) error {
	if trova("nmap") == "" {
		return errors.New("the Deep scan needs nmap: install it from nmap.org and reopen Sonar")
	}
	if !q.Identita && !q.Sistema && !q.Problemi && !q.Tutte {
		return errors.New("choose what to look for")
	}
	s.Lock()
	defer s.Unlock()
	if err := s.stessoPosto(""); err != nil {
		return err
	}
	s.stato.Lock()
	per := perID(vista(s.stato.S))
	s.stato.Unlock()
	type scelto struct {
		bersaglio
		id      string
		insieme bool // porte di produzione comprese
	}
	var l []scelto
	for _, i := range q.Apparati {
		d := per[i]
		if d == nil || len(d.IP) == 0 || !interno(d.IP[0]) || slices.ContainsFunc(l, func(c scelto) bool { return c.ip == d.IP[0] }) {
			continue
		}
		if d.produzione() && !q.Industriali {
			return fmt.Errorf("%s is an industrial device: tick the box to scan it too", d.chi())
		}
		l = append(l, scelto{bersaglio{strconv.Itoa(d.Vlan) + "|" + d.IP[0], d.IP[0]}, i, d.produzione()})
	}
	if len(l) == 0 {
		return errors.New("no device with an address to scan")
	}
	if len(l) > afondoMax {
		return fmt.Errorf("%d devices at most per Deep scan", afondoMax)
	}
	if q.Tutte && len(l) > 1 {
		return errors.New("all ports: one device at a time")
	}
	dove := l[0].ip
	if len(l) > 1 {
		dove = plurale(len(l), "device")
	}
	var cosa []string
	for _, x := range []struct {
		si bool
		t  string
	}{{q.Identita, "identity"}, {q.Sistema, "operating system"}, {q.Problemi, "security check"}, {q.Tutte, "all ports"}} {
		if x.si {
			cosa = append(cosa, x.t)
		}
	}
	s.comincia(controllo{Cosa: "Deep scan", Dove: dove, Con: "nmap: " + strings.Join(cosa, ", "), Quanti: len(l)}, func(ctx context.Context, a *attivita, st *stato) error {
		// il sistema operativo per primo: la password va chiesta subito, non a metà lavoro
		sistemi, nota := map[string]string{}, ""
		if q.Sistema {
			var ip []string
			for _, b := range l {
				ip = append(ip, b.ip)
			}
			var err error
			if sistemi, err = chiediSistema(ctx, ip); err != nil {
				nota = "operating system skipped: " + err.Error()
				s.Lock()
				a.nota = nota
				s.Unlock()
			}
		}
		var m sync.Mutex
		var g squadra
		var falliti []string
		fatti, buoni := 0, 0
		posti := make(chan struct{}, 4)
		for _, b := range l {
			g.Go(func() {
				posti <- struct{}{}
				defer func() { <-posti }()
				if ctx.Err() != nil {
					return
				}
				e, p, con, err := unoAFondo(ctx, b.ip, q, b.insieme)
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					m.Lock()
					defer m.Unlock()
					falliti = append(falliti, b.ip+": "+err.Error())
					fatti++
					s.avanza(a, fatti, buoni)
					return
				}
				e.Nota = nota
				if t := sistemi[b.ip]; t != "" {
					e.Dati = append([]datoAFondo{{"Operating system, a guess", t, "how it answers"}}, e.Dati...)
					e.Sistema = cmp.Or(e.Sistema, t)
				}
				st.Lock()
				e.Ora = float64(time.Now().Unix())
				st.segna(e.Ora)
				st.S.AFondo.metti(b.chiave, e)
				st.S.Porte.metti(b.chiave, &esitoPorte{e.Ora, con, p})
				st.Unlock()
				m.Lock()
				defer m.Unlock()
				if fatti++; len(e.Dati)+len(e.Problemi)+len(p) > 0 {
					buoni++
				}
				s.avanza(a, fatti, buoni)
				s.Lock()
				s.giro++
				s.Unlock()
			})
		}
		g.Wait()
		if len(falliti) > 0 && ctx.Err() == nil {
			return errors.New("Deep scan not finished on " + strings.Join(falliti, "; "))
		}
		return nil
	})
	return nil
}

func argomentiAFondo(ip string, q domandaAFondo, elenco string) []string {
	arg := []string{"-n", "-Pn", "-sT", "-sV", "--version-light", "-T3", "--open", "--max-retries", "1", "--max-rtt-timeout", "500ms", "--script-timeout", "30s", "-oX", "-"}
	arg = append(arg, "--min-parallelism", "20", "--host-timeout", "5m", "-p", elenco)
	var sc []string
	if q.Identita {
		sc = append(sc, scriptIdentita)
	}
	if q.Problemi {
		sc = append(sc, scriptProblemi)
	}
	if len(sc) > 0 {
		arg = append(arg, "--script", strings.Join(sc, ","))
	}
	return append(arg, ip)
}

func unoAFondo(ctx context.Context, ip string, q domandaAFondo, insieme bool) (*esitoAFondo, []portaAperta, string, error) {
	elenco, n := porteDaProvare(insieme)
	if q.Tutte { // nmap da solo, su chi scarta le richieste, passa i nove minuti: le porte le cerca Sonar, nmap guarda quelle aperte
		l, err := tutteLePorte(ctx, ip)
		if err != nil {
			return nil, nil, "", err
		}
		if len(l) == 0 {
			return &esitoAFondo{Dati: []datoAFondo{}, Problemi: []problemaAFondo{}}, []portaAperta{}, "nmap, all ports", nil
		}
		elenco = elencoNumeri(l)
	}
	if elenco == "" {
		return nil, nil, "", errors.New("nmap did not say which ports it tries")
	}
	c := exec.CommandContext(ctx, trova("nmap"), argomentiAFondo(ip, q, elenco)...)
	var fuori bytes.Buffer
	var errori coda
	c.Stdout, c.Stderr = &fuori, &errori
	if err := c.Run(); err != nil {
		return nil, nil, "", errors.New(cmp.Or(strings.TrimSpace(errori.String()), err.Error()))
	}
	b := fuori.Bytes()
	var aperte []portaAperta
	if len(leggiNmap(bytes.NewReader(b), []bersaglio{{ip, ip}}, func(_ string, p []portaAperta) { aperte = p })) > 0 {
		return nil, nil, "", errors.New("nmap ran out of time")
	}
	e, cifrate := leggiAFondo(b, time.Now())
	// nmap legge il certificato solo dove riconosce il servizio: sulla 8006 di Proxmox, per esempio, no
	for _, p := range aperte[:min(len(aperte), 60)] {
		n, err := strconv.Atoi(strings.TrimPrefix(p.Porta, "tcp/"))
		if err != nil || slices.Contains(cifrate, n) || !strings.Contains(strings.ToUpper(p.Nome), "HTTP") && voceDi(p.Nome).famiglia != famigliaAltra && p.Versione != "" {
			continue
		}
		if c := certificatoDi(ctx, ip, n); c != nil {
			cifrate = append(cifrate, n)
			e.certificato(c.Subject.CommonName, c.NotAfter, "port "+strconv.Itoa(n), time.Now())
		}
	}
	if q.Problemi {
		e.Cercati = true
		for _, p := range cifrate {
			if tlsVecchio(ctx, ip, p) {
				e.problema("accepts old encryption, TLS 1.0 or 1.1", "port "+strconv.Itoa(p), false)
			}
		}
	}
	con := "nmap, all ports"
	if !q.Tutte {
		con = fmt.Sprintf("nmap, %d ports", n)
	}
	return e, aperte, con, nil
}

// tutteLePorte prova ad aprire le 65.535 porte di un apparato, 200 alla volta, e chiude subito.
func tutteLePorte(ctx context.Context, ip string) ([]int, error) {
	var m sync.Mutex
	var g squadra
	var buone []int
	dubbie := 0
	lavoro := make(chan int)
	for range 200 {
		g.Go(func() {
			for n := range lavoro {
				for giro := range 2 {
					c, err := allaccia(ctx, "tcp4", net.JoinHostPort(ip, strconv.Itoa(n)), 700*time.Millisecond)
					if err == nil {
						c.Close()
						m.Lock()
						buone = append(buone, n)
						m.Unlock()
						break
					}
					var t net.Error
					if errors.As(err, &t) && t.Timeout() || strings.Contains(err.Error(), "refused") {
						break
					}
					if giro == 1 { // né aperta né chiusa: il guasto è di qua
						m.Lock()
						dubbie++
						m.Unlock()
					}
					time.Sleep(200 * time.Millisecond)
				}
			}
		})
	}
	for n := 1; n <= 65535 && ctx.Err() == nil; n++ {
		lavoro <- n
	}
	close(lavoro)
	g.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if dubbie > 600 {
		return nil, fmt.Errorf("%d ports could not be tried", dubbie)
	}
	slices.Sort(buone)
	return buone, nil
}

func certificatoDi(ctx context.Context, ip string, porta int) *x509.Certificate {
	c, err := allaccia(ctx, "tcp4", net.JoinHostPort(ip, strconv.Itoa(porta)), 2*time.Second)
	if err != nil {
		return nil
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	t := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: ogniCifratura()})
	if t.HandshakeContext(ctx) != nil || len(t.ConnectionState().PeerCertificates) == 0 {
		return nil
	}
	return t.ConnectionState().PeerCertificates[0]
}

func (e *esitoAFondo) certificato(nome string, fine time.Time, dove string, adesso time.Time) {
	giorno := fine.Format("02/01/2006")
	e.dato("Certificate", cmp.Or(nome, "no name")+", valid until "+giorno, dove)
	if fine.Before(adesso) {
		e.problema("certificate expired on "+giorno, dove, false)
	} else if fine.Before(adesso.AddDate(0, 0, 30)) {
		e.problema("certificate expires on "+giorno, dove, false)
	}
}

// ogniCifratura: anche quelle che Go non offre più da solo, per parlare con apparati vecchi. Serve solo a guardare, mai a mandare qualcosa.
func ogniCifratura() (l []uint16) {
	for _, x := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		l = append(l, x.ID)
	}
	return
}

// tlsVecchio prova una stretta di mano offrendo solo le versioni ritirate.
func tlsVecchio(ctx context.Context, ip string, porta int) bool {
	c, err := allaccia(ctx, "tcp4", net.JoinHostPort(ip, strconv.Itoa(porta)), 3*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	return tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11, CipherSuites: ogniCifratura()}).HandshakeContext(ctx) == nil
}

// leggiAFondo ricava i dati dalle risposte. Sono parole dell'apparato: si ripuliscono in dato() e problema().
func leggiAFondo(b []byte, adesso time.Time) (e *esitoAFondo, cifrate []int) {
	e = &esitoAFondo{Dati: []datoAFondo{}, Problemi: []problemaAFondo{}}
	var r struct {
		Host []hostAFondo `xml:"host"`
	}
	if xml.Unmarshal(b, &r) != nil || len(r.Host) == 0 {
		return
	}
	h := r.Host[0]
	for _, p := range h.Script {
		if p.Serv.Cifrato == "ssl" {
			cifrate = append(cifrate, p.N)
		}
		for i := range p.Script {
			e.script(&p.Script[i], "port "+strconv.Itoa(p.N), adesso)
		}
	}
	for i := range h.Intorno {
		e.script(&h.Intorno[i], "", adesso)
	}
	// l'ordine della scheda: prima chi è, poi cosa ci gira
	ordine := []string{"Computer name", "Domain", "Operating system", "Database", "VMware", "Web page", "Web software", "Certificate"}
	slices.SortStableFunc(e.Dati, func(x, y datoAFondo) int { return slices.Index(ordine, x.Cosa) - slices.Index(ordine, y.Cosa) })
	return
}

func primaRiga(t string) string {
	for _, r := range strings.Split(t, "\n") {
		if r = strings.TrimSpace(r); r != "" {
			return r
		}
	}
	return ""
}

func (e *esitoAFondo) script(v *voceNmap, dove string, adesso time.Time) {
	da := func(t string) string {
		if dove == "" {
			return t
		}
		return t + ", " + dove
	}
	if strings.HasPrefix(strings.TrimSpace(v.Testo), "ERROR") {
		return
	}
	switch v.ID {
	case "rdp-ntlm-info", "http-ntlm-info", "ms-sql-ntlm-info":
		come := da(map[string]string{"rdp-ntlm-info": "Remote Desktop", "http-ntlm-info": "web sign-in", "ms-sql-ntlm-info": "SQL Server sign-in"}[v.ID])
		x := v
		if len(v.Elem) == 0 && len(v.Tab) > 0 {
			x = &v.Tab[0]
		}
		e.dato("Computer name", cmp.Or(x.di("NetBIOS_Computer_Name"), x.di("DNS_Computer_Name")), come)
		if d := x.di("DNS_Domain_Name"); !strings.EqualFold(d, x.di("DNS_Computer_Name")) {
			e.dato("Domain", d, come)
		}
		e.windows(x.di("Product_Version"), come)
	case "nbstat":
		e.dato("Computer name", v.di("server_name"), "NetBIOS")
	case "smb-os-discovery":
		e.dato("Computer name", strings.TrimRight(v.di("server"), "\x00"), "file sharing")
		e.dato("Domain", v.di("domain_dns"), "file sharing")
		e.sistema(v.di("os"), "file sharing")
	case "ldap-rootdse":
		if t := gruppo(`(?m)defaultNamingContext: (.+)$`, v.Testo); t != "" {
			e.dato("Domain", strings.ReplaceAll(strings.TrimPrefix(strings.TrimSpace(t), "DC="), ",DC=", "."), da("directory"))
		}
	case "ms-sql-info":
		for i := range v.Tab {
			x := v.Tab[i].tab("Version")
			nome := cmp.Or(x.di("name"), v.Tab[i].di("Version"))
			if y := v.Tab[i].di("Instance name"); y != "" && nome != "" {
				nome += ", instance " + y
			}
			e.dato("Database", nome, da("SQL Server"))
		}
	case "mysql-info":
		if t := v.di("Version"); t != "" {
			e.dato("Database", "MySQL "+t, da("MySQL"))
		}
	case "vmware-version":
		e.dato("VMware", cmp.Or(v.di("Server version"), gruppo(`Server version: (.+)`, v.Testo)), da("VMware"))
	case "http-title":
		t := v.di("title")
		if t == "" {
			t = primaRiga(v.Testo)
		}
		if !strings.HasPrefix(t, "Site doesn") && !strings.HasPrefix(t, "Did not follow") {
			e.dato("Web page", t, dove)
		}
	case "http-generator":
		e.dato("Web software", primaRiga(v.Testo), dove)
	case "ssl-cert":
		nome := v.tab("subject").di("commonName")
		fine, err := time.Parse("2006-01-02T15:04:05", strings.TrimSuffix(v.tab("validity").di("notAfter"), "+00:00"))
		if err != nil {
			e.dato("Certificate", nome, dove)
			return
		}
		e.certificato(nome, fine, dove, adesso)
	case "smb-protocols":
		if strings.Contains(v.Testo, "SMBv1") {
			e.problema("old file sharing SMBv1 is on", "file sharing", true)
		}
	case "smb2-security-mode":
		if strings.Contains(v.Testo, "not required") {
			e.problema("file sharing does not require signing", "file sharing", false)
		}
	case "smb-security-mode":
		if strings.Contains(v.di("message_signing"), "disabled") {
			e.problema("file sharing signing is off", "file sharing", false)
		}
	case "ftp-anon":
		if strings.Contains(v.Testo, "Anonymous FTP login allowed") {
			e.problema("FTP open to anyone, without a password", dove, true)
		}
	case "sshv1":
		if strings.Contains(v.Testo, "supports SSHv1") {
			e.problema("accepts the old SSH version 1", dove, true)
		}
	case "ssh2-enum-algos":
		var deboli []string
		for i := range v.Tab {
			for _, x := range v.Tab[i].Elem {
				t := strings.TrimSpace(x.V)
				if (strings.HasPrefix(t, "arcfour") || t == "3des-cbc" || t == "des-cbc" || t == "diffie-hellman-group1-sha1") && !slices.Contains(deboli, t) {
					deboli = append(deboli, t)
				}
			}
		}
		if len(deboli) > 0 {
			e.problema("SSH accepts weak encryption: "+strings.Join(deboli, ", "), dove, false)
		}
	case "rdp-enum-encryption":
		if regexp.MustCompile(`Native RDP: SUCCESS`).MatchString(v.Testo) {
			e.problema("Remote Desktop accepts the old protection, without early sign-in", dove, false)
		}
	case "sslv2":
		if strings.Contains(v.Testo, "SSLv2 supported") {
			e.problema("accepts the old SSL version 2", dove, true)
		}
	}
}

func (e *esitoAFondo) sistema(t, da string) {
	if t = strings.TrimSpace(t); t == "" {
		return
	}
	e.dato("Operating system", t, da)
	e.Sistema = cmp.Or(e.Sistema, pulisci([]byte(t)))
}

// versioniWindows: il numero di costruzione è lo stesso per il Windows da ufficio e per quello da server della stessa annata.
var versioniWindows = map[int]string{
	6002: "Windows Server 2008 or Vista", 7600: "Windows Server 2008 R2 or Windows 7", 7601: "Windows Server 2008 R2 or Windows 7",
	9200: "Windows Server 2012 or Windows 8", 9600: "Windows Server 2012 R2 or Windows 8.1",
	14393: "Windows Server 2016 or Windows 10 1607", 17763: "Windows Server 2019 or Windows 10 1809", 20348: "Windows Server 2022",
	19041: "Windows 10", 19042: "Windows 10", 19043: "Windows 10", 19044: "Windows 10 21H2", 19045: "Windows 10 22H2",
	22000: "Windows 11 21H2", 22621: "Windows 11 22H2", 22631: "Windows 11 23H2", 26100: "Windows Server 2025 or Windows 11 24H2", 26200: "Windows 11 25H2",
}

func (e *esitoAFondo) windows(v, da string) {
	p := strings.Split(v, ".")
	if len(p) < 3 {
		return
	}
	n, err := strconv.Atoi(p[2])
	if err != nil {
		return
	}
	nome := versioniWindows[n]
	if nome == "" {
		nome = "Windows, version " + v
	}
	e.sistema(nome, da+", build "+strings.Join(p[:3], "."))
	if n > 0 && n <= 9600 || slices.Contains([]int{19041, 19042, 19043, 19045, 22000, 22621}, n) { // le altre costruzioni hanno anche versioni ancora seguite
		e.problema(nome+": no longer supported by Microsoft", da, true)
	}
}

// chiediSistema fa riconoscere a nmap il sistema operativo: serve un amministratore, e la password la chiede il sistema, non Sonar.
func chiediSistema(ctx context.Context, ip []string) (map[string]string, error) {
	for _, x := range ip { // finiscono in una riga di comando da amministratore: solo indirizzi veri
		if _, err := netip.ParseAddr(x); err != nil {
			return nil, errors.New("bad address")
		}
	}
	nm := trova("nmap")
	arg := append([]string{"-n", "-Pn", "-O", "-F", "--osscan-guess", "--max-os-tries", "2", "--max-retries", "1", "--host-timeout", "90s",
		"--exclude-ports", elencoNumeri(porteProduzione()), "-oX", "-"}, ip...)
	ctx, basta := context.WithTimeout(ctx, 10*time.Minute)
	defer basta()
	var c *exec.Cmd
	switch {
	case suWin || os.Geteuid() == 0:
		c = exec.CommandContext(ctx, nm, arg...)
	case suMac:
		if strings.ContainsAny(nm, `'"\`) {
			return nil, errors.New("unexpected nmap path")
		}
		c = exec.CommandContext(ctx, "osascript", "-e", fmt.Sprintf(`do shell script "'%s' %s" with prompt "Sonar wants to recognise the operating system of %s." with administrator privileges without altering line endings`,
			nm, strings.Join(arg, " "), plurale(len(ip), "device")))
	case trova("pkexec") != "" && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""):
		c = exec.CommandContext(ctx, trova("pkexec"), append([]string{nm}, arg...)...)
	default:
		return nil, errors.New("administrator rights are needed, start the program with sudo")
	}
	var errori coda
	c.Stderr = &errori
	b, err := c.Output()
	if err != nil {
		if t := errori.String(); strings.Contains(t, "-128") || suMac && strings.Contains(t, "cancel") {
			return nil, errors.New("password not given")
		}
		return nil, errors.New(cmp.Or(taglia(primaRiga(errori.String()), 160), err.Error()))
	}
	return leggiSistemi(b), nil
}

func elencoNumeri(l []int) string {
	t := make([]string, len(l))
	for i, n := range l {
		t[i] = strconv.Itoa(n)
	}
	return strings.Join(t, ",")
}

func leggiSistemi(b []byte) map[string]string {
	m := map[string]string{}
	var r struct {
		Host []hostAFondo `xml:"host"`
	}
	if xml.Unmarshal(b, &r) != nil {
		return m
	}
	for _, h := range r.Host {
		if len(h.Sistemi) == 0 || h.Sistemi[0].Certezza < 85 {
			continue
		}
		x := h.Sistemi[0]
		for _, a := range h.Indirizzi {
			if a.Tipo == "ipv4" {
				m[a.Addr] = fmt.Sprintf("%s, %d%% sure", taglia(pulisci([]byte(x.Nome)), 90), x.Certezza)
			}
		}
	}
	return m
}

// aFondo mette accanto all'apparato l'esito di nmap, che vale per nome e tipo solo se non si sapeva altro.
func (a *analisi) aFondo() {
	for _, d := range a.disp {
		for _, ip := range d.IP {
			if e := a.S.AFondo.di(strconv.Itoa(d.Vlan) + "|" + ip); e != nil && d.AFondo == nil {
				d.AFondo = e
			}
		}
		if d.AFondo == nil {
			continue
		}
		if d.Nome == "" {
			d.Nome = d.AFondo.primo("Computer name")
		}
		if d.Tipo != tipoIgnoto || d.TipoDa == correttoDaT {
			continue
		}
		s, t := d.AFondo.Sistema, ""
		switch {
		case strings.Contains(s, "Windows Server") && !strings.Contains(s, " or "):
			t = "Server"
		case strings.HasPrefix(s, "Windows 1"):
			t = "PCs and laptops"
		case d.AFondo.primo("VMware") != "" || d.AFondo.primo("Database") != "":
			t = "Server"
		default:
			if t = d.tipoDallePorte(); t == "" {
				continue
			}
		}
		a.cambiaTipo(d, t, "from the Deep scan")
	}
}

// tipoDallePorte: pochi casi, quelli in cui il servizio dice da solo che apparato è.
func (d *dispositivo) tipoDallePorte() string {
	if d.Porte == nil {
		return ""
	}
	for _, p := range d.Porte.Aperte {
		if strings.Contains(strings.ToLower(p.Versione), "mikrotik") || p.Nome == "WinBox" {
			return "Switches and routers"
		}
		if p.Nome == "Proxmox" {
			return "Physical servers"
		}
	}
	return ""
}

func (e *esitoAFondo) primo(cosa string) string {
	for _, d := range e.Dati {
		if d.Cosa == cosa {
			return d.Valore
		}
	}
	return ""
}

func (e *esitoAFondo) elencoProblemi() string {
	if e == nil {
		return ""
	}
	var l []string
	for _, p := range e.Problemi {
		l = append(l, p.Testo)
	}
	if len(l) == 0 && e.Cercati {
		return "none found"
	}
	return strings.Join(l, "; ")
}

func (d *dispositivo) datoAFondo(cosa string) string {
	if d.AFondo == nil {
		return ""
	}
	if cosa == "Operating system" {
		return d.AFondo.Sistema
	}
	return d.AFondo.primo(cosa)
}
