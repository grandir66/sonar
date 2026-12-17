package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const sidFinto = "S-1-5-21-1-2-3"

// dominioFinto è un dominio inventato, pieno dei difetti che si trovano davvero.
func dominioFinto() *grezzoAD {
	ora := time.Date(2026, 12, 17, 10, 20, 0, 0, time.UTC)
	g := &grezzoAD{dominioLetto: &dominioLetto{Nome: "example.local", Foresta: "example.local", Livello: "Windows Server 2016", Indirizzo: "10.10.10.11", Da: "dc-01.example.local", Ora: float64(ora.Unix()), Note: []string{},
		Sedi: []sedeAD{{"Headquarters", []string{"10.10.10.0/24", "10.10.20.0/24", "10.10.30.0/24"}, []string{"DC-01", "DC-02"}}}, Zone: []zonaAD{{"example.local", "secure only"}, {"old.example.local", "from anyone"}},
		Criteri: []criterioAD{{Nome: "Default Domain Policy", Modificato: 1.7e9, Dove: []string{"whole domain"}, Stato: "on", strada: "x"}, {Nome: "Old printers", Modificato: 1.5e9, Stato: "on", strada: "x"}}},
		sid: sidFinto, perSid: map[string]string{}, perDn: map[string]string{}, utenti: map[string]*utenteAD{}, computer: map[string]*computerAD{}, gruppi: map[string]*gruppoAD{},
		mancano: map[string]bool{}, minimo: 7, blocco: 0, quota: 10, krbtgt: float64(ora.Unix()) - 2914*giornoS, cestino: 0, sedi: 1, reti: 3, pso: -1, sysvol: "dfsr"}
	fa := func(n int) float64 {
		if n < 0 {
			return 0
		}
		return g.Ora - float64(n)*giornoS
	}
	n := 1100
	utente := func(conto, nome string, ultimo, password int, f func(*utenteAD)) {
		n++
		u := &utenteAD{Conto: conto, Nome: nome, Cartella: "Users / Office", Ultimo: fa(ultimo), Password: fa(password), Creato: fa(3000), oggettoAD: oggettoAD{dn: "cn=" + strings.ToLower(conto) + ",ou=office,dc=example,dc=local", sid: sidFinto + "-" + strconv.Itoa(n), primario: 513}}
		if f != nil {
			f(u)
		}
		if reServizio.MatchString(conto) {
			u.Servizio = "from its name"
		}
		if len(u.spn) > 0 {
			u.Servizio = "has a service name"
		}
		g.Utenti, g.utenti[u.dn], g.perSid[u.sid], g.perDn[u.dn] = append(g.Utenti, u), u, conto, conto
	}
	scade := func(u *utenteAD) { u.NonScade = true }
	utente("Administrator", "", 3, 400, func(u *utenteAD) { u.sid = sidFinto + "-500" })
	utente("a.rossi", "Anna Rossi", 0, 40, nil)
	utente("it.helpdesk", "IT helpdesk", 1, 60, nil)
	utente("t.sample", "Tom Sample", 0, 20, nil)
	utente("supplier1", "External supplier", 636, 637, scade)
	utente("backup.old", "Backup service", 1404, 2867, func(u *utenteAD) { u.spn = []string{"x/y"} })
	utente("old.admin", "Former administrator", 107, 2143, nil)
	utente("sql.service", "SQL Server", 0, 2600, func(u *utenteAD) { u.spn, u.NonScade = []string{"MSSQLSvc/erp-01"}, true })
	utente("veeam.service", "Backup", 0, 900, scade)
	utente("sync.service", "Directory synchronization", 0, 500, scade)
	utente("m.example", "Mark Example", 900, 980, scade)
	utente("j.test", "Test account", -1, -1, func(u *utenteAD) { u.SenzaParola = true })
	utente("scanner", "Scan to folder", 464, 4233, func(u *utenteAD) { u.NonScade, u.Descrizione = true, descrizioneAD("password: scan") })
	utente("gone.admin", "", 800, 900, func(u *utenteAD) { u.Spento = true })
	for i := range 134 {
		utente(fmt.Sprintf("user%03d", i+1), fmt.Sprintf("Example User %d", i+1), (i*7)%80, (i*11)%300, func(u *utenteAD) {
			u.Spento = i%8 == 0
			if i%9 == 1 {
				u.Ultimo = fa(100 + i*5)
			}
		})
	}
	comp := func(nome, sistema string, ultimo int, f func(*computerAD)) {
		n++
		c := &computerAD{Nome: nome, Dns: strings.ToLower(nome) + ".example.local", Sistema: sistema, Cartella: "Computers / Office", Ultimo: fa(ultimo), Password: fa(min(ultimo, 30)), Creato: fa(1500), oggettoAD: oggettoAD{dn: "cn=" + strings.ToLower(nome) + ",ou=office,dc=example,dc=local", sid: sidFinto + "-" + strconv.Itoa(n), primario: 515}}
		_, c.Vecchio = sistemaAD(sistema, "", ora)
		if f != nil {
			f(c)
		}
		g.Computer, g.computer[c.dn], g.perSid[c.sid], g.perDn[c.dn] = append(g.Computer, c), c, nome, nome
	}
	dc := func(c *computerAD) {
		c.Controller, c.Cartella, c.primario, c.dn = true, "Domain Controllers", 516, "cn="+strings.ToLower(c.Nome)+",ou=domain controllers,dc=example,dc=local"
	}
	comp("DC-01", "Windows Server 2022 Standard", 0, dc)
	comp("DC-02", "Windows Server 2019 Standard", 0, dc)
	comp("PC-11", "Windows 10 Pro 22H2", 229, nil)
	comp("PC-OLD-07", "Windows 7 Professional", 1068, nil)
	comp("SRV-OLD-ERP", "Windows Server 2012 R2 Standard", 3, func(c *computerAD) { c.uac = 0x80000 })
	comp("NB-TEMP-01", "Windows 11 Pro 23H2", -1, nil)
	for _, x := range []string{"FILE-01", "ERP-01", "MAIL-01", "WEB-01"} {
		comp(x, "Windows Server 2022 Standard", 1, nil)
	}
	for i := range 87 {
		if i != 10 {
			comp(fmt.Sprintf("PC-%02d", i+1), []string{"Windows 11 Pro 24H2", "Windows 11 Pro 24H2", "Windows 11 Pro 23H2", "Windows 10 Pro 22H2"}[i%4], i%30, func(c *computerAD) {
				if i%10 == 9 {
					c.Ultimo = fa(120 + i)
				}
			})
		}
	}
	g.Controller = []controllerAD{{Nome: "DC-01", IP: "10.10.10.11", Sistema: "Windows Server 2022 Standard", Sede: "Headquarters", Ruoli: []string{"PDC emulator", "global catalog"}, Cert: "yes", Accessi: "read"},
		{Nome: "DC-02", IP: "10.10.10.16", Sistema: "Windows Server 2019 Standard", Sede: "Headquarters", Ruoli: []string{"global catalog"}, Cert: "no", Accessi: "read"}}
	for _, r := range [][2]string{{"Minimum password length", "7 characters"}, {"Accounts are locked", "never"}, {"Passwords expire after", "180 days"}} {
		g.regola(r[0], r[1])
	}
	u := func(n int64) *int64 { return &n }
	acceso := true
	tutto := []string{"0CCE9235=Success", "0CCE9237=Success and Failure", "0CCE923B=Success", "0CCE923C=Success", "0CCE9215=Success and Failure", "0CCE923F=Failure", "0CCE9242=Failure"}
	g.Controller[0].Dentro = &dentroAD{Sistema: "Windows Server 2022 Standard", Build: "20348", Ubr: "4529", Agg: "2026-12-09", Ldap: u(1), Lm: u(5), Smb: u(1), Stampa: &acceso, Audit: tutto, Sysvol: true, File: []string{`\example.local\Policies\{AAAA1111-0000-0000-0000-000000000001}\Machine\Preferences\Groups\Groups.xml`}}
	g.Controller[1].Dentro = &dentroAD{Sistema: "Windows Server 2019 Standard", Build: "17763", Ubr: "7314", Agg: "2026-05-17", Smb: u(1), Stampa: &acceso, Audit: append([]string{"0CCE9215=Nessun controllo", "0CCE9237=Nessun controllo"}, tutto[0], tutto[2], tutto[3], tutto[5], tutto[6]), Sysvol: true}
	g.Controller = append(g.Controller, controllerAD{Nome: "DC-03", IP: "10.10.60.11", Sistema: "Windows Server 2022 Standard", Sede: "Branch", Cert: "yes", Accessi: "read", Dentro: &dentroAD{Errore: errChiusaWinRM.Error()}})
	g.Criteri[1].strada = `\\example.local\sysvol\example.local\Policies\{aaaa1111-0000-0000-0000-000000000001}`
	gr := func(nome, sid string, membri ...string) {
		x := &gruppoAD{Nome: nome, Tipo: "security", Cartella: "Users", oggettoAD: oggettoAD{dn: "cn=" + strings.ToLower(nome) + ",cn=users,dc=example,dc=local", sid: sid}}
		for _, m := range membri {
			if _, si := g.utenti["cn="+strings.ToLower(m)+",ou=office,dc=example,dc=local"]; si {
				x.membri = append(x.membri, "cn="+strings.ToLower(m)+",ou=office,dc=example,dc=local")
			} else {
				x.membri = append(x.membri, "cn="+strings.ToLower(m)+",cn=users,dc=example,dc=local")
			}
		}
		g.Gruppi, g.gruppi[x.dn], g.perSid[x.sid], g.perDn[x.dn] = append(g.Gruppi, x), x, nome, nome
	}
	gr("Enterprise Admins", sidFinto+"-519", "Administrator", "a.rossi")
	gr("Schema Admins", sidFinto+"-518", "Administrator")
	gr("Domain Admins", sidFinto+"-512", "Administrator", "IT Staff", "backup.old", "old.admin", "gone.admin")
	gr("Administrators", "S-1-5-32-544", "Administrator", "Domain Admins", "Enterprise Admins", "veeam.service")
	gr("Backup Operators", "S-1-5-32-551", "backup.old", "veeam.service")
	gr("Account Operators", "S-1-5-32-548")
	gr("DnsAdmins", sidFinto+"-1101", "t.sample")
	gr("Protected Users", sidFinto+"-525")
	gr("Domain Users", sidFinto+"-513")
	gr("IT Staff", sidFinto+"-1500", "a.rossi", "it.helpdesk", "t.sample", "External support")
	gr("External support", sidFinto+"-1501", "supplier1")
	gr("Sales", sidFinto+"-1502", "m.example", "user001", "user002")
	gr("VPN users", sidFinto+"-1503", "m.example", "supplier1", "a.rossi")
	g.diritti = []dirittoAD{{"example.local", "domain", g.utenti["cn=sync.service,ou=office,dc=example,dc=local"].sid, []string{"copy every password"}},
		{"user001", "user", sidFinto + "-1502", []string{"reset its password"}}}
	return g
}

func TestAmministratori(t *testing.T) {
	g := dominioFinto()
	d := g.concludi()
	per := map[string]contoAdmin{}
	for _, c := range d.Admin.Conti {
		per[c.Conto] = c
	}
	if len(per) != 10 || len(d.Admin.Passaggi) != 2 {
		t.Fatal(len(per), d.Admin.Passaggi)
	}
	if x := per["supplier1"]; fmt.Sprint(x.Vie) != "[[External support IT Staff Domain Admins]]" || !slices.Contains(x.Di, "Administrators") || !x.Fermo || x.Fare != "Remove it from External support. If nobody needs it any more, disable it." {
		t.Errorf("%+v", x)
	}
	if x := per["sync.service"]; fmt.Sprint(x.Di) != "[Rights without a group]" || x.Tipo != "service" || x.Puo != "On the whole domain: copy every password" {
		t.Errorf("%+v", x)
	}
	if per["a.rossi"].Controllare != nil || per["sql.service"].Conto != "" {
		t.Error("a.rossi da controllare, o sql.service amministratore")
	}
	id := map[string]int{}
	for _, p := range d.Problemi {
		id[p.ID] = p.N
	}
	for k, n := range map[string]int{"admin-unused": 3, "kerberoast": 2, "password-not-required": 1, "krbtgt": 1, "unconstrained-delegation": 1, "dcsync": 1, "password-in-text": 1, "dns-insecure": 1, "no-ldaps": 1,
		"domain-admins-count": 7, "admin-nested": 4, "protected-users-empty": 6, "dnsadmins": 1, "schema-admins": 1, "enterprise-admins": 1, "admin-disabled": 1, "sysvol-passwords": 1, "dc-updates": 1, "ntlmv1": 1, "ldap-signing": 2, "ldap-channel-binding": 2, "dc-spooler": 2, "dc-audit": 1, "dc-not-read": 1, "machine-quota": 1, "recycle-bin": 1, "dangerous-acl": 1} {
		if id[k] != n {
			t.Errorf("%s: %d invece di %d", k, id[k], n)
		}
	}
	for _, k := range []string{"guest", "sites", "no-pso", "sysvol", "reversible", "adminsdholder", "pre-windows-2000", "admin-computer", "smb-signing", "wdigest", "dc-updates-unknown"} {
		if _, si := id[k]; si {
			t.Error(k, "segnalato senza motivo")
		}
	}
	if d.Punti != 100 {
		t.Error(d.Punti)
	}
	if f := os.Getenv("SONAR_AD_FINTO"); f != "" { // per guardare la pagina
		b, _ := os.ReadFile(f)
		x := map[string]any{}
		json.Unmarshal(b, &x)
		x["dominio"] = map[string]any{d.Nome: d}
		b, _ = json.Marshal(x)
		os.WriteFile(strings.Replace(f, ".json", "-ad.json", 1), b, 0o600)
	}
}

func TestGruppiInCerchio(t *testing.T) {
	g := dominioFinto()
	x := g.gruppi["cn=external support,cn=users,dc=example,dc=local"]
	x.membri = append(x.membri, "cn=it staff,cn=users,dc=example,dc=local")
	if n := len(g.concludi().Admin.Conti); n != 10 {
		t.Error(n)
	}
}

func TestDominioSullaMappa(t *testing.T) {
	s := &dati{}
	s.completa()
	s.Dominio.metti("example.local", dominioFinto().concludi())
	metti := func(mac, ip, nome string) {
		r := &record{IP: nuova[*vistoIP](), Info: nuova[[]string](), Proto: nuova[int](), Primo: 1, Ultimo: 2, N: 1}
		r.IP.metti(ip, &vistoIP{Primo: 1, Ultimo: 2})
		if nome != "" {
			r.Info.metti("nome", []string{nome})
		}
		s.Mac.metti("0|"+mac, r)
	}
	metti("00:11:22:33:44:55", "10.10.20.31", "pc-11.example.local")
	metti("00:11:22:33:44:56", "10.10.10.11", "")
	metti("00:11:22:33:44:57", "10.10.90.7", "altro")
	metti("00:11:22:33:44:58", "10.10.90.8", "altro2")
	v := vista(s)
	per := map[string]*dispositivo{}
	for _, d := range v.Dispositivi {
		per[d.IP[0]] = d
	}
	if d := per["10.10.20.31"]; d.Ad == nil || d.Ad.Computer != "PC-11" || !d.Ad.Certo || d.Tipo != "PCs and laptops" {
		t.Errorf("%+v %+v", d, d.Ad)
	}
	if d := per["10.10.10.11"]; d.Ad == nil || d.Nome != "DC-01" || d.Tipo != "Server" {
		t.Errorf("%+v %+v", d, d.Ad)
	}
	if per["10.10.90.7"].Ad != nil {
		t.Error("legato a caso")
	}
	for _, c := range s.Dominio.m["example.local"].Computer {
		if c.Apparato != "" {
			t.Error("il legame è finito in ciò che si salva")
		}
	}
	if !slices.ContainsFunc(v.Dominio[0].Problemi, func(p problemaAD) bool { return p.ID == "networks-no-site" && fmt.Sprint(p.Nomi) == "[10.10.90.0/24]" }) {
		t.Error("rete senza sede non segnalata")
	}
	for _, x := range tabelleAD(v.Dominio) {
		for _, r := range x.righe {
			if len(r) != len(x.titoli) {
				t.Fatal(x.nome, len(r), len(x.titoli))
			}
		}
	}
}

func sidBinario(s string) []byte {
	p := strings.Split(s, "-")
	b := []byte{1, byte(len(p) - 3), 0, 0, 0, 0, 0, 0}
	n, _ := strconv.Atoi(p[2])
	b[7] = byte(n)
	for _, x := range p[3:] {
		n, _ := strconv.Atoi(x)
		b = binary.LittleEndian.AppendUint32(b, uint32(n))
	}
	return b
}

func TestPermessi(t *testing.T) {
	voce := func(tipo, segni byte, masch uint32, guid, sid string) []byte {
		c := binary.LittleEndian.AppendUint32(nil, masch)
		if tipo == 5 {
			g, _ := hex.DecodeString(strings.ReplaceAll(guid, "-", ""))
			c = binary.LittleEndian.AppendUint32(c, 1)
			c = append(c, g[3], g[2], g[1], g[0], g[5], g[4], g[7], g[6])
			c = append(c, g[8:]...)
		}
		c = append(c, sidBinario(sid)...)
		return append([]byte{tipo, segni, byte(len(c) + 4), 0}, c...)
	}
	v := [][]byte{voce(0, 0, 0xF01FF, "", sidFinto+"-512"), voce(0, 0, 0x40000, "", sidFinto+"-1200"), voce(5, 0, 0x100, guidCopiaTutto, sidFinto+"-1201"), voce(5, 0, 0x100, guidCopia, sidFinto+"-1202"),
		voce(1, 0, 0xF01FF, "", sidFinto+"-1203"), voce(0, 8, 0xF01FF, "", sidFinto+"-1204")}
	b := make([]byte, 20)
	b[0], b[16] = 1, 20
	c := slices.Concat(v...)
	b = append(b, 4, 0, byte(len(c)+8), byte((len(c)+8)>>8), byte(len(v)), 0, 0, 0)
	b = append(b, c...)
	g := dominioFinto()
	g.diritti = nil
	g.diritto(vociLDAP{"ntsecuritydescriptor": {b}}, "example.local", "domain")
	if x := fmt.Sprint(g.diritti); x != "[{example.local domain S-1-5-21-1-2-3-1200 [change its permissions]} {example.local domain S-1-5-21-1-2-3-1201 [copy every password]}]" {
		t.Error(x)
	}
	for i := range b { // tronco in ogni punto: nessun panico
		permessiAD(b[:i])
	}
}

func TestFormeAD(t *testing.T) {
	for k, v := range map[string]string{"Scanner, pwd=Abc1": descrizioneParola, "password Abc1": descrizioneForse, "Compass: east office": "Compass: east office"} {
		if x := descrizioneAD(k); x != v {
			t.Error(k, x)
		}
	}
	if x := cartellaDn(`CN=Rossi\, Anna,OU=Ufficio\2C tecnico,OU=Sede,DC=example,DC=local`); x != "Sede / Ufficio, tecnico" {
		t.Error(x)
	}
	if nomeDn(`CN=Rossi\, Anna,DC=x`) != "Rossi, Anna" || oraFile("9223372036854775807") != 0 || oraFile("0") != 0 || oraFile("134100000000000000") != 1765526400 {
		t.Error("nome o ora", oraFile("134100000000000000"))
	}
	ora := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	for _, x := range []struct {
		n, v, t string
		v2      bool
	}{{"Windows 10 Pro", "10.0 (19045)", "Windows 10 Pro 22H2", true}, {"Windows 10 Enterprise LTSC", "10.0 (17763)", "Windows 10 Enterprise LTSC 1809", false}, {"Windows 11 Pro", "10.0 (26100)", "Windows 11 Pro 24H2", false},
		{"Windows Server 2012 R2 Standard", "6.3 (9600)", "Windows Server 2012 R2 Standard", true}, {"Samba", "4", "Samba", false}, {"", "", "", false}} {
		if a, b := sistemaAD(x.n, x.v, ora); a != x.t || b != x.v2 {
			t.Error(x, a, b)
		}
	}
}

// TestCercaAPezzi: un controller finto che scrive le lunghezze come Active Directory, dà due pagine e un elenco di membri spezzato.
func TestCercaAPezzi(t *testing.T) {
	lungo := func(tag byte, parti ...[]byte) []byte {
		c := slices.Concat(parti...)
		return append(append([]byte{tag, 0x84}, binary.BigEndian.AppendUint32(nil, uint32(len(c)))...), c...)
	}
	qui, la := net.Pipe()
	giro := 0
	go func() {
		c := &clienteLDAP{conn: la, r: bufio.NewReader(la)}
		for {
			b, err := c.riceve()
			if err != nil {
				return
			}
			_, corpo, _, _ := leggiBer(b)
			l, _ := pezzi(corpo)
			id := ber(2, l[0].corpo)
			dai := func(op ...[]byte) { la.Write(lungo(0x30, append([][]byte{id}, op...)...)) }
			oggetto := func(dn, k string, v ...string) {
				var x [][]byte
				for _, y := range v {
					x = append(x, lungo(4, []byte(y)))
				}
				dai(lungo(0x64, lungo(4, []byte(dn)), lungo(0x30, lungo(0x30, lungo(4, []byte(k)), lungo(0x31, x...)))))
			}
			fine := lungo(0x65, ber(10, []byte{0}), berTesto(""), berTesto(""))
			pagina := func(segno string) []byte {
				return lungo(0xA0, lungo(0x30, berTesto(oidPagine), ber(4, lungo(0x30, berInt(2, 0), berTesto(segno)))))
			}
			giro++
			switch giro {
			case 1:
				oggetto("cn=uno", "member;range=0-1", "a", "b")
				dai(fine, pagina("ancora"))
			case 2:
				if !strings.Contains(string(b), "ancora") {
					t.Error("il segno della pagina non torna")
				}
				oggetto("cn=due", "member", "z")
				dai(fine, pagina(""))
			case 3:
				oggetto("cn=uno", "member;range=2-*", "c")
				dai(fine)
			}
		}
	}()
	c := &clienteLDAP{conn: qui, r: bufio.NewReader(qui)}
	var v []vociLDAP
	if err := c.cerca(context.Background(), "dc=x", tutto2, nil, []string{"member"}, func(_ string, x vociLDAP) error { v = append(v, x); return nil }); err != nil || len(v) != 2 {
		t.Fatal(err, len(v))
	}
	if err := c.interi(context.Background(), "cn=uno", v[0]); err != nil || fmt.Sprint(v[0].l("member")) != "[a b c]" {
		t.Error(err, v[0])
	}
	qui.Close()
}

// TestDominioVero si accende con SONAR_AD_PROVA: vedi TestLDAPVero.
func TestDominioVero(t *testing.T) {
	dove := os.Getenv("SONAR_AD_PROVA")
	if dove == "" {
		t.Skip("solo con un controller di prova")
	}
	portaLDAP, portaLDAPS = "1389", "1636"
	defer func() { portaLDAP, portaLDAPS = "389", "636" }()
	c, err := apriLDAP(context.Background(), dove, "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.chiudi()
	if err := c.entra(os.Getenv("SONAR_AD_UTENTE"), os.Getenv("SONAR_AD_PW"), ""); err != nil {
		t.Fatal(err)
	}
	g, err := leggiAD(context.Background(), c, func() {})
	if err != nil {
		t.Fatal(err)
	}
	g.ultimiAccessi(context.Background(), dove, os.Getenv("SONAR_AD_UTENTE"), os.Getenv("SONAR_AD_PW"), func() {})
	g.Ora = float64(time.Now().Unix())
	d := g.concludi()
	b, _ := json.Marshal(d)
	if f := os.Getenv("SONAR_AD_FILE"); f != "" {
		os.WriteFile(f, b, 0o600)
	}
	t.Log(len(b), d.Nome, len(d.Utenti), len(d.Computer), len(d.Gruppi), d.Note, g.diritti)
}
