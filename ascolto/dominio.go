package main

// Lettura di Active Directory: utenti, computer, gruppi, controller, regole, permessi. Solo ricerche LDAP, mai una scrittura.
// Basta un utente normale del dominio. Ciò che non si riesce a leggere finisce nelle note: non si dà mai per buono.

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

type utenteAD struct {
	Conto       string   `json:"conto"`
	Nome        string   `json:"nome,omitempty"`
	Descrizione string   `json:"descrizione,omitempty"`
	Posta       string   `json:"posta,omitempty"`
	Ufficio     string   `json:"ufficio,omitempty"`
	Cartella    string   `json:"cartella,omitempty"`
	Ultimo      float64  `json:"ultimo,omitempty"`   // ultimo accesso, 0 mai
	Password    float64  `json:"password,omitempty"` // ultimo cambio, 0 mai
	Creato      float64  `json:"creato,omitempty"`
	Scade       float64  `json:"scade,omitempty"`
	Spento      bool     `json:"spento,omitempty"`
	NonScade    bool     `json:"non_scade,omitempty"`
	SenzaParola bool     `json:"senza_parola,omitempty"` // la password può anche mancare
	Bloccato    bool     `json:"bloccato,omitempty"`
	Admin       bool     `json:"admin,omitempty"`
	Servizio    string   `json:"servizio,omitempty"` // perché si pensa che sia di un programma
	Gruppi      []string `json:"gruppi,omitempty"`
	oggettoAD
}

type computerAD struct {
	Nome        string   `json:"nome"`
	Dns         string   `json:"dns,omitempty"`
	Sistema     string   `json:"sistema,omitempty"`
	Descrizione string   `json:"descrizione,omitempty"`
	Cartella    string   `json:"cartella,omitempty"`
	Ultimo      float64  `json:"ultimo,omitempty"`
	Password    float64  `json:"password,omitempty"`
	Creato      float64  `json:"creato,omitempty"`
	Spento      bool     `json:"spento,omitempty"`
	Controller  bool     `json:"controller,omitempty"`
	Vecchio     bool     `json:"vecchio,omitempty"` // sistema fuori supporto
	Laps        string   `json:"laps,omitempty"`    // «yes», «expired» o vuoto
	IP          []string `json:"ip,omitempty"`      // dal DNS del dominio
	Apparato    string   `json:"apparato,omitempty"`
	ApparatoIP  string   `json:"apparato_ip,omitempty"`
	oggettoAD
}

type gruppoAD struct {
	Nome        string   `json:"nome"`
	Descrizione string   `json:"descrizione,omitempty"`
	Cartella    string   `json:"cartella,omitempty"`
	Tipo        string   `json:"tipo"`
	Admin       bool     `json:"admin,omitempty"`
	Membri      []string `json:"membri,omitempty"`
	Quanti      int      `json:"quanti"`
	oggettoAD
	membri []string // DN minuscoli
}

// oggettoAD: ciò che serve a ragionare ma non si salva.
type oggettoAD struct {
	dn, sid                            string
	uac, primario                      int
	spn, sidStorici, delega            []string
	adminCount, sincronizzato, gestito bool
}

type controllerAD struct {
	Nome    string    `json:"nome"`
	IP      string    `json:"ip,omitempty"`
	Sistema string    `json:"sistema,omitempty"`
	Sede    string    `json:"sede,omitempty"`
	Ruoli   []string  `json:"ruoli,omitempty"`
	Lettura bool      `json:"sola_lettura,omitempty"`
	Cert    string    `json:"certificato"`      // yes, no, not known
	Accessi string    `json:"accessi"`          // come è andata la lettura degli ultimi accessi
	Dentro  *dentroAD `json:"dentro,omitempty"` // solo se chiesto
}

type coppiaAD struct {
	Cosa   string `json:"cosa"`
	Valore string `json:"valore"`
}

type trustAD struct {
	Nome      string `json:"nome"`
	Direzione string `json:"direzione"`
	Tipo      string `json:"tipo"`
	Filtro    string `json:"filtro"`
	attr      int
}

type sedeAD struct {
	Nome       string   `json:"nome"`
	Reti       []string `json:"reti,omitempty"`
	Controller []string `json:"controller,omitempty"`
}

type zonaAD struct {
	Nome          string `json:"nome"`
	Aggiornamenti string `json:"aggiornamenti"`
}

type criterioAD struct {
	Nome       string   `json:"nome"`
	Modificato float64  `json:"modificato,omitempty"`
	Dove       []string `json:"dove,omitempty"`
	Stato      string   `json:"stato"`
	dn, strada string
}

type dominioLetto struct {
	Nome       string         `json:"nome"`
	Corto      string         `json:"corto,omitempty"`
	Foresta    string         `json:"foresta,omitempty"`
	Livello    string         `json:"livello,omitempty"`
	Indirizzo  string         `json:"indirizzo"`
	Da         string         `json:"da"`
	Ora        float64        `json:"ora"`
	Note       []string       `json:"note"`
	Utenti     []*utenteAD    `json:"utenti"`
	Computer   []*computerAD  `json:"computer"`
	Gruppi     []*gruppoAD    `json:"gruppi"`
	Controller []controllerAD `json:"controller"`
	Regole     []coppiaAD     `json:"regole"`
	Trust      []trustAD      `json:"trust,omitempty"`
	Sedi       []sedeAD       `json:"sedi,omitempty"`
	Zone       []zonaAD       `json:"zone,omitempty"`
	Criteri    []criterioAD   `json:"criteri,omitempty"`
	Admin      *mappaAdmin    `json:"admin"`
	Problemi   []problemaAD   `json:"problemi"`
	Punti      int            `json:"punti"`
}

// ---- forme di Active Directory ----

func testoAD(b string, n int) string {
	return taglia(strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(b, ""))), n)
}

func sidDi(b []byte) (string, int) {
	if len(b) < 8 || b[0] != 1 || b[1] > 15 || len(b) < 8+4*int(b[1]) {
		return "", 0
	}
	var a uint64
	for _, x := range b[2:8] {
		a = a<<8 | uint64(x)
	}
	s := "S-1-" + strconv.FormatUint(a, 10)
	n := 8 + 4*int(b[1])
	for i := 8; i < n; i += 4 {
		s += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[i:])), 10)
	}
	return s, n
}

func ridDi(sid string) int {
	n, _ := strconv.Atoi(sid[strings.LastIndex(sid, "-")+1:])
	return n
}

func guidDi(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	x := []byte{b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6]}
	t := hex.EncodeToString(append(x, b[8:16]...))
	return t[:8] + "-" + t[8:12] + "-" + t[12:16] + "-" + t[16:20] + "-" + t[20:]
}

// oraFile: i centesimi di microsecondo dal 1601 di Windows. Zero e «mai» danno 0.
func oraFile(t string) float64 {
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n <= 116444736000000000 || n >= 1<<62 {
		return 0
	}
	return float64((n - 116444736000000000) / 1e7)
}

func oraScritta(t string) float64 {
	if len(t) < 14 {
		return 0
	}
	x, err := time.Parse("20060102150405", t[:14])
	if err != nil {
		return 0
	}
	return float64(x.Unix())
}

func giorniAD(t string) int {
	n, _ := strconv.ParseInt(t, 10, 64)
	if n == -1<<63 {
		return 0
	}
	return int(-n / 864000000000)
}

// pezziDn divide un nome distinto, rispettando le virgole protette.
func pezziDn(dn string) (l []string) {
	var p strings.Builder
	for i := 0; i < len(dn); i++ {
		switch {
		case dn[i] == '\\' && i+2 < len(dn) && cifraEsa(dn[i+1]) && cifraEsa(dn[i+2]):
			n, _ := strconv.ParseUint(dn[i+1:i+3], 16, 8)
			p.WriteByte(byte(n))
			i += 2
		case dn[i] == '\\' && i+1 < len(dn):
			i++
			p.WriteByte(dn[i])
		case dn[i] == ',':
			l = append(l, p.String())
			p.Reset()
		default:
			p.WriteByte(dn[i])
		}
	}
	return append(l, p.String())
}

func cifraEsa(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func nomeDn(dn string) string {
	_, n, _ := strings.Cut(pezziDn(dn)[0], "=")
	return testoAD(n, 80)
}

func cartellaDn(dn string) string {
	var l []string
	for _, p := range pezziDn(dn)[1:] {
		k, n, _ := strings.Cut(p, "=")
		if strings.EqualFold(k, "DC") {
			break
		}
		l = append([]string{testoAD(n, 80)}, l...)
	}
	return strings.Join(l, " / ")
}

func dnsDn(dn string) string {
	var l []string
	for _, p := range pezziDn(dn) {
		if k, n, _ := strings.Cut(p, "="); strings.EqualFold(k, "DC") {
			l = append(l, n)
		}
	}
	return testoAD(strings.ToLower(strings.Join(l, ".")), 120)
}

// ---- permessi ----

type permessoAD struct {
	tipo, segni byte
	maschera    uint32
	oggetto     string
	sid         string
}

const (
	dirTutto     = 0x10000000
	dirScriviG   = 0x40000000
	dirPermessi  = 0x00040000
	dirPadrone   = 0x00080000
	dirEsteso    = 0x00000100
	dirScriviVal = 0x00000020

	guidCopia      = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
	guidCopiaTutto = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
	guidCambiaPw   = "00299570-246d-11d0-a768-00aa006e0529"
	guidMembri     = "bf9679c0-0de6-11d0-a285-00aa003049e2"
	guidRichiede   = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
)

// permessiAD legge un security descriptor: proprietario e voci che danno un diritto.
func permessiAD(b []byte) (padrone string, l []permessoAD, ok bool) {
	if len(b) < 20 || b[0] != 1 {
		return
	}
	o, d := int(binary.LittleEndian.Uint32(b[4:])), int(binary.LittleEndian.Uint32(b[16:]))
	if o > 0 && o < len(b) {
		padrone, _ = sidDi(b[o:])
	}
	if d <= 0 || d+8 > len(b) {
		return padrone, nil, padrone != ""
	}
	n := int(binary.LittleEndian.Uint16(b[d+4:]))
	for i := d + 8; n > 0; n-- {
		if i+8 > len(b) {
			return padrone, l, false
		}
		k := int(binary.LittleEndian.Uint16(b[i+2:]))
		if k < 8 || i+k > len(b) {
			return padrone, l, false
		}
		v, p := b[i:i+k], permessoAD{tipo: b[i], segni: b[i+1], maschera: binary.LittleEndian.Uint32(b[i+4:])}
		i += k
		q := 8
		if p.tipo == 5 && k >= 12 {
			f := binary.LittleEndian.Uint32(v[8:])
			q = 12
			if f&1 != 0 && len(v) >= q+16 {
				p.oggetto = guidDi(v[q:])
				q += 16
			}
			if f&2 != 0 {
				q += 16
			}
		} else if p.tipo != 0 {
			continue
		}
		if q < len(v) {
			p.sid, _ = sidDi(v[q:])
		}
		if p.sid != "" {
			l = append(l, p)
		}
	}
	return padrone, l, true
}

func (p permessoAD) perSe() bool { return p.segni&8 == 0 } // 8: vale solo per ciò che sta sotto

// poteri: cosa permette di pericoloso.
func (p permessoAD) poteri() (l []string) {
	if p.maschera&dirTutto != 0 || p.maschera&0xF01FF == 0xF01FF && p.oggetto == "" {
		return []string{"full control"}
	}
	if p.maschera&dirPermessi != 0 {
		l = append(l, "change its permissions")
	}
	if p.maschera&dirPadrone != 0 {
		l = append(l, "become its owner")
	}
	if p.maschera&dirEsteso != 0 {
		switch p.oggetto {
		case "":
			l = append(l, "reset its password")
		case guidCambiaPw:
			l = append(l, "reset its password")
		}
	}
	if p.oggetto == guidMembri && p.maschera&dirScriviVal != 0 {
		l = append(l, "add members")
	}
	return
}

func (p permessoAD) esteso(guid string) bool {
	return p.maschera&dirTutto != 0 && p.oggetto == "" || p.maschera&dirEsteso != 0 && (p.oggetto == "" || p.oggetto == guid)
}

// tuttiQuanti: gruppi in cui sta chiunque.
func (g *grezzoAD) tuttiQuanti(sid string) bool {
	return slices.Contains([]string{"S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545", g.sid + "-513", g.sid + "-515"}, sid)
}

// previsto: chi ha per mestiere pieni poteri sul dominio.
func (g *grezzoAD) previsto(sid string) bool {
	if slices.Contains([]string{"S-1-5-18", "S-1-5-9", "S-1-5-10", "S-1-3-0", "S-1-5-32-544", "S-1-5-32-548", "S-1-5-32-549", "S-1-5-32-550", "S-1-5-32-551"}, sid) {
		return true
	}
	r := ridDi(sid)
	return strings.HasPrefix(sid, "S-1-5-21-") && (r == 518 || r == 519 || r == 498 || strings.HasPrefix(sid, g.sid+"-") && (r == 512 || r == 516))
}

var sidNoti = map[string]string{"S-1-1-0": "Everyone", "S-1-5-7": "Anonymous", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users", "S-1-5-18": "SYSTEM",
	"S-1-5-9": "Enterprise Domain Controllers", "S-1-5-4": "Interactive", "S-1-5-17": "IUSR", "S-1-5-10": "Self"}

func (g *grezzoAD) nomeSid(sid string) string {
	return cmp.Or(sidNoti[sid], g.perSid[sid], sid)
}

// ---- sistemi ----

var buildWin = map[int]string{10240: "1507", 10586: "1511", 14393: "1607", 15063: "1703", 16299: "1709", 17134: "1803", 17763: "1809", 18362: "1903", 18363: "1909", 19041: "2004",
	19042: "20H2", 19043: "21H1", 19044: "21H2", 19045: "22H2", 22000: "21H2", 22621: "22H2", 22631: "23H2", 26100: "24H2", 26200: "25H2"}

// fineWin: fine del supporto Microsoft. La prima che combacia vince.
var fineWin = [][2]string{{"windows server 2003", "2015-07-14"}, {"windows server 2008", "2020-01-14"}, {"windows server 2012", "2023-10-10"}, {"windows server 2016", "2027-01-12"},
	{"windows server 2019", "2029-01-09"}, {"windows server 2022", "2031-10-14"}, {"windows server 2025", "2034-10-10"}, {"windows 2000", "2010-07-13"}, {"windows xp", "2014-04-08"},
	{"windows vista", "2017-04-11"}, {"windows 7", "2020-01-14"}, {"windows 8.1", "2023-01-10"}, {"windows 8", "2016-01-12"}, {"windows 10", "2025-10-14"}, {"windows nt", "2004-12-31"}}

var fineLtsc = map[int]string{10240: "2025-10-14", 14393: "2026-10-13", 17763: "2029-01-09", 19044: "2027-01-12"}

var reBuild = regexp.MustCompile(`\((\d+)\)`)

func sistemaAD(nome, versione string, ora time.Time) (string, bool) {
	b, _ := strconv.Atoi(gruppo(reBuild.String(), versione))
	t, l := testoAD(strings.ReplaceAll(nome, "®", ""), 80), strings.ToLower(nome)
	if x := buildWin[b]; x != "" && (strings.Contains(l, "windows 10") || strings.Contains(l, "windows 11")) {
		t += " " + x
	}
	fine := ""
	if strings.Contains(l, "ltsc") || strings.Contains(l, "ltsb") {
		fine = cmp.Or(fineLtsc[b], "2029-01-09")
	} else {
		for _, x := range fineWin {
			if strings.Contains(l, x[0]) {
				fine = x[1]
				break
			}
		}
	}
	return t, fine != "" && fine <= ora.Format("2006-01-02")
}

// ---- lettura ----

type modelloCert struct {
	nome       string
	sceglie    bool // chi lo chiede sceglie per chi
	qualsiasi  bool
	entra      bool
	approva    bool
	pubblicato string // yes, no, vuoto non si sa
	chiede     []string
	modifica   []string
}

type dirittoAD struct {
	su, tipo, sid string
	poteri        []string
}

// grezzoAD è tutto ciò che si è raccolto: da qui si ricavano amministratori e problemi, poi si butta.
type grezzoAD struct {
	*dominioLetto
	base, conf, schema, sid string
	chiLegge                string
	perSid, perDn           map[string]string // → nome da mostrare
	utenti                  map[string]*utenteAD
	computer                map[string]*computerAD
	gruppi                  map[string]*gruppoAD
	diritti                 []dirittoAD
	permessiLetti, oggetti  int
	minimo, storia          int
	blocco, quota           int
	krbtgt                  float64
	ospite, ospiteC         bool
	cestino, sedi, reti     int // -1 non letto
	pso                     int
	heur                    string
	heurLetto               bool
	sysvol                  string
	ombre, conParola        []string
	gmsaAperti, lapsAperti  []string
	lapsC                   bool
	modelli                 []modelloCert
	jolly, zoneAperte       []string
	rodc, dmsa              []string
	entra                   map[string]bool
	mancano                 map[string]bool
}

func (g *grezzoAD) nota(cosa string, err error) {
	g.Note = append(g.Note, cosa+" not read: "+err.Error())
	g.mancano[cosa] = true
}

const massimoAD = 50000

// leggiAD fa il giro completo. passo avanza la barra.
func leggiAD(ctx context.Context, c *clienteLDAP, passo func()) (*grezzoAD, error) {
	g := &grezzoAD{dominioLetto: &dominioLetto{Note: []string{}, Utenti: []*utenteAD{}, Computer: []*computerAD{}, Gruppi: []*gruppoAD{}, Controller: []controllerAD{}, Regole: []coppiaAD{}},
		perSid: map[string]string{}, perDn: map[string]string{}, utenti: map[string]*utenteAD{}, computer: map[string]*computerAD{}, gruppi: map[string]*gruppoAD{},
		cestino: -1, sedi: -1, reti: -1, pso: -1, minimo: -1, blocco: -1, quota: -1, entra: map[string]bool{}, mancano: map[string]bool{}}
	r, err := c.uno(ctx, "", "defaultNamingContext", "configurationNamingContext", "schemaNamingContext", "rootDomainNamingContext", "dnsHostName")
	if err != nil {
		return nil, err
	}
	g.base, g.conf, g.schema = r.t("defaultNamingContext"), r.t("configurationNamingContext"), r.t("schemaNamingContext")
	if g.base == "" || g.conf == "" {
		return nil, errors.New("this server is not a domain controller")
	}
	g.Nome, g.Foresta, g.Da = dnsDn(g.base), dnsDn(r.t("rootDomainNamingContext")), testoAD(r.t("dnsHostName"), 120)
	// un errore del controller su una parte si annota e si va avanti; la linea caduta ferma tutto
	for _, x := range []struct {
		cosa string
		f    func(context.Context, *clienteLDAP) error
	}{
		{"domain", g.leggiDominio}, {"groups", g.leggiGruppi}, {"users", g.leggiUtenti}, {"computers", g.leggiComputer}, {"managed service accounts", g.leggiGestiti},
		{"permissions of folders", g.leggiCartelle}, {"sites", g.leggiSedi}, {"trusts", g.leggiTrust}, {"policies", g.leggiCriteri}, {"DNS zones", g.leggiZone},
		{"certificate templates", g.leggiModelli}, {"forest settings", g.leggiForesta},
	} {
		if err := x.f(ctx, c); err != nil {
			var e erroreLDAP
			if ctx.Err() != nil || !errors.As(err, &e) || x.cosa == "domain" {
				return nil, err
			}
			if !nonCe(err) {
				g.nota(x.cosa, err)
			}
		}
		passo()
	}
	if len(g.Utenti) == 0 && len(g.Computer) == 0 {
		return nil, errors.New("this user cannot read the domain")
	}
	if g.oggetti > 0 && g.permessiLetti*10 < g.oggetti*9 {
		g.Note = append(g.Note, fmt.Sprintf("permissions read on %d objects out of %d", g.permessiLetti, g.oggetti))
		g.mancano["permissions"] = true
	}
	return g, nil
}

func (g *grezzoAD) regola(cosa, valore string) { g.Regole = append(g.Regole, coppiaAD{cosa, valore}) }

func giorniTesto(n int, zero string) string {
	if n <= 0 {
		return zero
	}
	return quanti(n, "day")
}

func quanti(n int, cosa string) string {
	if n != 1 {
		cosa += "s"
	}
	return strconv.Itoa(n) + " " + cosa
}

var livelliAD = map[string]string{"0": "Windows 2000", "1": "Windows 2003 interim", "2": "Windows Server 2003", "3": "Windows Server 2008", "4": "Windows Server 2008 R2",
	"5": "Windows Server 2012", "6": "Windows Server 2012 R2", "7": "Windows Server 2016", "10": "Windows Server 2025"}

func (g *grezzoAD) leggiDominio(ctx context.Context, c *clienteLDAP) error {
	v, err := c.uno(ctx, g.base, "objectSid", "minPwdLength", "pwdHistoryLength", "maxPwdAge", "minPwdAge", "lockoutThreshold", "lockoutDuration", "pwdProperties",
		"ms-DS-MachineAccountQuota", "msDS-Behavior-Version", "nTSecurityDescriptor")
	if err != nil {
		return err
	}
	g.sid, _ = sidDi(v.b("objectSid"))
	g.Livello = livelliAD[v.t("msDS-Behavior-Version")]
	g.minimo, g.storia, g.blocco, g.quota = v.n("minPwdLength"), v.n("pwdHistoryLength"), v.n("lockoutThreshold"), v.n("ms-DS-MachineAccountQuota")
	g.diritto(v, g.base, "domain")
	if g.minimo >= 0 {
		g.regola("Minimum password length", quanti(g.minimo, "character"))
	}
	if n := v.n("pwdProperties"); n >= 0 {
		g.regola("Complex passwords required", map[bool]string{true: "yes", false: "no"}[n&1 != 0])
	}
	g.regola("Passwords expire after", giorniTesto(giorniAD(v.t("maxPwdAge")), "never"))
	if g.storia >= 0 {
		g.regola("Old passwords remembered", strconv.Itoa(g.storia))
	}
	if g.blocco >= 0 {
		t := "never"
		if g.blocco > 0 {
			t = "after " + quanti(g.blocco, "wrong attempt")
			if d, _ := strconv.ParseInt(v.t("lockoutDuration"), 10, 64); d < 0 && d != -1<<63 {
				t += ", for " + quanti(int(-d/600000000), "minute")
			}
		}
		g.regola("Accounts are locked", t)
	}
	if g.quota >= 0 {
		g.regola("Computers any user can add", strconv.Itoa(g.quota))
	}
	if v, err := c.uno(ctx, "CN=AdminSDHolder,CN=System,"+g.base, "nTSecurityDescriptor"); err == nil {
		g.diritto(v, "AdminSDHolder", "adminsdholder")
	} else if !nonCe(err) {
		g.nota("AdminSDHolder permissions", err)
	}
	return nil
}

// diritto tiene i permessi pericolosi dati a chi non ci si aspetta.
func (g *grezzoAD) diritto(v vociLDAP, su, tipo string) []permessoAD {
	g.oggetti++
	_, l, ok := permessiAD(v.b("nTSecurityDescriptor"))
	if !ok {
		return nil
	}
	g.permessiLetti++
	per := map[string][]string{}
	var ordine []string
	for _, p := range l {
		if g.previsto(p.sid) || !p.perSe() && tipo != "folder" {
			continue
		}
		q := p.poteri()
		if tipo == "group" { // un gruppo non ha password; chi può scriverne ogni voce ne cambia anche i membri
			q = slices.DeleteFunc(q, func(t string) bool { return t == "reset its password" })
			if p.oggetto == "" && p.maschera&dirScriviVal != 0 && !slices.Contains(q, "full control") {
				q = append(q, "add members")
			}
		}
		if tipo == "domain" {
			q = slices.DeleteFunc(q, func(t string) bool { return t == "reset its password" && p.oggetto != "" })
			if p.oggetto == guidCopiaTutto && p.maschera&dirEsteso != 0 || p.oggetto == "" && p.maschera&dirEsteso != 0 && len(q) > 0 && q[0] != "full control" {
				q = append(slices.DeleteFunc(q, func(t string) bool { return t == "reset its password" }), "copy every password")
			}
		}
		for _, t := range q {
			if !slices.Contains(per[p.sid], t) {
				if per[p.sid] == nil {
					ordine = append(ordine, p.sid)
				}
				per[p.sid] = append(per[p.sid], t)
			}
		}
	}
	for _, s := range ordine {
		g.diritti = append(g.diritti, dirittoAD{su, tipo, s, per[s]})
	}
	return l
}

func (g *grezzoAD) comune(dn string, v vociLDAP, nome string) oggettoAD {
	o := oggettoAD{dn: strings.ToLower(dn), uac: max(v.n("userAccountControl"), 0), primario: v.n("primaryGroupID"), spn: v.l("servicePrincipalName"),
		delega: v.l("msDS-AllowedToDelegateTo"), adminCount: v.t("adminCount") == "1"}
	o.sid, _ = sidDi(v.b("objectSid"))
	for _, x := range v["sidhistory"] {
		s, _ := sidDi(x)
		o.sidStorici = append(o.sidStorici, s)
	}
	g.perSid[o.sid], g.perDn[o.dn] = nome, nome
	return o
}

func (g *grezzoAD) leggiGruppi(ctx context.Context, c *clienteLDAP) error {
	type lungo struct {
		dn string
		v  vociLDAP
		g  *gruppoAD
	}
	var lunghi []lungo
	err := c.cerca(ctx, g.base, tutto2, fUguale("objectCategory", "group"), []string{"sAMAccountName", "description", "groupType", "member", "objectSid", "nTSecurityDescriptor"}, func(dn string, v vociLDAP) error {
		if len(g.Gruppi) >= massimoAD {
			return nil
		}
		nome := testoAD(v.t("sAMAccountName"), 80)
		x := &gruppoAD{Nome: nome, Descrizione: descrizioneAD(v.t("description")), Cartella: cartellaDn(dn), Tipo: "security", oggettoAD: g.comune(dn, v, nome)}
		if v.n("groupType") >= 0 {
			x.Tipo = "distribution"
		}
		g.diritto(v, nome, "group")
		delete(v, "ntsecuritydescriptor")
		g.Gruppi, g.gruppi[x.dn] = append(g.Gruppi, x), x
		lunghi = append(lunghi, lungo{dn, v, x})
		return nil
	})
	if err != nil {
		return err
	}
	for _, x := range lunghi {
		if err := c.interi(ctx, x.dn, x.v); err != nil {
			var e erroreLDAP
			if !errors.As(err, &e) {
				return err
			}
			g.nota("all the members of "+x.g.Nome, err) // gli altri gruppi si leggono lo stesso
		}
		for _, m := range x.v.l("member") {
			x.g.membri = append(x.g.membri, strings.ToLower(m))
		}
	}
	return nil
}

// bloccatoAD: lockoutTime resta scritto anche a blocco scaduto, fino all'accesso dopo. Se è bloccato adesso lo dice solo il conto fatto dal controller.
func bloccatoAD(v vociLDAP) bool {
	if n := v.n("msDS-User-Account-Control-Computed"); v.ha("msDS-User-Account-Control-Computed") {
		return n&0x10 != 0
	}
	return oraFile(v.t("lockoutTime")) > 0
}

var reServizio = regexp.MustCompile(`(?i)(^|[._-])(svc|srv|service|servizio|sql|backup|veeam|sync|scan(ner)?|ldap|task|batch|app|system)([._-]|\d*$)|^(MSOL_|AAD_|Sync_|IUSR_|IWAM_)`)

func (g *grezzoAD) leggiUtenti(ctx context.Context, c *clienteLDAP) error {
	voci := []string{"sAMAccountName", "displayName", "description", "mail", "department", "userAccountControl", "lastLogon", "lastLogonTimestamp", "pwdLastSet", "whenCreated", "accountExpires",
		"lockoutTime", "msDS-User-Account-Control-Computed", "primaryGroupID", "objectSid", "sIDHistory", "servicePrincipalName", "msDS-AllowedToDelegateTo", "adminCount", "nTSecurityDescriptor"}
	persone := fE(fUguale("objectCategory", "person"), fUguale("objectClass", "user"))
	err := c.cerca(ctx, g.base, tutto2, persone, voci, func(dn string, v vociLDAP) error {
		uac := max(v.n("userAccountControl"), 0)
		if uac&0x800 != 0 { // conto di un altro dominio
			return nil
		}
		nome := testoAD(v.t("sAMAccountName"), 80)
		o := g.comune(dn, v, nome)
		switch {
		case ridDi(o.sid) == 502 && o.sid == g.sid+"-502":
			g.krbtgt = oraFile(v.t("pwdLastSet"))
			return nil
		case strings.HasPrefix(nome, "krbtgt_"):
			return nil
		case o.sid == g.sid+"-501":
			g.ospiteC, g.ospite = true, uac&2 == 0
		}
		if len(g.Utenti) >= massimoAD {
			return nil
		}
		u := &utenteAD{Conto: nome, Nome: testoAD(v.t("displayName"), 100), Descrizione: descrizioneAD(v.t("description")), Posta: testoAD(v.t("mail"), 120), Ufficio: testoAD(v.t("department"), 80),
			Cartella: cartellaDn(dn), Ultimo: max(oraFile(v.t("lastLogon")), oraFile(v.t("lastLogonTimestamp"))), Password: oraFile(v.t("pwdLastSet")), Creato: oraScritta(v.t("whenCreated")),
			Scade: oraFile(v.t("accountExpires")), Spento: uac&2 != 0, NonScade: uac&0x10000 != 0, SenzaParola: uac&0x20 != 0, Bloccato: bloccatoAD(v), oggettoAD: o}
		if u.Nome == u.Conto {
			u.Nome = ""
		}
		if len(o.spn) > 0 {
			u.Servizio = "has a service name"
		} else if reServizio.MatchString(nome) {
			u.Servizio = "from its name"
		}
		g.diritto(v, nome, "user")
		g.Utenti, g.utenti[o.dn] = append(g.Utenti, u), u
		return nil
	})
	if err != nil {
		return err
	}
	// di questi attributi interessa solo se ci sono: il valore non si chiede mai
	soloNomi := func(filtro []byte, f func(u *utenteAD)) error {
		return c.cerca(ctx, g.base, tutto2, fE(persone, filtro), []string{"1.1"}, func(dn string, _ vociLDAP) error {
			if u := g.utenti[strings.ToLower(dn)]; u != nil {
				f(u)
			}
			return nil
		})
	}
	for _, x := range []struct {
		cosa   string
		filtro []byte
		f      func(*utenteAD)
	}{
		{"passwords left in readable fields", fO(fHa("userPassword"), fHa("unixUserPassword"), fHa("msSFU30Password")), func(u *utenteAD) { g.conParola = append(g.conParola, u.Conto) }},
		{"sign-in keys", fHa("msDS-KeyCredentialLink"), func(u *utenteAD) { g.ombre = append(g.ombre, u.Conto) }},
		{"Entra synchronization", fHa("mS-DS-ConsistencyGuid"), func(u *utenteAD) { u.sincronizzato = true }},
	} {
		if err := soloNomi(x.filtro, x.f); err != nil {
			var e erroreLDAP
			if !errors.As(err, &e) {
				return err
			}
			g.nota(x.cosa, err)
		}
	}
	return nil
}

var lapsSegreti = []string{"ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword"}

func (g *grezzoAD) leggiComputer(ctx context.Context, c *clienteLDAP) error {
	// dove stanno le password di LAPS: si legge l'indirizzo della cassaforte per sapere chi ha la chiave, mai il contenuto
	segreti := map[string]string{}
	var nomi [][]byte
	for _, n := range lapsSegreti {
		nomi = append(nomi, fUguale("lDAPDisplayName", n))
	}
	if g.schema != "" {
		err := c.cerca(ctx, g.schema, figli1, fO(nomi...), []string{"lDAPDisplayName", "schemaIDGUID"}, func(_ string, v vociLDAP) error {
			segreti[v.t("lDAPDisplayName")] = guidDi(v.b("schemaIDGUID"))
			return nil
		})
		if err != nil && !nonCe(err) {
			g.nota("LAPS", err)
		}
	}
	g.lapsC = len(segreti) > 0
	ora, adesso := time.Now(), float64(time.Now().Unix())
	return c.cerca(ctx, g.base, tutto2, fUguale("objectCategory", "computer"), []string{"sAMAccountName", "dNSHostName", "operatingSystem", "operatingSystemVersion", "description", "userAccountControl", "lastLogon",
		"lastLogonTimestamp", "pwdLastSet", "whenCreated", "primaryGroupID", "objectSid", "servicePrincipalName", "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity",
		"ms-Mcs-AdmPwdExpirationTime", "msLAPS-PasswordExpirationTime", "nTSecurityDescriptor"}, func(dn string, v vociLDAP) error {
		if len(g.Computer) >= massimoAD {
			return nil
		}
		nome := testoAD(strings.TrimSuffix(v.t("sAMAccountName"), "$"), 80)
		o := g.comune(dn, v, nome)
		x := &computerAD{Nome: nome, Dns: testoAD(v.t("dNSHostName"), 120), Descrizione: descrizioneAD(v.t("description")), Cartella: cartellaDn(dn), Ultimo: max(oraFile(v.t("lastLogon")), oraFile(v.t("lastLogonTimestamp"))),
			Password: oraFile(v.t("pwdLastSet")), Creato: oraScritta(v.t("whenCreated")), Spento: o.uac&2 != 0, Controller: o.uac&0x2000 != 0 || o.primario == 516 || o.primario == 521, oggettoAD: o}
		x.Sistema, x.Vecchio = sistemaAD(v.t("operatingSystem"), v.t("operatingSystemVersion"), ora)
		x.gestito = v.ha("msDS-AllowedToActOnBehalfOfOtherIdentity")
		if t := max(oraFile(v.t("ms-Mcs-AdmPwdExpirationTime")), oraFile(v.t("msLAPS-PasswordExpirationTime"))); t > 0 {
			if x.Laps = "yes"; t < adesso {
				x.Laps = "expired"
			}
		}
		for _, p := range g.diritto(v, nome, "computer") {
			for _, n := range lapsSegreti {
				if q := segreti[n]; q != "" && p.perSe() && p.esteso(q) && g.tuttiQuanti(p.sid) && !slices.Contains(g.lapsAperti, nome) {
					g.lapsAperti = append(g.lapsAperti, nome)
				}
			}
		}
		g.Computer, g.computer[o.dn] = append(g.Computer, x), x
		return nil
	})
}

func (g *grezzoAD) leggiGestiti(ctx context.Context, c *clienteLDAP) error {
	err := c.cerca(ctx, g.base, tutto2, fUguale("objectClass", "msDS-GroupManagedServiceAccount"), []string{"sAMAccountName", "description", "userAccountControl", "lastLogon", "lastLogonTimestamp", "pwdLastSet", "whenCreated",
		"primaryGroupID", "objectSid", "msDS-GroupMSAMembership"}, func(dn string, v vociLDAP) error {
		nome := testoAD(v.t("sAMAccountName"), 80)
		o := g.comune(dn, v, nome)
		o.gestito = true
		u := &utenteAD{Conto: nome, Descrizione: descrizioneAD(v.t("description")), Cartella: cartellaDn(dn), Ultimo: max(oraFile(v.t("lastLogon")), oraFile(v.t("lastLogonTimestamp"))), Password: oraFile(v.t("pwdLastSet")),
			Creato: oraScritta(v.t("whenCreated")), Spento: o.uac&2 != 0, Servizio: "managed service account", oggettoAD: o}
		_, l, _ := permessiAD(v.b("msDS-GroupMSAMembership"))
		for _, p := range l {
			if g.tuttiQuanti(p.sid) && !slices.Contains(g.gmsaAperti, nome) {
				g.gmsaAperti = append(g.gmsaAperti, nome)
			}
		}
		g.Utenti, g.utenti[o.dn] = append(g.Utenti, u), u
		return nil
	})
	if err != nil {
		return err
	}
	return c.cerca(ctx, g.base, tutto2, fUguale("objectClass", "msDS-DelegatedManagedServiceAccount"), []string{"sAMAccountName", "msDS-ManagedAccountPrecededByLink"}, func(dn string, v vociLDAP) error {
		if p := v.t("msDS-ManagedAccountPrecededByLink"); p != "" {
			g.dmsa = append(g.dmsa, testoAD(v.t("sAMAccountName"), 80)+"\x00"+strings.ToLower(p))
		}
		return nil
	})
}

func (g *grezzoAD) leggiCartelle(ctx context.Context, c *clienteLDAP) error {
	return c.cerca(ctx, g.base, tutto2, fUguale("objectCategory", "organizationalUnit"), []string{"ou", "nTSecurityDescriptor"}, func(dn string, v vociLDAP) error {
		g.diritto(v, cartellaDn("x=x,"+dn), "folder")
		return nil
	})
}

func (g *grezzoAD) leggiSedi(ctx context.Context, c *clienteLDAP) error {
	dove := "CN=Sites," + g.conf
	// una parte rifiutata si annota e si va avanti: l'elenco dei controller, in fondo, serve in ogni caso
	parte := func(cosa string, err error) (bool, error) {
		var e erroreLDAP
		if err == nil {
			return true, nil
		} else if ctx.Err() != nil || !errors.As(err, &e) {
			return false, err
		}
		if !nonCe(err) {
			g.nota(cosa, err)
		}
		return false, nil
	}
	i := map[string]int{}
	err := c.cerca(ctx, dove, figli1, fUguale("objectClass", "site"), []string{"cn"}, func(dn string, v vociLDAP) error {
		i[strings.ToLower(dn)] = len(g.Sedi)
		g.Sedi = append(g.Sedi, sedeAD{Nome: testoAD(v.t("cn"), 80)})
		return nil
	})
	lette, err := parte("sites", err)
	if err != nil {
		return err
	}
	if lette {
		g.sedi = len(g.Sedi)
		reti := 0
		err = c.cerca(ctx, "CN=Subnets,"+dove, figli1, fUguale("objectClass", "subnet"), []string{"cn", "siteObject"}, func(_ string, v vociLDAP) error {
			reti++
			n := testoAD(v.t("cn"), 60)
			if k, si := i[strings.ToLower(v.t("siteObject"))]; si {
				g.Sedi[k].Reti = append(g.Sedi[k].Reti, n)
			} else {
				g.Sedi = append(g.Sedi, sedeAD{Nome: "(no site)", Reti: []string{n}})
			}
			return nil
		})
		if si, err := parte("networks of the sites", err); err != nil {
			return err
		} else if si {
			g.reti = reti
		}
	}
	globali := map[string]bool{}
	err = c.cerca(ctx, dove, tutto2, fUguale("objectClass", "nTDSDSA"), []string{"options"}, func(dn string, v vociLDAP) error {
		if n := v.n("options"); n > 0 && n&1 != 0 {
			globali[strings.ToLower(dn[strings.Index(dn, ",")+1:])] = true
		}
		return nil
	})
	if _, err := parte("global catalogs", err); err != nil {
		return err
	}
	sede := map[string]int{}
	err = c.cerca(ctx, dove, tutto2, fUguale("objectClass", "server"), []string{"cn"}, func(dn string, v vociLDAP) error {
		n := strings.ToUpper(testoAD(v.t("cn"), 80))
		p := strings.ToLower(dn)
		for k, j := range i {
			if strings.HasSuffix(p, ",cn=servers,"+k) {
				g.Sedi[j].Controller, sede[n] = append(g.Sedi[j].Controller, n), j
			}
		}
		if globali[p] {
			g.perDn["globale "+n] = "si"
		}
		return nil
	})
	if _, err := parte("sites of the controllers", err); err != nil {
		return err
	}
	ruoli := map[string][]string{}
	for _, x := range [][2]string{{g.base, "PDC emulator"}, {"CN=RID Manager$,CN=System," + g.base, "RID master"}, {"CN=Infrastructure," + g.base, "infrastructure master"}, {g.schema, "schema master"}, {"CN=Partitions," + g.conf, "domain naming master"}} {
		if v, err := c.uno(ctx, x[0], "fSMORoleOwner"); err == nil && v.ha("fSMORoleOwner") {
			if p := pezziDn(v.t("fSMORoleOwner")); len(p) > 1 {
				_, n, _ := strings.Cut(p[1], "=")
				ruoli[strings.ToUpper(n)] = append(ruoli[strings.ToUpper(n)], x[1])
			}
		}
	}
	for _, x := range g.Computer {
		if !x.Controller || x.Spento {
			continue
		}
		n := strings.ToUpper(x.Nome)
		k := controllerAD{Nome: x.Nome, Sistema: x.Sistema, Ruoli: ruoli[n], Lettura: x.primario == 521, Cert: "not known", Accessi: "not read"}
		if j, si := sede[n]; si {
			k.Sede = g.Sedi[j].Nome
		}
		if g.perDn["globale "+n] != "" {
			k.Ruoli = append(k.Ruoli, "global catalog")
		}
		g.Controller = append(g.Controller, k)
	}
	return nil
}

func (g *grezzoAD) leggiTrust(ctx context.Context, c *clienteLDAP) error {
	return c.cerca(ctx, "CN=System,"+g.base, figli1, fUguale("objectClass", "trustedDomain"), []string{"trustPartner", "name", "trustDirection", "trustType", "trustAttributes"}, func(_ string, v vociLDAP) error {
		t := trustAD{Nome: testoAD(cmp.Or(v.t("trustPartner"), v.t("name")), 120), attr: max(v.n("trustAttributes"), 0), Filtro: "on"}
		t.Direzione = map[string]string{"1": "they trust us: our users enter there", "2": "we trust them: their users enter here", "3": "both ways"}[v.t("trustDirection")]
		t.Tipo = map[string]string{"1": "old Windows NT", "2": "Active Directory", "3": "Kerberos, not Windows"}[v.t("trustType")]
		switch {
		case t.attr&0x20 != 0:
			t.Tipo, t.Filtro = "same forest", "not needed"
		case v.t("trustDirection") == "1" || v.t("trustType") == "3": // il filtro lo mette chi si fida: se si fidano solo loro, è dalla loro parte
			if t.Filtro = "not needed"; t.attr&0x8 != 0 {
				t.Tipo = "another forest"
			}
		case t.attr&0x8 != 0:
			t.Tipo = "another forest"
			if t.attr&0x40 != 0 {
				t.Filtro = "off"
			}
		case t.attr&0x4 == 0:
			t.Filtro = "off"
		}
		g.Trust = append(g.Trust, t)
		return nil
	})
}

var reLegame = regexp.MustCompile(`(?i)\[LDAP://([^;\]]+);(\d+)\]`)

func (g *grezzoAD) leggiCriteri(ctx context.Context, c *clienteLDAP) error {
	i := map[string]int{}
	err := c.cerca(ctx, "CN=Policies,CN=System,"+g.base, figli1, fUguale("objectClass", "groupPolicyContainer"), []string{"displayName", "cn", "whenChanged", "flags", "gPCFileSysPath"}, func(dn string, v vociLDAP) error {
		i[strings.ToLower(dn)] = len(g.Criteri)
		s := map[string]string{"1": "user part off", "2": "computer part off", "3": "off"}[v.t("flags")]
		g.Criteri = append(g.Criteri, criterioAD{Nome: testoAD(cmp.Or(v.t("displayName"), v.t("cn")), 120), Modificato: oraScritta(v.t("whenChanged")), Stato: cmp.Or(s, "on"), strada: v.t("gPCFileSysPath")})
		return nil
	})
	if err != nil {
		return err
	}
	lega := func(dn string, v vociLDAP) error {
		for _, m := range reLegame.FindAllStringSubmatch(v.t("gPLink"), -1) {
			if k, si := i[strings.ToLower(m[1])]; si {
				d := cmp.Or(cartellaDn("x=x,"+dn), "whole domain")
				if strings.Contains(strings.ToLower(dn), ",cn=sites,") {
					d = "site " + nomeDn(dn)
				}
				if n, _ := strconv.Atoi(m[2]); n&1 != 0 {
					d += " (link off)"
				}
				g.Criteri[k].Dove = append(g.Criteri[k].Dove, d)
			}
		}
		return nil
	}
	if err := c.cerca(ctx, g.base, tutto2, fHa("gPLink"), []string{"gPLink"}, lega); err != nil {
		return err
	}
	return c.cerca(ctx, "CN=Sites,"+g.conf, figli1, fHa("gPLink"), []string{"gPLink"}, lega)
}

func (g *grezzoAD) leggiZone(ctx context.Context, c *clienteLDAP) error {
	radice := strings.TrimPrefix(g.conf, "CN=Configuration,")
	lette := 0
	var ultimo error
	perIP := map[string][]string{}
	for _, b := range []string{"DC=DomainDnsZones," + g.base, "DC=ForestDnsZones," + radice, "CN=MicrosoftDNS,CN=System," + g.base} {
		var nostra string
		err := c.cerca(ctx, b, tutto2, fUguale("objectClass", "dnsZone"), []string{"name", "dNSProperty", "nTSecurityDescriptor"}, func(dn string, v vociLDAP) error {
			n := testoAD(v.t("name"), 120)
			if n == "RootDNSServers" || strings.HasPrefix(n, "..") {
				return nil
			}
			if strings.EqualFold(n, g.Nome) {
				nostra = dn
			}
			z := zonaAD{Nome: n, Aggiornamenti: "not known"}
			for _, p := range v["dnsproperty"] {
				if len(p) > 20 && binary.LittleEndian.Uint32(p[16:]) == 2 && binary.LittleEndian.Uint32(p) >= 1 {
					if t := []string{"by hand only", "from anyone", "secure only"}; p[20] < 3 {
						z.Aggiornamenti = t[p[20]]
					}
				}
			}
			_, l, _ := permessiAD(v.b("nTSecurityDescriptor"))
			for _, p := range l {
				if p.perSe() && g.tuttiQuanti(p.sid) && (p.maschera&(dirTutto|dirScriviG|dirPermessi|dirPadrone) != 0 || p.maschera&dirScriviVal != 0 && p.oggetto == "") && !slices.Contains(g.zoneAperte, n) {
					g.zoneAperte = append(g.zoneAperte, n)
				}
			}
			g.Zone = append(g.Zone, z)
			return nil
		})
		if err != nil {
			var e erroreLDAP
			if !errors.As(err, &e) {
				return err
			}
			if !nonCe(err) {
				ultimo = err
				continue
			}
			lette++
			continue
		}
		lette++
		if err := c.cerca(ctx, b, tutto2, fE(fUguale("objectClass", "dnsNode"), fUguale("name", "*"), fNon(fUguale("dNSTombstoned", "TRUE"))), []string{"1.1"}, func(dn string, _ vociLDAP) error {
			if p := pezziDn(dn); len(p) > 1 {
				g.jolly = append(g.jolly, "*."+testoAD(strings.TrimPrefix(p[1], "DC="), 120))
			}
			return nil
		}); err != nil {
			return err
		}
		if nostra == "" {
			continue
		}
		if err := c.cerca(ctx, nostra, figli1, fE(fUguale("objectClass", "dnsNode"), fNon(fUguale("dNSTombstoned", "TRUE"))), []string{"name", "dnsRecord"}, func(_ string, v vociLDAP) error {
			for _, r := range v["dnsrecord"] {
				if len(r) == 28 && binary.LittleEndian.Uint16(r[2:]) == 1 {
					ip := netip.AddrFrom4([4]byte(r[24:28])).String()
					if interno(ip) {
						n := strings.ToUpper(v.t("name"))
						perIP[n] = append(perIP[n], ip)
					}
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	for _, x := range g.Computer {
		x.IP = perIP[strings.ToUpper(x.Nome)]
	}
	if lette == 0 && ultimo != nil {
		return ultimo
	}
	return nil
}

func (g *grezzoAD) leggiModelli(ctx context.Context, c *clienteLDAP) error {
	dove := "CN=Public Key Services,CN=Services," + g.conf
	pubblicati, autorita := map[string]bool{}, 0
	err := c.cerca(ctx, "CN=Enrollment Services,"+dove, figli1, fUguale("objectClass", "pKIEnrollmentService"), []string{"cn", "certificateTemplates"}, func(_ string, v vociLDAP) error {
		autorita++
		for _, t := range v.l("certificateTemplates") {
			pubblicati[strings.ToLower(t)] = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	if autorita == 0 {
		return nil // senza un'autorità i modelli non fanno danno
	}
	return c.cerca(ctx, "CN=Certificate Templates,"+dove, figli1, fUguale("objectClass", "pKICertificateTemplate"), []string{"cn", "displayName", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag",
		"msPKI-RA-Signature", "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy", "nTSecurityDescriptor"}, func(_ string, v vociLDAP) error {
		if !pubblicati[strings.ToLower(v.t("cn"))] {
			return nil
		}
		usi := append(v.l("pKIExtendedKeyUsage"), v.l("msPKI-Certificate-Application-Policy")...)
		m := modelloCert{nome: testoAD(cmp.Or(v.t("displayName"), v.t("cn")), 80)}
		m.sceglie = v.n("msPKI-Certificate-Name-Flag")&1 != 0 && v.ha("msPKI-Certificate-Name-Flag")
		m.approva = v.n("msPKI-Enrollment-Flag") > 0 && v.n("msPKI-Enrollment-Flag")&2 != 0 || v.n("msPKI-RA-Signature") > 0
		m.qualsiasi = len(usi) == 0 || slices.Contains(usi, "2.5.29.37.0")
		m.entra = m.qualsiasi || slices.Contains(usi, "1.3.6.1.5.5.7.3.2") || slices.Contains(usi, "1.3.6.1.4.1.311.20.2.2") || slices.Contains(usi, "1.3.6.1.5.2.3.4") // client, smart card, PKINIT
		padrone, l, _ := permessiAD(v.b("nTSecurityDescriptor"))
		if g.tuttiQuanti(padrone) {
			m.modifica = append(m.modifica, g.nomeSid(padrone))
		}
		for _, p := range l {
			if !p.perSe() || !g.tuttiQuanti(p.sid) {
				continue
			}
			if p.esteso(guidRichiede) {
				m.chiede = append(m.chiede, g.nomeSid(p.sid))
			}
			if p.maschera&(dirPermessi|dirPadrone) != 0 || p.oggetto == "" && p.maschera&(dirTutto|dirScriviG|dirScriviVal) != 0 {
				m.modifica = append(m.modifica, g.nomeSid(p.sid))
			}
		}
		g.modelli = append(g.modelli, m)
		return nil
	})
}

func (g *grezzoAD) leggiForesta(ctx context.Context, c *clienteLDAP) error {
	prova := func(cosa string, err error) error {
		var e erroreLDAP
		if err == nil || nonCe(err) {
			return nil
		}
		if errors.As(err, &e) {
			g.nota(cosa, err)
			return nil
		}
		return err
	}
	v, err := c.uno(ctx, "CN=Partitions,"+g.conf, "msDS-EnabledFeature")
	if err == nil {
		g.cestino = 0
		for _, x := range v.l("msDS-EnabledFeature") {
			if strings.Contains(strings.ToLower(x), "recycle bin") {
				g.cestino = 1
			}
		}
		g.regola("Recycle bin of the domain", map[int]string{0: "off", 1: "on"}[g.cestino])
	} else if err := prova("recycle bin", err); err != nil {
		return err
	}
	if v, err = c.uno(ctx, "CN=Directory Service,CN=Windows NT,CN=Services,"+g.conf, "dSHeuristics"); err == nil {
		g.heur, g.heurLetto = v.t("dSHeuristics"), true
	} else if err := prova("directory settings", err); err != nil {
		return err
	}
	if v, err = c.uno(ctx, "CN=DFSR-GlobalSettings,CN=System,"+g.base, "msDFSR-Flags"); err == nil {
		if g.sysvol = "migrating"; v.n("msDFSR-Flags") == 48 {
			g.sysvol = "dfsr"
		}
	} else if nonCe(err) {
		err = c.cerca(ctx, "CN=File Replication Service,CN=System,"+g.base, tutto2, fUguale("objectClass", "nTFRSReplicaSet"), []string{"cn"}, func(string, vociLDAP) error { g.sysvol = "frs"; return nil })
		if err := prova("policy replication", err); err != nil {
			return err
		}
	} else if err := prova("policy replication", err); err != nil {
		return err
	}
	// senza diritti la ricerca torna vuota, non un errore: se non se ne trovano non si conclude niente
	n := 0
	var regole []string
	err = c.cerca(ctx, "CN=Password Settings Container,CN=System,"+g.base, tutto2, fUguale("objectClass", "msDS-PasswordSettings"), []string{"cn", "msDS-MinimumPasswordLength"}, func(_ string, v vociLDAP) error {
		n++
		t := testoAD(v.t("cn"), 60)
		if l := v.t("msDS-MinimumPasswordLength"); l != "" {
			t += ", at least " + l + " characters"
		}
		regole = append(regole, t)
		return nil
	})
	if err := prova("password rules for single groups", err); err != nil {
		return err
	}
	if g.pso = n; n > 0 {
		g.regola("Password rules for single groups", strings.Join(regole, "; "))
	}
	err = c.cerca(ctx, g.base, tutto2, fE(fUguale("objectCategory", "computer"), fUguale("primaryGroupID", "521")), []string{"sAMAccountName", "msDS-RevealOnDemandGroup", "msDS-NeverRevealGroup"}, func(_ string, v vociLDAP) error {
		t := testoAD(strings.TrimSuffix(v.t("sAMAccountName"), "$"), 80)
		if !v.ha("msDS-NeverRevealGroup") {
			t += "\x00"
		}
		for _, d := range v.l("msDS-RevealOnDemandGroup") {
			t += "\x00" + strings.ToLower(d)
		}
		g.rodc = append(g.rodc, t)
		return nil
	})
	return prova("read-only controllers", err)
}

// ultimiAccessi chiede a ogni altro controller: ognuno sa solo degli accessi fatti da lui. Si entra sempre con NTLM, la password non esce dal computer.
func (g *grezzoAD) ultimiAccessi(ctx context.Context, host, ut, pw string, passo func()) {
	ris := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, rete, _ string) (net.Conn, error) {
		return allaccia(ctx, "tcp4", net.JoinHostPort(host, "53"), 4*time.Second)
	}}
	var m sync.Mutex
	var w squadra
	posti := make(chan struct{}, 4)
	for i := range g.Controller {
		k := &g.Controller[i]
		var x *computerAD
		for _, c := range g.Computer {
			if c.Nome == k.Nome {
				x = c
			}
		}
		w.Go(func() {
			defer passo()
			posti <- struct{}{}
			defer func() { <-posti }()
			if strings.EqualFold(strings.Split(g.Da, ".")[0], k.Nome) {
				k.IP, k.Accessi = host, "read"
			} else {
				ip := ""
				if a, err := ris.LookupNetIP(ctx, "ip4", cmp.Or(x.Dns, k.Nome+"."+g.Nome)); err == nil {
					for _, y := range a {
						if t := y.Unmap().String(); ip == "" && interno(t) {
							ip = t
						}
					}
				}
				if ip == "" && len(x.IP) > 0 {
					ip = x.IP[0]
				}
				if k.IP = ip; ip == "" {
					k.Accessi = "address not found"
				} else if l, err := accessiDa(ctx, ip, ut, pw, g.base); err != nil {
					k.Accessi = testoAD(err.Error(), 120)
				} else {
					k.Accessi = "read"
					m.Lock()
					for dn, t := range l {
						if u := g.utenti[dn]; u != nil {
							u.Ultimo = max(u.Ultimo, t)
						} else if c := g.computer[dn]; c != nil {
							c.Ultimo = max(c.Ultimo, t)
						}
					}
					m.Unlock()
				}
			}
			if k.IP != "" {
				k.Cert = haCertificato(ctx, k.IP)
			}
		})
	}
	w.Wait()
	var muti []string
	for _, k := range g.Controller {
		if k.Accessi != "read" {
			muti = append(muti, k.Nome+" ("+k.Accessi+")")
		}
	}
	if len(muti) > 0 {
		g.Note = append(g.Note, "last sign-ins not read from "+strings.Join(muti, ", ")+": the dates may be up to 14 days late")
	}
}

func accessiDa(ctx context.Context, ip, ut, pw, base string) (map[string]float64, error) {
	c, err := apriLDAP(ctx, ip, "")
	if err != nil {
		return nil, err
	}
	defer c.chiudi()
	if err := c.entra(ut, pw, ""); err != nil {
		return nil, err
	}
	l := map[string]float64{}
	return l, c.cerca(ctx, base, tutto2, fE(fUguale("objectClass", "user"), fHa("lastLogon")), []string{"lastLogon"}, func(dn string, v vociLDAP) error {
		if t := oraFile(v.t("lastLogon")); t > 0 {
			l[strings.ToLower(dn)] = t
		}
		return nil
	})
}

func haCertificato(ctx context.Context, ip string) string {
	c, err := allaccia(ctx, "tcp4", net.JoinHostPort(ip, portaLDAPS), 4*time.Second)
	var lento net.Error
	if errors.As(err, &lento) && lento.Timeout() {
		return "not known" // un firewall in mezzo non dice niente del certificato
	}
	if err != nil {
		return "no"
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(6 * time.Second))
	// anche le cifrature ritirate: un controller vecchio può avere il certificato e parlare solo quelle
	if err := tls.Client(c, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: ogniCifratura()}).HandshakeContext(ctx); err == nil {
		return "yes"
	} else if errors.As(err, &lento) && lento.Timeout() {
		return "not known"
	}
	return "no"
}

// ---- dal pulsante ----

// presentaAD dice con chi si sta per parlare, prima di chiedere la password.
func presentaAD(x string) (map[string]any, error) {
	h, _, err := indirizzoPx(x, portaLDAPS)
	if err != nil {
		return nil, err
	}
	ctx, basta := context.WithTimeout(context.Background(), 25*time.Second)
	defer basta()
	vecchia, nota := impronteNote()[net.JoinHostPort(h, portaLDAPS)]
	i, err := improntaPx(ctx, h, portaLDAPS, false)
	if err != nil {
		c, e := allaccia(ctx, "tcp4", net.JoinHostPort(h, portaLDAP), 5*time.Second)
		if e != nil {
			return nil, fmt.Errorf("%s does not answer as a domain controller (ports %s and %s)", h, portaLDAPS, portaLDAP)
		}
		c.Close()
		stato := "senza"
		if nota {
			stato = "sparita"
		}
		return map[string]any{"tls": "", "stato": stato}, nil
	}
	stato := "new"
	if nota {
		if stato = "same"; vecchia.Tls != i.Tls {
			stato = "changed"
		}
	}
	return map[string]any{"tls": i.Tls, "stato": stato}, nil
}

func (s *sessione) leggiDominio(q domandaPx) error {
	h, _, err := indirizzoPx(q.Indirizzo, portaLDAPS)
	if err != nil {
		return err
	}
	ut := strings.TrimSpace(q.Utente)
	if ut == "" || q.Password == "" { // con la password vuota un controller fa entrare come anonimo
		return errors.New("enter user and password")
	}
	con := "LDAP, read only"
	if q.Dentro {
		con += ", and remote management"
	}
	s.Lock()
	defer s.Unlock()
	if err := s.prontoPerPx(); err != nil {
		return err
	}
	s.comincia(controllo{Cosa: "Read Active Directory", Dove: h, Con: con, Quanti: 13}, func(ctx context.Context, a *attivita, st *stato) error {
		c, err := apriLDAP(ctx, h, q.Tls)
		if err != nil {
			return err
		}
		defer c.chiudi()
		ferma := context.AfterFunc(ctx, func() { c.conn.Close() })
		defer ferma()
		v, err := c.uno(ctx, "", "defaultNamingContext")
		if err != nil || !v.ha("defaultNamingContext") {
			return errors.New("this server is not a domain controller")
		}
		if err := c.entra(ut, q.Password, dnsDn(v.t("defaultNamingContext"))); err != nil {
			return err
		}
		if q.Tls != "" {
			ricordaImpronta(net.JoinHostPort(h, portaLDAPS), impronte{Tls: q.Tls})
		}
		passo := func() {
			s.Lock()
			a.Fatti++
			s.Unlock()
		}
		g, err := leggiAD(ctx, c, passo)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return err
		}
		s.Lock()
		a.Quanti = 12 + max(len(g.Controller), 1)
		if q.Dentro {
			a.Quanti += len(g.Controller)
		}
		s.Unlock()
		g.chiLegge = ut
		if _, n, si := strings.Cut(ut, `\`); si {
			g.chiLegge = n
		}
		g.chiLegge, _, _ = strings.Cut(g.chiLegge, "@")
		g.ultimiAccessi(ctx, h, ut, q.Password, passo)
		if err := ctx.Err(); err != nil {
			return err
		}
		g.Ora, g.Indirizzo = float64(time.Now().Unix()), h
		if q.Dentro {
			g.dentroTutti(ctx, ut, q.Password, passo)
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		out := g.concludi()
		st.Lock()
		st.segna(out.Ora)
		st.S.Dominio.metti(out.Nome, out)
		st.Unlock()
		s.Lock()
		a.Trovati, a.nota = len(out.Problemi), strings.Join(out.Note, "; ")
		s.Unlock()
		return nil
	})
	return nil
}
