package main

// Chi comanda in un dominio, e passando da dove; e i problemi che si ricavano da ciò che si è letto.
// Le regole vengono dal controllo di salute di Active Directory già provato altrove. Quelle che chiedono di entrare nel controller qui non ci sono.

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

type nodoAdmin struct {
	Nome   string `json:"nome"`
	Cosa   string `json:"cosa,omitempty"`
	Quanti int    `json:"quanti"`
	Dentro int    `json:"dentro,omitempty"` // gruppi di passaggio: quanto sono lontani dai gruppi di amministratori
	Senza  bool   `json:"senza,omitempty"`  // diritti dati senza passare da un gruppo
}

type contoAdmin struct {
	Conto       string     `json:"conto"`
	Nome        string     `json:"nome,omitempty"`
	Tipo        string     `json:"tipo"` // user, computer, service, unknown
	Di          []string   `json:"di"`
	Vie         [][]string `json:"vie"`
	Ultimo      float64    `json:"ultimo,omitempty"`
	Password    float64    `json:"password,omitempty"`
	Spento      bool       `json:"spento,omitempty"`
	NonScade    bool       `json:"non_scade,omitempty"`
	Servizio    string     `json:"servizio,omitempty"`
	Fermo       bool       `json:"fermo,omitempty"` // non si usa più
	Controllare []string   `json:"controllare,omitempty"`
	Puo         string     `json:"puo"`
	Fare        string     `json:"fare,omitempty"`
	Altri       []string   `json:"altri,omitempty"`
}

type mappaAdmin struct {
	Conti    []contoAdmin `json:"conti"`
	Passaggi []nodoAdmin  `json:"passaggi"`
	Gruppi   []nodoAdmin  `json:"gruppi"`
	Archi    [][2]string  `json:"archi"` // a0→g1: conti a, passaggi m, gruppi g
}

type problemaAD struct {
	ID    string   `json:"id"`
	Grave int      `json:"grave"` // 3 alto, 2 medio, 1 basso, 0 da guardare
	Testo string   `json:"testo"`
	Nomi  []string `json:"nomi,omitempty"`
	N     int      `json:"n"`
	Fare  string   `json:"fare"`
}

const (
	giornoS   = 86400.0
	fermoDopo = 90 * giornoS
)

// gruppiForti in ordine di forza: si riconoscono dal numero, che non cambia con la lingua.
var gruppiForti = []struct {
	rid       int
	cosa, puo string
}{
	{519, "controls every domain", "Everything, in every domain of the forest"},
	{518, "should be empty", "Change the structure of the whole forest"},
	{512, "controls the whole domain", "Everything, on every computer of the domain"},
	{544, "controls the controllers", "Everything on the domain controllers, and so on the domain"},
	{551, "can copy every password", "Copy the files of a controller, with every password of the domain"},
	{548, "should be empty", "Create and change most users and groups"},
	{549, "can take over a controller", "Change services and files on the domain controllers"},
	{550, "should be empty", "Install drivers on the domain controllers"},
	{0, "can take over a controller", "Run programs on a domain controller, through the DNS service"}, // DnsAdmins non ha un numero fisso
	{520, "can create policies", "Create policies that act on computers and users"},
}

func (g *grezzoAD) numero(x *gruppoAD) int {
	r := ridDi(x.sid)
	if strings.HasPrefix(x.sid, "S-1-5-32-") || strings.HasPrefix(x.sid, g.sid+"-") && r < 1000 {
		return r
	}
	if strings.EqualFold(x.Nome, "DnsAdmins") {
		return 0
	}
	return -1
}

func (g *grezzoAD) perNumero(n int) *gruppoAD {
	for _, x := range g.Gruppi {
		if g.numero(x) == n {
			return x
		}
	}
	return nil
}

const senzaGruppo = "*"

func (g *grezzoAD) amministratori() *mappaAdmin {
	m := &mappaAdmin{Conti: []contoAdmin{}, Passaggi: []nodoAdmin{}, Gruppi: []nodoAdmin{}, Archi: [][2]string{}}
	// il gruppo primario non compare fra i membri: si aggiunge
	primari := map[int][]string{}
	for _, u := range g.Utenti {
		primari[u.primario] = append(primari[u.primario], u.dn)
	}
	for _, c := range g.Computer {
		primari[c.primario] = append(primari[c.primario], c.dn)
	}
	membri := func(dn string) []string {
		x := g.gruppi[dn]
		if x == nil {
			return nil
		}
		l := slices.Clone(x.membri)
		if r := ridDi(x.sid); strings.HasPrefix(x.sid, g.sid+"-") && r != 513 && r != 515 {
			for _, d := range primari[r] {
				if !slices.Contains(l, d) {
					l = append(l, d)
				}
			}
		}
		return l
	}
	var forti []string
	posto := map[string]int{}
	for i, f := range gruppiForti {
		if x := g.perNumero(f.rid); x != nil {
			x.Admin = true
			posto[x.dn] = i
			forti = append(forti, x.dn)
		}
	}
	// chi ha diritti sul dominio intero senza stare in un gruppo di amministratori
	perSid := map[string]string{}
	for dn, u := range g.utenti {
		perSid[u.sid] = dn
	}
	for dn, c := range g.computer {
		perSid[c.sid] = dn
	}
	for dn, x := range g.gruppi {
		perSid[x.sid] = dn
	}
	var senza []string
	poteri := map[string]string{}
	for _, d := range g.diritti {
		if d.tipo != "domain" || g.tuttiQuanti(d.sid) || !slices.ContainsFunc(d.poteri, func(p string) bool { return p != "reset its password" && p != "add members" }) {
			continue
		}
		dn := cmp.Or(perSid[d.sid], "cn="+strings.ToLower(d.sid)+",cn=foreignsecurityprincipals")
		senza = append(senza, dn)
		poteri[dn] = strings.Join(d.poteri, ", ")
	}
	if len(senza) > 0 {
		forti = append(forti, senzaGruppo)
	}
	figli := func(dn string) []string {
		if dn == senzaGruppo {
			return senza
		}
		return membri(dn)
	}
	forte := func(dn string) bool { _, si := posto[dn]; return si }

	vie := map[string]map[string][]string{} // conto → gruppo → gruppi attraversati
	nidi := map[string][]string{}           // gruppo forte → gruppi forti che contiene
	lontano := map[string]int{}
	archi := map[[2]string]bool{}
	for _, f := range forti {
		pre, giro := map[string]string{f: ""}, []string{f}
		for len(giro) > 0 {
			cur := giro[0]
			giro = giro[1:]
			for _, d := range figli(cur) {
				if g.gruppi[d] != nil {
					if forte(d) {
						nidi[f] = append(nidi[f], d)
						continue
					}
					archi[[2]string{d, cur}] = true
					if _, si := pre[d]; !si {
						pre[d] = cur
						n := 1
						if cur != f {
							n = lontano[cur] + 1
						}
						if lontano[d] == 0 || n < lontano[d] {
							lontano[d] = n
						}
						giro = append(giro, d)
					}
					continue
				}
				archi[[2]string{d, cur}] = true
				if vie[d] == nil {
					vie[d] = map[string][]string{}
				}
				if _, si := vie[d][f]; !si {
					l := []string{}
					for x := cur; x != f; x = pre[x] {
						l = append(l, g.gruppi[x].Nome)
					}
					vie[d][f] = l
				}
			}
		}
	}
	// chi sta in un gruppo forte sta anche in quelli che lo contengono
	tutti := func(f string) map[string]bool {
		visti, out := map[string]bool{}, map[string]bool{}
		var v func(string)
		v = func(x string) {
			if visti[x] {
				return
			}
			visti[x] = true
			for c, p := range vie {
				if _, si := p[x]; si {
					out[c] = true
				}
			}
			for _, y := range nidi[x] {
				v(y)
			}
		}
		v(f)
		return out
	}
	nomeF := func(f string) string {
		if f == senzaGruppo {
			return "Rights without a group"
		}
		return g.gruppi[f].Nome
	}
	di := map[string][]string{}
	for _, f := range forti {
		l := tutti(f)
		for c := range l {
			di[c] = append(di[c], f)
		}
		n := nodoAdmin{Nome: nomeF(f), Quanti: len(l), Cosa: "can change or copy the domain", Senza: f == senzaGruppo}
		if f != senzaGruppo {
			n.Cosa = gruppiForti[posto[f]].cosa
		}
		m.Gruppi = append(m.Gruppi, n)
	}
	adesso := g.Ora
	for _, c := range slices.Sorted(maps.Keys(vie)) {
		x := contoAdmin{Tipo: "unknown", Vie: [][]string{}}
		var altri []string
		creato := 0.0
		if u := g.utenti[c]; u != nil {
			u.Admin = true
			x.Conto, x.Nome, x.Tipo, x.Ultimo, x.Password, x.Spento, x.NonScade, x.Servizio, altri, creato = u.Conto, u.Nome, "user", u.Ultimo, u.Password, u.Spento, u.NonScade, u.Servizio, u.Gruppi, u.Creato
			if u.Servizio != "" {
				x.Tipo = "service"
			}
			if u.SenzaParola {
				x.Controllare = append(x.Controllare, "no password required")
			}
		} else if k := g.computer[c]; k != nil {
			x.Conto, x.Tipo, x.Ultimo, x.Password, x.Spento, creato = k.Nome, "computer", k.Ultimo, k.Password, k.Spento, k.Creato
			if !k.Controller {
				x.Controllare = append(x.Controllare, "a computer, not a person")
			}
		} else {
			s := strings.ToUpper(nomeDn(c))
			x.Conto = g.nomeSid(s)
			x.Controllare = append(x.Controllare, "not in this domain: check who it is")
		}
		for _, f := range forti {
			if slices.Contains(di[c], f) {
				x.Di = append(x.Di, nomeF(f))
				if x.Puo == "" {
					if f == senzaGruppo {
						x.Puo = "On the whole domain: " + cmp.Or(poteri[c], "rights given to one of its groups")
					} else {
						x.Puo = gruppiForti[posto[f]].puo
					}
				}
			}
			if v, si := vie[c][f]; si {
				x.Vie = append(x.Vie, append(slices.Clone(v), nomeF(f)))
			}
		}
		for _, a := range altri {
			if !slices.Contains(x.Di, a) {
				x.Altri = append(x.Altri, a)
			}
		}
		indiretta := slices.ContainsFunc(x.Vie, func(v []string) bool { return len(v) > 1 })
		fermo := x.Tipo != "unknown" && adesso-cmp.Or(x.Ultimo, creato, adesso) > fermoDopo
		x.Fermo = fermo
		if x.Spento {
			x.Controllare = append(x.Controllare, "disabled, still in the group")
		} else if fermo {
			x.Controllare = append(x.Controllare, "unused")
		}
		if indiretta && len(x.Controllare) > 0 {
			x.Controllare = append(x.Controllare, "not evident")
		}
		if !x.Spento && x.Password > 0 && adesso-x.Password > 365*giornoS && x.Tipo != "computer" {
			x.Controllare = append(x.Controllare, "old password")
		}
		dove := "the group"
		if len(x.Vie) > 0 && len(x.Vie[0]) > 0 {
			dove = x.Vie[0][0]
		}
		switch {
		case x.Spento:
			x.Fare = "Remove it from " + dove + "."
		case fermo:
			x.Fare = "Remove it from " + dove + ". If nobody needs it any more, disable it."
		case x.Tipo == "service":
			x.Fare = "Check if the program really needs these rights: usually a few precise ones are enough. Long random password, or a managed service account."
		case x.Tipo == "computer" && len(x.Controllare) > 0:
			x.Fare = "Whoever controls that computer has these rights: remove it from " + dove + "."
		case slices.Contains(x.Controllare, "old password"):
			x.Fare = "Change the password."
		case x.Tipo == "unknown":
			x.Fare = "Find out who it is, and remove it if it is not needed."
		}
		m.Conti = append(m.Conti, x)
	}
	// id per il disegno, solo per i passaggi che portano a qualcuno
	id := map[string]string{}
	for i, c := range slices.Sorted(maps.Keys(vie)) {
		id[c] = fmt.Sprintf("a%d", i)
	}
	for i, f := range forti {
		id[f] = fmt.Sprintf("g%d", i)
	}
	porta := func(x string) map[string]bool { // ogni gruppo si guarda una volta: seguendo ogni strada, gruppi molto annidati non finivano più
		u, visti := map[string]bool{}, map[string]bool{x: true}
		for giro := []string{x}; len(giro) > 0; {
			cur := giro[0]
			giro = giro[1:]
			for _, d := range membri(cur) {
				if vie[d] != nil {
					u[d] = true
				} else if g.gruppi[d] != nil && !forte(d) && !visti[d] {
					visti[d] = true
					giro = append(giro, d)
				}
			}
		}
		return u
	}
	for _, x := range slices.SortedFunc(maps.Keys(lontano), func(a, b string) int { return cmp.Or(lontano[a]-lontano[b], strings.Compare(a, b)) }) {
		u := porta(x)
		if len(u) == 0 {
			continue
		}
		id[x] = fmt.Sprintf("m%d", len(m.Passaggi))
		m.Passaggi = append(m.Passaggi, nodoAdmin{Nome: g.gruppi[x].Nome, Quanti: len(u), Dentro: lontano[x]})
	}
	for a := range archi {
		if id[a[0]] != "" && id[a[1]] != "" {
			m.Archi = append(m.Archi, [2]string{id[a[0]], id[a[1]]})
		}
	}
	slices.SortFunc(m.Archi, func(x, y [2]string) int { return cmp.Or(strings.Compare(x[0], y[0]), strings.Compare(x[1], y[1])) })
	return m
}

// Una password scritta nella descrizione non entra in Sonar: al suo posto resta solo l'avviso.
// Si nasconde con manica larga (anche «password Estate24»); il problema si segnala solo quando è evidente.
var (
	reParolaScritta = regexp.MustCompile(`(?i)\b(password|passwd|passw|psw|pwd|pw|parola|pass)\s*[:=]`)
	reParolaForse   = regexp.MustCompile(`(?i)(password|passwd|passw|psw|pwd|\bpw\b|parola d|\bpass\b)`)
)

const (
	descrizioneParola = "(not saved: it looks like it contains a password)"
	descrizioneForse  = "(not saved: it may contain a password)"
)

func descrizioneAD(s string) string {
	switch {
	case reParolaScritta.MatchString(s):
		return descrizioneParola
	case reParolaForse.MatchString(s):
		return descrizioneForse
	}
	return testoAD(s, 200)
}

// concludi ricava gruppi, amministratori e problemi.
func (g *grezzoAD) concludi() *dominioLetto {
	for _, x := range g.Gruppi {
		for _, m := range x.membri {
			n := g.perDn[m]
			if n == "" {
				n = g.nomeSid(strings.ToUpper(nomeDn(m)))
				if !strings.HasPrefix(strings.ToUpper(nomeDn(m)), "S-1-") {
					n = nomeDn(m)
				}
			}
			x.Membri = append(x.Membri, n)
			if u := g.utenti[m]; u != nil {
				u.Gruppi = append(u.Gruppi, x.Nome)
			}
		}
		slices.Sort(x.Membri)
		x.Quanti = len(x.Membri)
		x.Membri = x.Membri[:min(len(x.Membri), 2000)]
	}
	perSid := map[string]*gruppoAD{}
	for _, x := range g.Gruppi {
		perSid[x.sid] = x
	}
	for _, u := range g.Utenti {
		slices.Sort(u.Gruppi)
		if x := perSid[fmt.Sprintf("%s-%d", g.sid, u.primario)]; x != nil {
			u.Gruppi = append(u.Gruppi, x.Nome)
		}
	}
	// i gruppi predefiniti contano i membri come gli altri, ma quelli primari non sono nell'elenco
	for _, r := range []int{513, 515} {
		if x := g.perNumero(r); x != nil {
			for _, u := range g.Utenti {
				if u.primario == r {
					x.Quanti++
				}
			}
			for _, c := range g.Computer {
				if c.primario == r {
					x.Quanti++
				}
			}
		}
	}
	g.Admin = g.amministratori()
	g.problemi()
	slices.SortFunc(g.Utenti, func(a, b *utenteAD) int { return strings.Compare(strings.ToLower(a.Conto), strings.ToLower(b.Conto)) })
	slices.SortFunc(g.Computer, func(a, b *computerAD) int { return strings.Compare(strings.ToLower(a.Nome), strings.ToLower(b.Nome)) })
	slices.SortFunc(g.Gruppi, func(a, b *gruppoAD) int { return strings.Compare(strings.ToLower(a.Nome), strings.ToLower(b.Nome)) })
	return g.dominioLetto
}

func (g *grezzoAD) problemi() {
	punti := map[byte]int{}
	// asse: s igiene, p privilegi, t fiducia, a configurazione. Il punteggio è quello dell'asse messo peggio.
	p := func(id string, asse byte, quanto, grave int, testo string, nomi []string, n int, fare string) {
		if n == 0 {
			return
		}
		slices.Sort(nomi)
		g.Problemi = append(g.Problemi, problemaAD{id, grave, testo, nomi[:min(len(nomi), 300)], n, fare})
		punti[asse] += quanto
	}
	elenco := func(id string, asse byte, quanto, grave int, testo string, nomi []string, fare string) {
		p(id, asse, quanto, grave, testo, nomi, len(nomi), fare)
	}
	ora := g.Ora
	fa := func(t float64) int { return int((ora - t) / giornoS) }
	utenti := func(f func(*utenteAD) bool) (l []string) {
		for _, u := range g.Utenti {
			if !u.gestito && f(u) {
				l = append(l, u.Conto)
			}
		}
		return
	}
	accesi := func(f func(*utenteAD) bool) []string {
		return utenti(func(u *utenteAD) bool { return !u.Spento && f(u) })
	}
	computer := func(f func(*computerAD) bool) (l []string) {
		for _, c := range g.Computer {
			if !c.Spento && f(c) {
				l = append(l, c.Nome)
			}
		}
		return
	}
	fermo := func(ultimo, creato float64) bool { return ora-cmp.Or(ultimo, creato, ora) > fermoDopo }
	conti := func(f func(*contoAdmin) bool) (l []string) {
		for i := range g.Admin.Conti {
			if f(&g.Admin.Conti[i]) {
				l = append(l, g.Admin.Conti[i].Conto)
			}
		}
		return
	}
	nome := func(n int) string {
		if x := g.perNumero(n); x != nil {
			return x.Nome
		}
		return "\x00"
	}
	dentro := func(n int) func(*contoAdmin) bool {
		t := nome(n)
		return func(c *contoAdmin) bool { return !c.Spento && slices.Contains(c.Di, t) }
	}
	capi := conti(func(c *contoAdmin) bool { return c.Tipo != "computer" && dentro(512)(c) })
	capo := func(u *utenteAD) bool { return slices.Contains(capi, u.Conto) }

	// --- amministratori ---
	elenco("admin-unused", 'p', 0, 3, "Unused accounts with administrator rights", conti(func(c *contoAdmin) bool { return !c.Spento && c.Fermo && c.Tipo != "computer" }), "Remove them from the administrator groups, then disable them")
	if len(capi) > 5 {
		p("domain-admins-count", 'p', 15, 2, "Too many accounts control the whole domain", capi, len(capi), "Keep at most five; give the others only the rights they need")
	}
	elenco("admin-password-age", 'p', 20, 2, "Administrators with a password older than one year", accesi(func(u *utenteAD) bool { return u.Admin && u.Password > 0 && fa(u.Password) > 365 }), "Change them")
	elenco("unconstrained-delegation", 'p', 30, 3, "They can act as any user who connects to them",
		append(accesi(func(u *utenteAD) bool { return u.uac&0x80000 != 0 }), computer(func(c *computerAD) bool { return !c.Controller && c.uac&0x80000 != 0 })...), "Turn off “Trust this computer for delegation to any service”, or limit it to precise services")
	elenco("kerberoast", 'p', 15, 3, "Service accounts whose password can be attacked offline", accesi(func(u *utenteAD) bool { return len(u.spn) > 0 }), "Long random password, or a managed service account")
	elenco("constrained-delegation", 'p', 20, 2, "They can act as other users towards some services",
		append(accesi(func(u *utenteAD) bool { return len(u.delega) > 0 }), computer(func(c *computerAD) bool { return len(c.delega) > 0 })...), "Check that each service listed is still needed")
	elenco("protocol-transition", 'p', 25, 3, "They can act as other users without knowing their password",
		append(accesi(func(u *utenteAD) bool { return u.uac&0x1000000 != 0 }), computer(func(c *computerAD) bool { return c.uac&0x1000000 != 0 })...), "Choose “Use Kerberos only” in the delegation settings")
	elenco("rbcd", 'p', 30, 3, "Computers that accept users vouched for by another account", computer(func(c *computerAD) bool { return c.gestito }), "Check who set it up; clear it if nobody knows")
	elenco("admincount", 'p', 15, 2, "Former administrators, still treated as administrators", accesi(func(u *utenteAD) bool { return u.adminCount && !u.Admin }), "Clear adminCount and turn permission inheritance back on")
	if x := g.perNumero(525); x != nil && len(capi) > 0 {
		dn := map[string]bool{}
		for _, m := range x.membri {
			dn[m] = true
		}
		if l := accesi(func(u *utenteAD) bool { return capo(u) && !dn[u.dn] && u.Servizio == "" }); len(x.membri) == 0 {
			p("protected-users-empty", 'p', 10, 1, "The group Protected Users is empty", l, max(len(l), 1), "Add the administrators that are people, after a test: it blocks the old sign-in methods")
		} else {
			elenco("protected-users", 'p', 10, 1, "Administrators outside the group Protected Users", l, "Add the administrators that are people, after a test: it blocks the old sign-in methods")
		}
	}
	elenco("admin-nested", 'p', 20, 2, "Administrators through other groups: it is not evident who they are", conti(func(c *contoAdmin) bool {
		return !c.Spento && slices.ContainsFunc(c.Vie, func(v []string) bool { return len(v) > 1 && v[len(v)-1] == nome(512) })
	}), "Put the accounts straight into the group, or document the groups in between")
	var oper []string
	for _, n := range []int{548, 549, 550, 551} {
		for _, c := range conti(dentro(n)) {
			if !slices.Contains(oper, c) {
				oper = append(oper, c)
			}
		}
	}
	elenco("operators", 'p', 25, 2, "The old operator groups are in use", oper, "Empty them: they can reach the controllers. Give precise rights instead")
	elenco("dnsadmins", 'p', 20, 2, "Members of DnsAdmins can take over a controller", conti(dentro(0)), "Keep only who really manages the DNS")
	elenco("gpo-creators", 'p', 15, 1, "Accounts that can create policies", conti(func(c *contoAdmin) bool { return dentro(520)(c) && !strings.EqualFold(c.Conto, "Administrator") }), "Keep only who really manages the policies")
	elenco("schema-admins", 'p', 10, 1, "Schema Admins is not empty", conti(dentro(518)), "Empty it: it is needed only while the schema is being extended")
	elenco("enterprise-admins", 'p', 10, 1, "Enterprise Admins has members other than the built-in administrator", conti(func(c *contoAdmin) bool {
		return dentro(519)(c) && !slices.ContainsFunc(g.Utenti, func(u *utenteAD) bool { return u.Conto == c.Conto && u.sid == g.sid+"-500" })
	}), "Add them only for the time they are needed")
	if t := conti(func(c *contoAdmin) bool { return !c.Spento && c.Tipo != "computer" }); len(t) > 15 {
		p("admin-set", 'a', 15, 2, "Too many accounts with some administrator right", t, len(t), "Review the groups one by one")
	}
	elenco("admin-disabled", 'p', 5, 1, "Disabled accounts still in administrator groups", conti(func(c *contoAdmin) bool { return c.Spento && c.Tipo != "computer" }), "Remove them: the rights come back as soon as somebody enables them")
	elenco("admin-computer", 'p', 20, 3, "Computers in administrator groups", conti(func(c *contoAdmin) bool {
		return c.Tipo == "computer" && slices.Contains(c.Controllare, "a computer, not a person")
	}), "Remove them: whoever controls that computer controls the domain")
	elenco("admin-unknown", 'p', 0, 0, "Administrators that are not in this domain, or that were deleted", conti(func(c *contoAdmin) bool { return c.Tipo == "unknown" }), "Find out who they are, remove those not needed")
	forti := map[string]bool{}
	for _, x := range g.Gruppi {
		if x.Admin {
			forti[x.sid] = true
		}
	}
	elenco("primary-group", 'p', 15, 2, "Administrators through the primary group: they do not appear in the list of members", utenti(func(u *utenteAD) bool { return forti[fmt.Sprintf("%s-%d", g.sid, u.primario)] }), "Set the primary group back to Domain Users")
	elenco("entra-sync-admin", 'p', 20, 3, "The account that synchronizes with Entra is an administrator", accesi(func(u *utenteAD) bool {
		return u.Admin && regexp.MustCompile(`(?i)^(MSOL_|AAD_|Sync_)`).MatchString(u.Conto)
	}), "Remove it from the groups: it needs only the rights given by Entra Connect")
	elenco("admin-in-entra", 'p', 15, 2, "Administrators that also exist in Entra", accesi(func(u *utenteAD) bool { return u.Admin && u.sincronizzato }), "Leave them out of the synchronization and use separate cloud accounts")

	// --- permessi ---
	nomiDi := func(tipo string, f func(dirittoAD) bool) (l []string) {
		per := map[string][]string{}
		for _, d := range g.diritti {
			if (d.tipo == tipo || tipo == "" && d.tipo != "domain" && d.tipo != "adminsdholder") && f(d) {
				n := g.nomeSid(d.sid)
				if !slices.Contains(per[n], d.su) {
					per[n] = append(per[n], d.su)
				}
			}
		}
		for n, s := range per {
			if tipo != "" {
				l = append(l, n)
				continue
			}
			slices.Sort(s)
			t := strings.Join(s[:min(len(s), 4)], ", ")
			if len(s) > 4 {
				t += fmt.Sprintf(", %d more", len(s)-4)
			}
			l = append(l, n+" on "+t)
		}
		return
	}
	elenco("dcsync", 'p', 40, 3, "They can copy every password of the domain", nomiDi("domain", func(d dirittoAD) bool {
		return slices.Contains(d.poteri, "copy every password") || slices.Contains(d.poteri, "full control")
	}), "Keep it only for the account of Entra Connect, if you use it; remove it from all the others")
	elenco("domain-acl", 'p', 0, 3, "They can change the permissions of the whole domain", nomiDi("domain", func(d dirittoAD) bool {
		return !slices.Contains(d.poteri, "full control") && (slices.Contains(d.poteri, "change its permissions") || slices.Contains(d.poteri, "become its owner"))
	}), "Remove these rights: they lead to everything else")
	elenco("adminsdholder", 'a', 35, 3, "Unexpected rights on AdminSDHolder: they spread to every administrator", nomiDi("adminsdholder", func(dirittoAD) bool { return true }), "Remove them: it is a common way to come back after an attack")
	admin := map[string]bool{}
	for _, u := range g.Utenti {
		admin[u.sid] = u.Admin
	}
	elenco("dangerous-acl", 'p', 20, 2, "Accounts and groups with strong rights over other objects", nomiDi("", func(d dirittoAD) bool { return !admin[d.sid] && !forti[d.sid] }), "Check each one: it may be a wanted delegation, or a way up")
	elenco("gmsa-readers", 'p', 25, 3, "Anyone can read the password of these managed accounts", g.gmsaAperti, "Let only the servers that use them read it")
	elenco("laps-readers", 'a', 0, 0, "Wide groups may read the local administrator password of these computers", g.lapsAperti, "Check who can read the LAPS password")
	var succ []string
	for _, x := range g.dmsa {
		n, dn, _ := strings.Cut(x, "\x00")
		if u := g.utenti[dn]; u != nil && u.Admin {
			succ = append(succ, n+" takes the place of "+u.Conto)
		}
	}
	elenco("dmsa", 'p', 25, 3, "A delegated service account inherits from an administrator", succ, "Check that the migration was wanted, and who can create these accounts")
	var rodc []string
	for _, x := range g.rodc {
		l := strings.Split(x, "\x00")
		larga := slices.Contains(l[1:], "")
		for _, d := range l[1:] {
			if y := g.gruppi[d]; y != nil && (y.Admin || g.tuttiQuanti(y.sid)) || g.utenti[d] != nil && g.utenti[d].Admin {
				larga = true
			}
		}
		if larga {
			rodc = append(rodc, l[0])
		}
	}
	elenco("rodc-passwords", 'p', 20, 3, "Read-only controllers that may keep the passwords of administrators or of everybody", rodc, "Allow only the accounts of that site, and deny the administrators")

	// --- account e computer ---
	elenco("users-unused", 's', 10, 1, "Users with no sign-in for 90 days", accesi(func(u *utenteAD) bool { return fermo(u.Ultimo, u.Creato) }), "Disable them, delete them after a few months")
	elenco("computers-unused", 's', 10, 1, "Computers with no sign-in for 90 days", computer(func(c *computerAD) bool { return fermo(c.Ultimo, c.Creato) }), "Check those still on the network, disable the others")
	elenco("old-system", 's', 20, 2, "Computers with a system no longer supported", computer(func(c *computerAD) bool { return c.Vecchio && !fermo(c.Ultimo, c.Creato) }), "Replace them or isolate them")
	elenco("password-never-expires", 's', 10, 2, "Passwords that never expire", accesi(func(u *utenteAD) bool { return u.NonScade }), "Keep it only for documented service accounts")
	elenco("password-not-required", 's', 30, 3, "Accounts without a required password", accesi(func(u *utenteAD) bool { return u.SenzaParola }), "Remove the option and set a password")
	elenco("no-preauth", 's', 20, 3, "Anyone can ask for data to guess their password offline", accesi(func(u *utenteAD) bool { return u.uac&0x400000 != 0 }), "Turn off “Do not require Kerberos preauthentication”")
	elenco("reversible", 's', 30, 3, "Passwords stored in a form that can be read back", accesi(func(u *utenteAD) bool { return u.uac&0x80 != 0 }), "Turn off “Store password using reversible encryption”, then change the password")
	elenco("des", 's', 15, 2, "Accounts that use the old DES encryption", append(accesi(func(u *utenteAD) bool { return u.uac&0x200000 != 0 }), computer(func(c *computerAD) bool { return c.uac&0x200000 != 0 })...), "Turn off “Use only Kerberos DES encryption types”, then change the password")
	elenco("dc-password", 's', 20, 2, "Controllers that have not changed their own password for 45 days", computer(func(c *computerAD) bool {
		return c.Controller && c.primario != 521 && c.Password > 0 && fa(c.Password) > 45
	}), "Check that they talk to the other controllers")
	elenco("pre-created", 's', 0, 0, "Computers prepared and never used: the password may be their name", computer(func(c *computerAD) bool { return !c.Controller && c.uac&0x20 != 0 && c.Ultimo == 0 }), "Delete those not needed")
	elenco("entra-sso-key", 's', 10, 2, "The key of the Entra single sign-on is older than 30 days", computer(func(c *computerAD) bool {
		return strings.EqualFold(c.Nome, "AZUREADSSOACC") && c.Password > 0 && fa(c.Password) > 30
	}), "Renew it with Update-AzureADSSOForest, every 30 days")
	elenco("password-in-text", 'a', 25, 3, "It looks like a password is written in the description", utenti(func(u *utenteAD) bool { return u.Descrizione == descrizioneParola }), "Remove it and change the password: every user of the domain can read it")
	elenco("password-field", 'a', 20, 3, "A field that may hold a readable password is filled", g.conParola, "Empty it, change the password, find the program that writes it. Sonar did not read the content")
	elenco("sid-history", 'a', 15, 2, "Accounts that carry the rights of an old domain", utenti(func(u *utenteAD) bool { return len(u.sidStorici) > 0 }), "Remove the SID history if the migration is over")
	elenco("sign-in-keys", 'a', 30, 2, "Accounts that can sign in with a key", g.ombre, "Normal with Windows Hello. If you do not use it, find out who added the key")

	// --- dominio ---
	if g.krbtgt > 0 && fa(g.krbtgt) > 180 {
		p("krbtgt", 'a', 25, 3, fmt.Sprintf("The password of krbtgt is %d days old", fa(g.krbtgt)), []string{"it protects every Kerberos ticket of the domain"}, 1, "Change it twice, one day apart")
	}
	if g.ospite {
		p("guest", 'a', 20, 2, "The Guest account is enabled", nil, 1, "Disable it")
	}
	if g.cestino == 0 {
		p("recycle-bin", 'a', 15, 1, "The recycle bin of the domain is off", nil, 1, "Turn it on: what is deleted by mistake can be restored")
	}
	var deboli []string
	if g.minimo >= 0 && g.minimo < 12 {
		deboli = append(deboli, fmt.Sprintf("minimum %d characters", g.minimo))
	}
	if g.blocco == 0 {
		deboli = append(deboli, "no lockout after wrong attempts")
	}
	if len(deboli) > 0 {
		p("password-rules", 'a', 20, 2, "Weak password rules", deboli, 1, "At least 12 characters, lockout after 10 attempts")
	}
	if c := computer(func(c *computerAD) bool { return !c.Controller }); len(c) > 0 {
		senza := computer(func(c *computerAD) bool { return !c.Controller && c.Laps != "yes" })
		if len(senza)*4 > len(c) && !g.mancano["LAPS"] {
			p("laps", 'a', 15, 2, "Local administrator password not managed (LAPS), or expired", senza, len(senza), "Turn on Windows LAPS")
		}
	}
	for _, x := range g.Gruppi {
		if x.sid == "S-1-5-32-554" {
			var l []string
			for _, m := range x.membri {
				if strings.HasPrefix(m, "cn=s-1-1-0,") || strings.HasPrefix(m, "cn=s-1-5-7,") {
					l = append(l, sidNoti[strings.ToUpper(nomeDn(m))])
				}
			}
			elenco("pre-windows-2000", 'a', 30, 3, "The domain can be read without a password", l, "Remove them from the group “"+x.Nome+"”")
		}
	}
	if g.quota > 0 {
		p("machine-quota", 'a', 10, 2, "Any user can add computers to the domain", []string{fmt.Sprintf("up to %d each", g.quota)}, 1, "Set the limit to 0")
	}
	var chiaro []string
	for _, c := range g.Controller {
		if c.Cert == "no" {
			chiaro = append(chiaro, c.Nome)
		}
	}
	elenco("no-ldaps", 'a', 15, 2, "Controllers without a certificate: programs that use LDAP may send passwords in clear", chiaro, "Give them a certificate, then move the programs to port 636")
	g.problemiDentro(elenco)
	if g.sedi == 0 || g.reti == 0 {
		p("sites", 'a', 10, 1, "Sites or networks not declared in the domain", nil, 1, "Declare them in Sites and Services")
	}
	var orfani []string
	for _, c := range g.Criteri {
		if c.strada == "" {
			orfani = append(orfani, c.Nome)
		}
	}
	elenco("broken-policies", 'a', 10, 1, "Policies without their folder", orfani, "Repair or delete them")
	if g.pso == 0 && slices.ContainsFunc(g.Admin.Conti, func(c contoAdmin) bool {
		return strings.EqualFold(c.Conto, g.chiLegge) && slices.Contains(c.Di, nome(512))
	}) {
		p("no-pso", 'a', 5, 1, "Administrators have the same password rules as everybody", nil, 1, "Create stricter rules for them (fine-grained password policy)")
	}
	var zone []string
	for _, z := range g.Zone {
		if z.Aggiornamenti == "from anyone" {
			zone = append(zone, z.Nome)
		}
	}
	elenco("dns-insecure", 'a', 20, 3, "DNS zones that accept changes from anyone", zone, "Allow only secure updates")
	elenco("dns-writable", 'a', 20, 3, "DNS zones that a wide group can change", g.zoneAperte, "Remove the write rights of the wide groups")
	elenco("dns-wildcard", 'a', 0, 0, "A DNS record answers for every name that does not exist", g.jolly, "Check who created it and where it points")
	if len(g.heur) > 6 && g.heur[6] == '2' {
		p("anonymous-ldap", 'a', 20, 3, "The domain answers to whoever asks, without a sign-in", nil, 1, "Set the seventh character of dSHeuristics to 0")
	}
	if len(g.heur) > 15 && g.heur[15] != '0' {
		p("adminsdholder-mask", 'p', 15, 2, "Some administrator groups are left out of the protection of administrators", nil, 1, "Set the sixteenth character of dSHeuristics to 0")
	}
	switch g.sysvol {
	case "frs":
		p("sysvol", 'a', 15, 2, "Policies are still copied with the old FRS system", nil, 1, "Move to DFSR with dfsrmig: new controllers do not support FRS")
	case "migrating":
		p("sysvol", 'a', 15, 2, "The move of the policies from FRS to DFSR was never finished", nil, 1, "Finish it with dfsrmig")
	}
	elenco("dc-outside", 'a', 15, 2, "Controllers outside their own folder", computer(func(c *computerAD) bool { return c.Controller && !strings.Contains(c.dn, ",ou=domain controllers,dc=") }), "Move them back to “Domain Controllers”: they miss its policies")
	modelli := func(f func(modelloCert) (bool, string)) (l []string) {
		for _, m := range g.modelli {
			if si, t := f(m); si {
				l = append(l, strings.TrimSpace(m.nome+" "+t))
			}
		}
		return
	}
	chi := func(l []string, t string) string {
		if len(l) == 0 {
			return ""
		}
		return "(" + t + " " + strings.Join(slices.Compact(slices.Sorted(slices.Values(l))), ", ") + ")"
	}
	elenco("esc1", 'a', 0, 0, "Certificate templates where who asks can pretend to be someone else", modelli(func(m modelloCert) (bool, string) {
		return m.sceglie && m.entra && !m.approva, chi(m.chiede, "asked by")
	}), "Do not let the request choose the subject, or ask for an approval")
	elenco("esc2", 'a', 0, 0, "Certificate templates good for any use", modelli(func(m modelloCert) (bool, string) { return m.qualsiasi && !m.approva, chi(m.chiede, "asked by") }), "Limit them to the uses you need")
	elenco("esc4", 'a', 0, 0, "Certificate templates that a wide group can change", modelli(func(m modelloCert) (bool, string) { return len(m.modifica) > 0, chi(m.modifica, "changed by") }), "Leave the changes to who manages the certificates")

	// --- altri domini ---
	var fidati, aperti []string
	for _, t := range g.Trust {
		if t.attr&0x20 == 0 {
			if fidati = append(fidati, t.Nome); t.Filtro == "off" {
				aperti = append(aperti, t.Nome)
			}
		}
	}
	elenco("trusts", 't', 5, 1, "Trusts with other domains", fidati, "Check that each one is still needed")
	elenco("sid-filter", 't', 50, 3, "Trusts that accept rights written by the other domain", aperti, "Turn on SID filtering")

	slices.SortStableFunc(g.Problemi, func(a, b problemaAD) int { return b.Grave - a.Grave })
	for _, n := range punti {
		g.Punti = max(g.Punti, min(n, 100))
	}
	if g.Problemi == nil {
		g.Problemi = []problemaAD{}
	}
}

// ---- sulla mappa ----

// postoAD lega un apparato al suo computer nel dominio.
type postoAD struct {
	Dominio  int    `json:"dominio"`
	Computer string `json:"computer"`
	Certo    bool   `json:"certo,omitempty"` // dal nome; altrimenti dall'indirizzo che il DNS gli dà, che può essere vecchio
	Sistema  string `json:"sistema,omitempty"`
}

func (a *analisi) dominio() []*dominioLetto {
	l := []*dominioLetto{}
	for _, k := range a.S.Dominio.chiavi {
		if d := a.S.Dominio.m[k]; d != nil {
			c := *d // i legami si ricavano a ogni disegno: non entrano in ciò che si salva
			c.Computer, c.Problemi = []*computerAD{}, append([]problemaAD{}, d.Problemi...)
			for _, x := range d.Computer {
				if x != nil {
					y := *x
					y.Apparato, y.ApparatoIP = "", ""
					c.Computer = append(c.Computer, &y)
				}
			}
			if c.Admin == nil {
				c.Admin = &mappaAdmin{Conti: []contoAdmin{}, Passaggi: []nodoAdmin{}, Gruppi: []nodoAdmin{}, Archi: [][2]string{}}
			}
			l = append(l, &c)
		}
	}
	corto := func(t string) string { return strings.ToUpper(strings.SplitN(t, ".", 2)[0]) }
	for i, dom := range l {
		perNome, perIP := map[string]*computerAD{}, map[string][]*computerAD{}
		for _, c := range dom.Computer {
			perNome[strings.ToUpper(c.Nome)] = c
			if !c.Spento {
				for _, ip := range c.IP {
					perIP[ip] = append(perIP[ip], c)
				}
			}
		}
		for _, k := range dom.Controller {
			if c := perNome[strings.ToUpper(k.Nome)]; c != nil && k.IP != "" {
				perIP[k.IP] = []*computerAD{c}
			}
		}
		lega := func(d *dispositivo, c *computerAD, certo bool) {
			d.Ad = &postoAD{i, c.Nome, certo, c.Sistema}
			c.Apparato = d.ID
			if len(d.IP) > 0 {
				c.ApparatoIP = d.IP[0]
			}
			if !certo {
				return
			}
			d.Nome = cmp.Or(d.Nome, c.Nome)
			if d.TipoDa == correttoDaT || d.Px != nil || !slices.Contains([]string{tipoIgnoto, "PCs and laptops", "Server"}, d.Tipo) || c.Sistema == "" {
				return
			}
			if t := map[bool]string{true: "Server", false: "PCs and laptops"}[strings.Contains(strings.ToLower(c.Sistema), "server")]; strings.Contains(c.Sistema, "Windows") {
				a.cambiaTipo(d, t, "certain, from Active Directory")
			}
		}
		for _, d := range a.disp {
			if c := perNome[corto(d.Nome)]; d.Ad == nil && d.Nome != "" && c != nil && c.Apparato == "" {
				lega(d, c, true)
			}
		}
		for _, d := range a.disp {
			for _, ip := range d.IP {
				if x := perIP[ip]; d.Ad == nil && len(x) == 1 && x[0].Apparato == "" && !slices.Contains(d.Ruoli, "router") {
					certo := slices.ContainsFunc(dom.Controller, func(k controllerAD) bool { return k.IP == ip })
					if d.Nome == "" || certo {
						lega(d, x[0], certo)
					}
				}
			}
		}
		// reti sentite qui che il dominio non conosce
		var note []netip.Prefix
		for _, s := range dom.Sedi {
			for _, r := range s.Reti {
				if p, err := netip.ParsePrefix(r); err == nil {
					note = append(note, p)
				}
			}
		}
		var nuove []string
		for _, k := range a.reti.chiavi {
			if r := a.reti.m[k]; r.N > 1 && r.prefix.IsValid() && interno(r.prefix.Addr().String()) && !slices.ContainsFunc(note, func(p netip.Prefix) bool { return p.Overlaps(r.prefix) }) && !slices.Contains(nuove, r.Cidr) {
				nuove = append(nuove, r.Cidr)
			}
		}
		if len(note) > 0 && len(nuove) > 0 {
			c := problemaAD{"networks-no-site", 1, "Networks heard by Sonar and not declared in the domain", nuove, len(nuove), "Add them in Sites and Services"}
			j := slices.IndexFunc(dom.Problemi, func(p problemaAD) bool { return p.Grave < 1 })
			if j < 0 {
				j = len(dom.Problemi)
			}
			dom.Problemi = slices.Insert(dom.Problemi, j, c)
		}
	}
	return l
}

func avvisiDominio(l []*dominioLetto) (out []avviso) {
	for _, d := range l {
		for _, p := range d.Problemi {
			if p.Grave == 3 {
				t := d.Nome + ": " + p.Testo
				if p.N > 1 {
					t += fmt.Sprintf(" (%d)", p.N)
				}
				out = append(out, avviso{Testo: t, Grave: true})
			}
		}
	}
	return
}

func (d *dispositivo) sistemaAD() string {
	if d.Ad == nil {
		return ""
	}
	return d.Ad.Sistema
}

// ---- tabelle per il report e i CSV ----

func (u *utenteAD) stato() string {
	l := []string{"enabled"}
	if u.Spento {
		l[0] = "disabled"
	}
	if u.Admin {
		l = append(l, "administrator")
	}
	if u.Bloccato {
		l = append(l, "locked out")
	}
	if u.SenzaParola {
		l = append(l, "no password required")
	}
	if u.NonScade {
		l = append(l, "password never expires")
	}
	if u.Servizio != "" {
		l = append(l, "service ("+u.Servizio+")")
	}
	return strings.Join(l, ", ")
}

var gravitaAD = []string{"to check", "low", "medium", "high"}

func tabelleAD(l []*dominioLetto) []tabellaPx {
	t := []tabellaPx{
		{"problems", "domain-problems.csv", []string{"Domain", "Severity", "Problem", "Found", "What", "What to do"}, nil},
		{"administrators", "domain-administrators.csv", []string{"Domain", "Account", "Name", "Kind", "Administrator of", "How", "Last sign-in", "Password changed", "State", "To check", "What to do"}, nil},
		{"domain and controllers", "domain-settings.csv", []string{"Domain", "What", "Name", "Details"}, nil},
		{"computers", "domain-computers.csv", []string{"Domain", "Computer", "System", "Last sign-in", "Days ago", "On the map", "State", "Old system", "LAPS", "Folder", "Created", "Address in the DNS", "Description"}, nil},
		{"users", "domain-users.csv", []string{"Domain", "User", "Name", "Last sign-in", "Days ago", "Password changed", "State", "Groups", "Folder", "Created", "E-mail", "Department", "Description"}, nil},
		{"groups", "domain-groups.csv", []string{"Domain", "Group", "Members", "Who", "Kind", "Folder", "Description"}, nil},
	}
	for _, d := range l {
		riga := func(i int, c ...string) { t[i].righe = append(t[i].righe, append([]string{d.Nome}, c...)) }
		giorni := func(x float64) (string, string) {
			if x <= 0 {
				return "never", ""
			}
			return giornoPx(x), fmt.Sprint(int(max(d.Ora-x, 0) / giornoS))
		}
		acceso := func(s bool) string { return map[bool]string{true: "disabled", false: "enabled"}[s] }
		for _, p := range d.Problemi {
			riga(0, gravitaAD[min(max(p.Grave, 0), 3)], p.Testo, fmt.Sprint(p.N), strings.Join(p.Nomi, ", "), p.Fare)
		}
		for _, c := range d.Admin.Conti {
			var v []string
			for _, x := range c.Vie {
				if len(x) > 1 {
					v = append(v, strings.Join(x, " → "))
				}
			}
			u, _ := giorni(c.Ultimo)
			p, _ := giorni(c.Password)
			riga(1, c.Conto, c.Nome, c.Tipo, strings.Join(c.Di, ", "), cmp.Or(strings.Join(v, "; "), "direct"), u, p, acceso(c.Spento), strings.Join(c.Controllare, ", "), c.Fare)
		}
		riga(2, "Functional level", d.Livello, "")
		for _, k := range d.Controller {
			riga(2, "Controller", k.Nome, strings.Join(slices.DeleteFunc([]string{k.IP, k.Sistema, k.Sede, strings.Join(k.Ruoli, ", "), "certificate: " + k.Cert}, func(x string) bool { return x == "" }), "; "))
			if k.Dentro != nil && k.Dentro.Errore != "" {
				riga(2, "Inside "+k.Nome, "Not read", k.Dentro.Errore)
			} else if k.Dentro != nil {
				for _, v := range k.Dentro.Voci {
					t := v.Valore
					if v.Male {
						t += " (should be: " + v.Giusto + ")"
					}
					riga(2, "Inside "+k.Nome, v.Cosa, t)
				}
			}
		}
		for _, r := range d.Regole {
			riga(2, "Rule", r.Cosa, r.Valore)
		}
		for _, x := range d.Trust {
			riga(2, "Trust", x.Nome, x.Direzione+"; "+x.Tipo+"; SID filter "+x.Filtro)
		}
		for _, s := range d.Sedi {
			riga(2, "Site", s.Nome, strings.Trim(strings.Join(s.Reti, ", ")+"; "+strings.Join(s.Controller, ", "), "; "))
		}
		for _, z := range d.Zone {
			riga(2, "DNS zone", z.Nome, "updates: "+z.Aggiornamenti)
		}
		for _, c := range d.Criteri {
			riga(2, "Policy", c.Nome, strings.Trim(c.Stato+"; "+cmp.Or(strings.Join(c.Dove, ", "), "not linked")+"; changed "+giornoPx(c.Modificato), "; "))
		}
		for _, n := range d.Note {
			riga(2, "Not read", "", n)
		}
		for _, c := range d.Computer {
			u, g := giorni(c.Ultimo)
			riga(3, c.Nome, c.Sistema, u, g, cmp.Or(c.ApparatoIP, se(c.Apparato != "")), acceso(c.Spento), se(c.Vecchio), cmp.Or(c.Laps, "no"), c.Cartella, giornoPx(c.Creato), strings.Join(c.IP, ", "), c.Descrizione)
		}
		for _, x := range d.Utenti {
			u, g := giorni(x.Ultimo)
			p, _ := giorni(x.Password)
			riga(4, x.Conto, x.Nome, u, g, p, x.stato(), strings.Join(x.Gruppi, ", "), x.Cartella, giornoPx(x.Creato), x.Posta, x.Ufficio, x.Descrizione)
		}
		for _, x := range d.Gruppi {
			k := x.Tipo
			if x.Admin {
				k += ", administrators"
			}
			riga(5, x.Nome, fmt.Sprint(x.Quanti), strings.Join(x.Membri, ", "), k, x.Cartella, x.Descrizione)
		}
	}
	return slices.DeleteFunc(t, func(x tabellaPx) bool { return len(x.righe) == 0 })
}
