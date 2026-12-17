package main

// Ciò che si vede solo da dentro un controller: aggiornamenti, firme, vecchi protocolli, registrazioni, password nei criteri.
// Un solo comando di lettura per controller, con la gestione remota di Windows. Serve un amministratore del dominio.

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed dentro.ps1
var scriptDentro string

// dentroAD è ciò che un controller ha risposto. Un puntatore vuoto vuol dire «non impostato», che non è zero.
type dentroAD struct {
	Errore  string   `json:"errore,omitempty"` // perché non si è letto
	Sistema string   `json:"sistema,omitempty"`
	Build   string   `json:"build,omitempty"`
	Ubr     string   `json:"ubr,omitempty"`
	Agg     string   `json:"agg,omitempty"` // giorno dell'ultimo aggiornamento
	Kb      string   `json:"kb,omitempty"`
	Ldap    *int64   `json:"ldap,omitempty"`
	Canale  *int64   `json:"canale,omitempty"`
	Lm      *int64   `json:"lm,omitempty"`
	Wdigest *int64   `json:"wdigest,omitempty"`
	Smb     *int64   `json:"smb,omitempty"`
	Stampa  *bool    `json:"stampa,omitempty"`
	Audit   []string `json:"audit,omitempty"`
	Sysvol  bool     `json:"sysvol,omitempty"`
	File    []string `json:"file,omitempty"`

	Voci []voceDentro `json:"voci,omitempty"` // la tabella, già in parole
}

type voceDentro struct {
	Cosa   string `json:"cosa"`
	Valore string `json:"valore"`
	Male   bool   `json:"male,omitempty"`
	Giusto string `json:"giusto,omitempty"`
}

func leggiDentro(ctx context.Context, ip, ut, pw string) (*dentroAD, error) {
	ctx, basta := context.WithTimeout(ctx, 4*time.Minute)
	defer basta()
	c, err := apriWinRM(ctx, ip, ut, pw)
	if err != nil {
		return nil, err
	}
	defer c.conn.Close()
	ferma := context.AfterFunc(ctx, func() { c.conn.Close() })
	defer ferma()
	t, err := c.comanda(ctx, powershell(scriptDentro))
	if ctx.Err() == context.DeadlineExceeded {
		return nil, errors.New("it did not finish in 4 minutes")
	}
	if err != nil {
		return nil, err
	}
	return capisciDentro(t)
}

func capisciDentro(t string) (*dentroAD, error) {
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(t), ""))
	d := &dentroAD{}
	if err != nil || len(b) == 0 || json.Unmarshal(b, d) != nil || d.Build == "" {
		return nil, errors.New("the command gave no answer: PowerShell may be too old or restricted")
	}
	d.Errore, d.Voci = "", nil
	return d, nil
}

// dentroTutti legge i controller trovati; chi non risponde resta con scritto il perché.
func (g *grezzoAD) dentroTutti(ctx context.Context, ut, pw string, passo func()) {
	if !strings.ContainsAny(ut, `@\`) {
		ut = g.Nome + `\` + ut
	}
	var w sync.WaitGroup
	posti := make(chan struct{}, 4)
	for i := range g.Controller {
		k := &g.Controller[i]
		w.Add(1)
		go func() {
			defer w.Done()
			defer passo()
			posti <- struct{}{}
			defer func() { <-posti }()
			if k.IP == "" {
				k.Dentro = &dentroAD{Errore: "its address was not found"}
				return
			}
			d, err := leggiDentro(ctx, k.IP, ut, pw)
			if err != nil {
				d = &dentroAD{Errore: testoAD(err.Error(), 200)}
			}
			k.Dentro = d
		}()
	}
	w.Wait()
}

// Sottocategorie che servono a ricostruire un attacco. Si riconoscono dal codice: i nomi sono tradotti.
var auditAD = []struct {
	guid, cosa string
	ok, ko     bool
}{
	{"0CCE9235", "changes to the users", true, false},
	{"0CCE9237", "changes to the groups", true, false},
	{"0CCE923B", "access to the directory", true, false},
	{"0CCE923C", "changes to the directory", true, false},
	{"0CCE9215", "failed sign-ins", false, true},
	{"0CCE923F", "failed password checks", false, true},
	{"0CCE9242", "failed Kerberos sign-ins", false, true},
}

// I valori di auditpol sono nella lingua del server. Una parola sconosciuta non è mai una mancanza.
var valoriAudit = map[string][2]bool{
	"no auditing": {}, "success": {true, false}, "failure": {false, true}, "success and failure": {true, true},
	"nessun controllo": {}, "operazione riuscita": {true, false}, "operazione non riuscita": {false, true}, "operazioni riuscite": {true, false}, "operazioni non riuscite": {false, true},
	"operazioni riuscite e non riuscite": {true, true}, "operazione riuscita e non riuscita": {true, true}, "riuscito": {true, false}, "non riuscito": {false, true}, "errore": {false, true}, "riuscito e non riuscito": {true, true},
	"esito positivo": {true, false}, "esito negativo": {false, true}, "esito positivo e negativo": {true, true},
	"keine überwachung": {}, "erfolg": {true, false}, "fehler": {false, true}, "erfolg und fehler": {true, true},
	"pas d'audit": {}, "succès": {true, false}, "échec": {false, true}, "succès et échec": {true, true},
	"sin auditoría": {}, "aciertos": {true, false}, "errores": {false, true}, "aciertos y errores": {true, true},
}

// mancanoAudit dice cosa non si registra e quante voci non si sono capite.
func (d *dentroAD) mancanoAudit() (manca []string, oscure int) {
	v := map[string]string{}
	for _, x := range d.Audit {
		k, t, _ := strings.Cut(x, "=")
		v[strings.ToUpper(k)] = strings.ToLower(strings.TrimSpace(t))
	}
	for _, a := range auditAD {
		x, si := valoriAudit[v[a.guid]]
		if !si {
			oscure++
		} else if a.ok && !x[0] || a.ko && !x[1] {
			manca = append(manca, a.cosa)
		}
	}
	return
}

func (d *dentroAD) numeroBuild() int { n, _ := strconv.Atoi(d.Build); return n }

const buildDC2025 = 26100 // da qui NTLMv1 non c'è più e le firme nascono obbligatorie

func (d *dentroAD) firmaLdap() (string, bool) {
	switch {
	case d.Ldap != nil && *d.Ldap >= 2:
		return "required", false
	case d.Ldap == nil && d.numeroBuild() >= buildDC2025:
		return "not set", false
	}
	return "not required", true
}

func (d *dentroAD) canaleLdap() (string, bool) {
	switch {
	case d.Canale != nil && *d.Canale >= 2:
		return "always", false
	case d.Canale != nil && *d.Canale == 1:
		return "when supported", false
	case d.Canale == nil && d.numeroBuild() >= buildDC2025:
		return "not set", false
	}
	return "never", true
}

// ntlmUno: un controller rifiuta NTLMv1 solo al livello 5; se non è impostato vale 3, che lo accetta ancora.
func (d *dentroAD) ntlmUno() (string, bool) {
	if d.numeroBuild() >= buildDC2025 || d.Lm != nil && *d.Lm >= 5 {
		return "refused", false
	}
	return "accepted", true
}

func (d *dentroAD) giorniAgg(ora float64) int {
	t, err := time.Parse("2006-01-02", d.Agg)
	if err != nil {
		return -1
	}
	return max(0, int((ora-float64(t.Unix()))/giornoS))
}

const vecchioAgg = 90

var rePolicy = regexp.MustCompile(`(?i)\\Policies\\(\{[0-9a-f-]+\})\\`)

// criterioDi traduce la strada di un file nel nome del criterio.
func (g *grezzoAD) criterioDi(f string) string {
	nome := f[strings.LastIndexByte(f, '\\')+1:]
	if m := rePolicy.FindStringSubmatch(f); m != nil {
		for _, c := range g.Criteri {
			if strings.HasSuffix(strings.ToLower(c.strada), strings.ToLower(m[1])) {
				return c.Nome + " / " + nome
			}
		}
		return m[1] + " / " + nome
	}
	return nome
}

func (g *grezzoAD) problemiDentro(elenco func(id string, asse byte, quanto, grave int, testo string, nomi []string, fare string)) {
	var vecchi, ignoti, ldap, canale, smb, ntlm, mem, stampa, audit, muti, file []string
	for i := range g.Controller {
		k := &g.Controller[i]
		d := k.Dentro
		if d == nil {
			continue
		}
		if d.Errore != "" {
			muti = append(muti, k.Nome+": "+d.Errore)
			continue
		}
		voce := func(cosa, valore string, male bool, giusto string) {
			d.Voci = append(d.Voci, voceDentro{cosa, valore, male, giusto})
		}
		segna := func(l *[]string, male bool) {
			if male {
				*l = append(*l, k.Nome)
			}
		}
		n := d.giorniAgg(g.Ora)
		switch {
		case n < 0:
			ignoti = append(ignoti, k.Nome)
			voce("Last update installed", "not known", false, fmt.Sprintf("less than %d days ago", vecchioAgg))
		default:
			if n > vecchioAgg {
				vecchi = append(vecchi, fmt.Sprintf("%s, %d days", k.Nome, n))
			}
			t, _ := time.Parse("2006-01-02", d.Agg)
			voce("Last update installed", fmt.Sprintf("%s, %s ago", t.Format("02/01/2006"), quanti(n, "day")), n > vecchioAgg, fmt.Sprintf("less than %d days ago", vecchioAgg))
		}
		voce("System version", strings.Trim(d.Sistema+", "+strings.Trim(d.Build+"."+d.Ubr, "."), ", "), false, "")
		t, male := d.firmaLdap()
		segna(&ldap, male)
		voce("LDAP signing", t, male, "required")
		t, male = d.canaleLdap()
		segna(&canale, male)
		voce("LDAP channel binding", t, male, "always")
		if t, male = "not known", false; d.Smb != nil {
			if t = "required"; *d.Smb == 0 {
				t, male = "not required", true
			}
		}
		segna(&smb, male)
		voce("Signing of shared folders (SMB)", t, male, "required")
		t, male = d.ntlmUno()
		segna(&ntlm, male)
		voce("Oldest sign-in method (NTLMv1)", t, male, "refused")
		t, male = "no", false
		if d.Wdigest != nil && *d.Wdigest == 1 {
			t, male = "yes", true
		} else if d.Wdigest == nil && d.numeroBuild() < 9600 { // prima del 2012 R2 nasce acceso, salvo un aggiornamento che da qui non si vede
			t = "not known"
		}
		segna(&mem, male)
		voce("Passwords kept readable in memory (WDigest)", t, male, "no")
		if t, male = "not found", false; d.Stampa != nil {
			if t = "stopped"; *d.Stampa {
				t, male = "running", true
			}
		}
		segna(&stampa, male)
		voce("Print service", t, male, "stopped")
		m, oscure := d.mancanoAudit()
		switch {
		case len(m) > 0:
			audit = append(audit, k.Nome+": "+strings.Join(m, ", "))
			voce("Audit", quanti(len(m), "item")+" missing", true, "complete")
		case oscure > 0:
			voce("Audit", "not known", false, "complete")
		default:
			voce("Audit", "complete", false, "complete")
		}
		switch {
		case !d.Sysvol:
			voce("Passwords left in the policies", "not read", false, "none")
		case len(d.File) == 0:
			voce("Passwords left in the policies", "none", false, "none")
		default:
			voce("Passwords left in the policies", quanti(len(d.File), "file"), true, "none")
			for _, f := range d.File {
				if x := testoAD(g.criterioDi(f), 160); !slices.Contains(file, x) {
					file = append(file, x)
				}
			}
		}
	}
	elenco("sysvol-passwords", 'a', 40, 3, "Passwords left in the policies: any user of the domain can read them", file, "Delete the file and change that password")
	elenco("dc-updates", 'a', 20, 3, fmt.Sprintf("Controllers without updates for more than %d days", vecchioAgg), vecchi, "Install the updates, one controller at a time")
	elenco("ntlmv1", 'a', 25, 3, "The oldest sign-in method (NTLMv1) is still accepted", ntlm, "Find who still uses it in the Security log (event 4624), then set “Send NTLMv2 response only. Refuse LM & NTLM”")
	elenco("wdigest", 'a', 30, 3, "Controllers that keep readable passwords in memory", mem, "Set UseLogonCredential to 0 in the WDigest key, and look for who turned it on")
	elenco("ldap-signing", 'a', 25, 2, "LDAP signing is not required", ldap, "Look in the Directory Service log for who signs in without it (events 2887 and 2889), then require it")
	elenco("ldap-channel-binding", 'a', 25, 2, "LDAP over TLS is not tied to the connection (channel binding)", canale, "Set it to “When supported”, then to “Always”")
	elenco("smb-signing", 'a', 20, 2, "Signing of the shared folders is not required on the controllers", smb, "Turn on “Digitally sign communications (always)” in the policy of the controllers")
	elenco("dc-spooler", 'a', 15, 2, "The print service is running on the controllers", stampa, "Stop and disable it: a controller does not print")
	elenco("dc-audit", 'a', 15, 2, "Important events are not recorded", audit, "Turn on these audit items in the policy of the controllers")
	elenco("dc-updates-unknown", 'a', 0, 0, "The date of the last update cannot be read", ignoti, "Look at the update history on these controllers")
	elenco("dc-not-read", 'a', 0, 0, "Controllers that could not be checked from inside", muti, "Turn on Windows Remote Management on them, and use an administrator of the domain")
}
