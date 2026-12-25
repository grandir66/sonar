package main

// Lettura di un Proxmox, o di tutto il suo cluster, con la password data da chi lo usa. Solo letture: nessuna richiesta cambia qualcosa.
// La password sta in memoria finché dura la lettura: mai nella sessione, nei registri, nella riga di comando o nell'ambiente di un programma.
// L'API dice nodi, macchine, storage e backup; l'hardware lo si chiede al nodo con ssh.

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type proxmoxLetto struct {
	Prodotto  string        `json:"prodotto,omitempty"` // vuoto: Proxmox
	Versione  string        `json:"versione,omitempty"`
	Gruppi    []gruppoPx    `json:"gruppi,omitempty"`  // i cluster di un vCenter
	Licenze   []string      `json:"licenze,omitempty"` // solo i nomi
	Ora       float64       `json:"ora"`
	Indirizzo string        `json:"indirizzo"`
	Nome      string        `json:"nome"`
	Cluster   bool          `json:"cluster"`
	Quorum    bool          `json:"quorum"`
	Nodi      []*nodoPx     `json:"nodi"`
	Macchine  []*macchinaPx `json:"macchine"`
	Archivi   []archivioPx  `json:"archivi"`
	Pool      []poolPx      `json:"pool"`
	Dischi    []discoPx     `json:"dischi"`
	Reti      []retePx      `json:"reti"`
	Lavori    []lavoroPx    `json:"lavori"`
	Problemi  []problemaPx  `json:"problemi"`
	Note      []string      `json:"note"`
	Backup    bool          `json:"backup"` // l'elenco dei backup si è letto: solo allora «nessuno» è vero
	allarmi   []problemaPx
}

type gruppoPx struct {
	Nome string `json:"nome"`
	Nodi int    `json:"nodi"`
	Ha   bool   `json:"ha"`
	Drs  bool   `json:"drs"`
}

type nodoPx struct {
	Nome          string          `json:"nome"`
	IP            []string        `json:"ip"`
	Acceso        bool            `json:"acceso"`
	Letto         bool            `json:"letto"`
	Hardware      bool            `json:"hardware"`
	Modello       string          `json:"modello,omitempty"`
	Seriale       string          `json:"seriale,omitempty"`
	Bios          string          `json:"bios,omitempty"`
	Memoria       string          `json:"memoria,omitempty"`
	Controller    []string        `json:"controller,omitempty"`
	Cpu           string          `json:"cpu"`
	Socket        int             `json:"socket"`
	Core          int             `json:"core"`
	Thread        int             `json:"thread"`
	Uso           float64         `json:"uso"`
	Ram           float64         `json:"ram"`
	RamUsata      float64         `json:"ram_usata"`
	Versione      string          `json:"versione"`
	Kernel        string          `json:"kernel"`
	Secondi       float64         `json:"secondi"`
	Abbonamento   string          `json:"abbonamento"`
	Aggiornamenti int             `json:"aggiornamenti"`
	Temperature   []temperaturaPx `json:"temperature,omitempty"`
	Apparato      string          `json:"apparato,omitempty"` // si ricava a ogni disegno
	Mac           []string        `json:"mac,omitempty"`
	ipCluster     string
	schede        map[string][3]string
	smart         map[string]smartPx
	Gruppo        string `json:"gruppo,omitempty"`
	Manutenzione  bool   `json:"manutenzione,omitempty"`
	sensori       []problemaPx
	stradeMorte   int
	kernelMale    []string
	ecc           [2]int
	md            []poolPx
}

type temperaturaPx struct {
	Nome   string  `json:"nome"`
	Gradi  float64 `json:"gradi"`
	Limite float64 `json:"limite,omitempty"`
}

type macchinaPx struct {
	ID          int               `json:"id"`
	Nome        string            `json:"nome"`
	Contenitore bool              `json:"contenitore,omitempty"`
	Accesa      bool              `json:"accesa"`
	Modello     bool              `json:"modello,omitempty"` // template
	Nodo        string            `json:"nodo"`
	Cpu         int               `json:"cpu"`
	Ram         float64           `json:"ram"`
	Dischi      []discoMacchinaPx `json:"dischi"`
	Schede      []schedaPx        `json:"schede"`
	Sistema     string            `json:"sistema,omitempty"`
	Avvio       bool              `json:"avvio"`
	Foto        int               `json:"foto"`
	FotoVecchia float64           `json:"foto_vecchia,omitempty"`
	Tag         string            `json:"tag,omitempty"`
	Backup      float64           `json:"ultimo_backup,omitempty"`
	BackupDove  string            `json:"backup_dove,omitempty"`
	BackupKo    float64           `json:"backup_fallito,omitempty"`
	BackupErr   string            `json:"backup_errore,omitempty"`
	Strumenti   string            `json:"strumenti,omitempty"` // VMware Tools
	Hardware    string            `json:"hardware,omitempty"`
	Firmware    string            `json:"firmware,omitempty"`
	Grezzi      bool              `json:"grezzi,omitempty"` // dischi RDM
	Volumi      []volumePx        `json:"volumi,omitempty"` // dischi visti da dentro
	Guasto      string            `json:"guasto,omitempty"`
	Apparato    string            `json:"apparato,omitempty"`
}

type volumePx struct {
	Nome   string  `json:"nome"`
	Totale float64 `json:"totale"`
	Libero float64 `json:"libero"`
}

type discoMacchinaPx struct {
	Nome string  `json:"nome"`
	Dove string  `json:"dove"`
	Byte float64 `json:"byte"`
}

type schedaPx struct {
	Nome  string   `json:"nome"`
	Mac   string   `json:"mac"`
	Ponte string   `json:"ponte"`
	Vlan  int      `json:"vlan,omitempty"`
	IP    []string `json:"ip,omitempty"`
}

type archivioPx struct {
	Nome   string  `json:"nome"`
	Tipo   string  `json:"tipo"`
	Nodo   string  `json:"nodo"`
	Attivo bool    `json:"attivo"`
	Totale float64 `json:"totale"`
	Usato  float64 `json:"usato"`
}

type poolPx struct {
	Nome       string  `json:"nome"`
	Tipo       string  `json:"tipo"`
	Nodo       string  `json:"nodo"`
	Totale     float64 `json:"totale"`
	Usato      float64 `json:"usato"`
	Frammenti  float64 `json:"frammenti,omitempty"`
	Stato      string  `json:"stato"`
	Controllo  string  `json:"controllo,omitempty"`
	Componenti string  `json:"componenti,omitempty"`
	Male       bool    `json:"male,omitempty"`
}

type discoPx struct {
	Nodo    string   `json:"nodo"`
	Nome    string   `json:"nome"`
	Modello string   `json:"modello"`
	Seriale string   `json:"seriale"`
	Tipo    string   `json:"tipo"`
	Byte    float64  `json:"byte"`
	Uso     string   `json:"uso"`
	Usura   *int     `json:"usura"` // consumato, in percento; nullo se il disco non lo dice
	Gradi   int      `json:"gradi,omitempty"`
	Ore     int      `json:"ore,omitempty"`
	Salute  string   `json:"salute"`
	Guai    []string `json:"guai,omitempty"`
	Male    bool     `json:"male,omitempty"`
}

type retePx struct {
	Nodo      string `json:"nodo"`
	Ponte     string `json:"ponte"`
	Schede    string `json:"schede"`
	Velocita  string `json:"velocita"`
	Vlan      []int  `json:"vlan"`
	Indirizzo string `json:"indirizzo"`
}

type lavoroPx struct {
	Quando     string `json:"quando"`
	Cosa       string `json:"cosa"`
	Dove       string `json:"dove"`
	Conserva   string `json:"conserva"`
	Acceso     bool   `json:"acceso"`
	Esclusioni string `json:"esclusioni,omitempty"`
}

type problemaPx struct {
	Testo string `json:"testo"`
	Grave bool   `json:"grave,omitempty"`
	Vm    int    `json:"vm,omitempty"`
}

// testoPx: i nomi li scrive chi amministra il server, ma passano dalla rete come gli altri.
func testoPx(t string) string { return taglia(pulisci([]byte(strings.TrimSpace(t))), 200) }

// ---- collegamento ----

type impronte struct {
	Tls string `json:"tls"`
	Ssh string `json:"ssh"`
}

func indirizzoPx(x, solita string) (host, porta string, err error) {
	x = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(x), "https://"), "/"))
	host, porta = x, solita
	if h, p, e := net.SplitHostPort(x); e == nil {
		n, e := strconv.Atoi(p)
		if e != nil || n < 1 || n > 65535 {
			return "", "", errors.New("invalid port")
		}
		host, porta = h, p
	}
	if a, e := netip.ParseAddr(host); e != nil || !a.Is4() || !interno(host) {
		return "", "", fmt.Errorf("'%s' is not an internal network address", taglia(x, 40))
	}
	return
}

func improntaDi(c *x509.Certificate) string {
	h := sha256.Sum256(c.Raw)
	t := strings.ToUpper(hex.EncodeToString(h[:]))
	var l []string
	for i := 0; i < len(t); i += 2 {
		l = append(l, t[i:i+2])
	}
	return strings.Join(l, ":")
}

func improntaPx(ctx context.Context, host, porta string, ssh bool) (impronte, error) {
	var i impronte
	c, err := allaccia(ctx, "tcp4", net.JoinHostPort(host, porta), 5*time.Second)
	if err != nil {
		return i, fmt.Errorf("%s does not answer on port %s", host, porta)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(8 * time.Second))
	t := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
	if err := t.HandshakeContext(ctx); err != nil {
		return i, fmt.Errorf("%s does not offer a secure connection on port %s", host, porta)
	}
	i.Tls = improntaDi(t.ConnectionState().PeerCertificates[0])
	if ssh {
		_, i.Ssh = chiaviSSH(ctx, host)
	}
	return i, nil
}

func fileImpronte() (string, error) {
	d, err := os.UserConfigDir()
	return filepath.Join(d, "Sonar", "proxmox.json"), err
}

var lucchettoImpronte sync.Mutex

func impronteNote() map[string]impronte {
	m := map[string]impronte{}
	if f, err := fileImpronte(); err == nil {
		if b, err := os.ReadFile(f); err == nil {
			json.Unmarshal(b, &m)
		}
	}
	return m
}

func ricordaImpronta(dove string, i impronte) {
	lucchettoImpronte.Lock()
	defer lucchettoImpronte.Unlock()
	f, err := fileImpronte()
	if err != nil {
		return
	}
	m := impronteNote()
	m[dove] = i
	b, _ := json.Marshal(m)
	if os.MkdirAll(filepath.Dir(f), 0o700) == nil {
		os.WriteFile(f, b, 0o600)
	}
}

// presentaPx dice chi risponde a quell'indirizzo, prima che qualcuno scriva la password.
func presentaPx(x string, vmware bool) (map[string]any, error) {
	solita := "8006"
	if vmware {
		solita = "443"
	}
	h, p, err := indirizzoPx(x, solita)
	if err != nil {
		return nil, err
	}
	ctx, basta := context.WithTimeout(context.Background(), 25*time.Second)
	defer basta()
	i, err := improntaPx(ctx, h, p, !vmware)
	if err != nil {
		return nil, err
	}
	stato := "new"
	if n, si := impronteNote()[net.JoinHostPort(h, p)]; si {
		if stato = "same"; n.Tls != i.Tls || n.Ssh != "" && i.Ssh != "" && n.Ssh != i.Ssh {
			stato = "changed"
		}
	}
	return map[string]any{"tls": i.Tls, "ssh": i.Ssh, "stato": stato}, nil
}

type clientePx struct {
	base, biglietto string
	h               *http.Client
}

func nuovoClientePx(host, porta, impronta string) *clientePx {
	return &clientePx{base: "https://" + net.JoinHostPort(host, porta) + "/api2/json", h: clienteFidato(impronta)}
}

// clienteFidato parla solo col server di cui si è vista l'impronta, dalla scheda giusta e senza proxy.
func clienteFidato(impronta string) *http.Client {
	return &http.Client{
		Timeout:       60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy:               nil,
			MaxIdleConnsPerHost: 8,
			DialContext: func(ctx context.Context, rete, dove string) (net.Conn, error) {
				return allaccia(ctx, "tcp4", dove, 8*time.Second)
			},
			// il certificato è quasi sempre fatto in casa: vale quello che ha visto chi ha scritto la password
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
				if len(s.PeerCertificates) == 0 || improntaDi(s.PeerCertificates[0]) != impronta {
					return errors.New("the server changed its fingerprint")
				}
				return nil
			}},
		}}
}

func (c *clientePx) entra(ctx context.Context, utente, parola string) error {
	r, err := http.NewRequestWithContext(ctx, "POST", c.base+"/access/ticket", strings.NewReader(url.Values{"username": {utente}, "password": {parola}}.Encode()))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	a, err := c.h.Do(r)
	if err != nil {
		return errors.New("the sign-in did not get through: " + senzaURL(err))
	}
	defer a.Body.Close()
	if a.StatusCode == 401 {
		return errors.New("Proxmox rejected the user or the password")
	}
	var x struct {
		Data struct {
			Ticket  string
			NeedTFA any `json:"NeedTFA"`
		}
	}
	if err := json.NewDecoder(io.LimitReader(a.Body, 1<<20)).Decode(&x); err != nil || a.StatusCode != 200 || x.Data.Ticket == "" {
		return fmt.Errorf("Proxmox answered %d to the sign-in", a.StatusCode)
	}
	if x.Data.NeedTFA != nil || strings.HasPrefix(x.Data.Ticket, "PVE:!tfa!") {
		return errors.New("this user needs a second code to sign in, which Sonar cannot give: use one without it")
	}
	if strings.ContainsAny(x.Data.Ticket, "\r\n;") {
		return errors.New("unexpected answer to the sign-in")
	}
	c.biglietto = x.Data.Ticket
	return nil
}

func senzaURL(err error) string {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	return err.Error()
}

// lettorePx è la forma di una lettura: nelle prove risponde un elenco finto.
type lettorePx interface {
	leggi(ctx context.Context, p string, v any) error
}

func (c *clientePx) leggi(ctx context.Context, p string, v any) error {
	r, err := http.NewRequestWithContext(ctx, "GET", c.base+p, nil)
	if err != nil {
		return err
	}
	r.Header.Set("Cookie", "PVEAuthCookie="+c.biglietto)
	a, err := c.h.Do(r)
	if err != nil {
		return errors.New(senzaURL(err))
	}
	defer a.Body.Close()
	if a.StatusCode != 200 {
		return fmt.Errorf("answer %d", a.StatusCode)
	}
	x := struct {
		Data any `json:"data"`
	}{v}
	return json.NewDecoder(io.LimitReader(a.Body, 64<<20)).Decode(&x)
}

// nPx: i numeri di Proxmox arrivano come numero, come testo o come vero/falso, secondo la versione.
type nPx float64

func (n *nPx) UnmarshalJSON(b []byte) error {
	t := strings.Trim(string(b), `"`)
	switch t {
	case "true":
		*n = 1
		return nil
	}
	if f, err := strconv.ParseFloat(t, 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
		*n = nPx(f)
	}
	return nil
}

// tPx: un testo che a volte arriva come numero.
type tPx string

func (n *tPx) UnmarshalJSON(b []byte) error {
	var s string
	if json.Unmarshal(b, &s) != nil {
		if s = string(b); s == "null" || strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
			s = ""
		}
	}
	*n = tPx(testoPx(s))
	return nil
}

// ---- lettura ----

var reNodoPx = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)

func leggiPx(ctx context.Context, c lettorePx, avanza func(fatti, quanti int)) (*proxmoxLetto, error) {
	out := &proxmoxLetto{Quorum: true, Nodi: []*nodoPx{}, Macchine: []*macchinaPx{}, Archivi: []archivioPx{}, Pool: []poolPx{}, Dischi: []discoPx{},
		Reti: []retePx{}, Lavori: []lavoroPx{}, Problemi: []problemaPx{}, Note: []string{}}
	var m sync.Mutex
	nota := func(t string) {
		m.Lock()
		if !slices.Contains(out.Note, t) && len(out.Note) < 30 {
			out.Note = append(out.Note, t)
		}
		m.Unlock()
	}
	var stato []struct {
		Type, Name, IP tPx
		Online         nPx
		Quorate        *nPx
	}
	if err := c.leggi(ctx, "/cluster/status", &stato); err != nil {
		return nil, fmt.Errorf("the nodes cannot be read: %w", err)
	}
	for _, x := range stato {
		if x.Type == "cluster" {
			out.Nome, out.Cluster = string(x.Name), true
			out.Quorum = x.Quorate == nil || *x.Quorate != 0
		} else if x.Type == "node" && reNodoPx.MatchString(string(x.Name)) {
			n := &nodoPx{Nome: string(x.Name), Acceso: x.Online != 0, IP: []string{}}
			if a, err := netip.ParseAddr(string(x.IP)); err == nil {
				n.IP, n.ipCluster = append(n.IP, a.String()), a.String()
			}
			out.Nodi = append(out.Nodi, n)
		}
	}
	if len(out.Nodi) == 0 {
		return nil, errors.New("Proxmox did not list any node")
	}
	slices.SortFunc(out.Nodi, func(a, b *nodoPx) int { return strings.Compare(a.Nome, b.Nome) })
	if out.Nome == "" {
		out.Nome = out.Nodi[0].Nome
	}
	var risorse []struct {
		Type, Name, Node, Status, Tags tPx
		Vmid, Template, Maxcpu, Maxmem nPx
		Cpu                            nPx
	}
	if err := c.leggi(ctx, "/cluster/resources", &risorse); err != nil {
		return nil, fmt.Errorf("the machines cannot be read: %w", err)
	}
	for _, x := range risorse {
		if x.Type == "node" { // lo stato del nodo, letto da solo, dice sempre zero (Proxmox 9.3)
			for _, n := range out.Nodi {
				if n.Nome == string(x.Node) {
					n.Uso = float64(x.Cpu) * 100
				}
			}
		}
		if x.Type != "qemu" && x.Type != "lxc" || !reNodoPx.MatchString(string(x.Node)) {
			continue
		}
		out.Macchine = append(out.Macchine, &macchinaPx{ID: int(x.Vmid), Nome: string(x.Name), Contenitore: x.Type == "lxc", Accesa: x.Status == "running",
			Modello: x.Template != 0, Nodo: string(x.Node), Cpu: int(x.Maxcpu), Ram: float64(x.Maxmem), Tag: strings.ReplaceAll(string(x.Tags), ";", ", "),
			Dischi: []discoMacchinaPx{}, Schede: []schedaPx{}})
	}
	slices.SortFunc(out.Macchine, func(a, b *macchinaPx) int { return a.ID - b.ID })

	var g squadra
	posti := make(chan struct{}, 8)
	fatti, quanti := 0, len(out.Nodi)+len(out.Macchine)
	lancia := func(f func()) {
		g.Go(func() {
			posti <- struct{}{}
			defer func() {
				if x := recover(); x != nil {
					nota("one answer could not be understood")
				}
				<-posti
				m.Lock()
				fatti++
				avanza(fatti, quanti)
				m.Unlock()
			}()
			if ctx.Err() == nil {
				f()
			}
		})
	}
	avanza(0, quanti)
	archivi := map[string][]archivioPx{}
	var copie []copiaPx
	var falliti []copiaPx
	condivisi, saltati := map[string]bool{}, false
	for _, n := range out.Nodi {
		if !n.Acceso {
			continue
		}
		lancia(func() {
			d, p, r := nodoDaApi(ctx, c, n, nota)
			ar, ba, err := archiviDi(ctx, c, n.Nome, func(nome string) bool {
				m.Lock()
				defer m.Unlock()
				if condivisi[nome] {
					return false
				}
				condivisi[nome] = true
				return true
			})
			ko := backupFalliti(ctx, c, n.Nome)
			m.Lock()
			defer m.Unlock()
			out.Dischi, out.Pool, out.Reti = append(out.Dischi, d...), append(out.Pool, p...), append(out.Reti, r...)
			archivi[n.Nome], copie, falliti = ar, append(copie, ba...), append(falliti, ko...)
			if err != nil {
				saltati = true
				out.Note = append(out.Note, err.Error())
			}
		})
	}
	for _, v := range out.Macchine {
		lancia(func() { macchinaDaApi(ctx, c, v) })
	}
	g.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out.Backup = !saltati
	// uno storage condiviso si conta una volta
	visti := map[string]int{}
	for _, n := range out.Nodi {
		for _, a := range archivi[n.Nome] {
			if i, si := visti[a.Nome]; a.Nodo == "all" && si {
				out.Archivi[i].Attivo = out.Archivi[i].Attivo && a.Attivo
				continue
			}
			if a.Nodo == "all" {
				visti[a.Nome] = len(out.Archivi)
			}
			out.Archivi = append(out.Archivi, a)
		}
	}
	for _, v := range out.Macchine {
		for _, k := range copie {
			if k.vm == v.ID && k.quando > v.Backup {
				v.Backup, v.BackupDove = k.quando, k.dove
			}
		}
		for _, k := range falliti {
			if k.vm == v.ID && k.quando > v.BackupKo {
				v.BackupKo, v.BackupErr = k.quando, k.dove
			}
		}
		if v.BackupKo < v.Backup {
			v.BackupKo, v.BackupErr = 0, ""
		}
	}
	for i := range out.Reti {
		r := &out.Reti[i]
		for _, v := range out.Macchine {
			for _, s := range v.Schede {
				if v.Nodo == r.Nodo && s.Ponte == r.Ponte && !slices.Contains(r.Vlan, s.Vlan) {
					r.Vlan = append(r.Vlan, s.Vlan)
				}
			}
		}
		slices.Sort(r.Vlan)
	}
	var lavori []struct {
		Schedule, Storage, Vmid, Exclude, Pool tPx
		All                                    nPx
		Enabled                                *nPx
		Prune                                  map[string]nPx `json:"prune-backups"`
	}
	if err := c.leggi(ctx, "/cluster/backup", &lavori); err != nil {
		nota("backup jobs not read: " + err.Error())
	}
	for _, x := range lavori {
		l := lavoroPx{Quando: string(x.Schedule), Dove: string(x.Storage), Acceso: x.Enabled == nil || *x.Enabled != 0, Cosa: "machines " + string(x.Vmid), Esclusioni: string(x.Exclude)}
		if x.All != 0 {
			l.Cosa = "all"
		} else if x.Pool != "" {
			l.Cosa = "pool " + string(x.Pool)
		}
		var k []string
		for _, c := range []string{"keep-all", "keep-last", "keep-hourly", "keep-daily", "keep-weekly", "keep-monthly", "keep-yearly"} {
			if n := x.Prune[c]; c == "keep-all" && n != 0 {
				k = append(k, "all")
			} else if n != 0 {
				k = append(k, fmt.Sprintf("%d %s", int(n), strings.TrimPrefix(c, "keep-")))
			}
		}
		l.Conserva = strings.Join(k, ", ")
		out.Lavori = append(out.Lavori, l)
	}
	slices.SortStableFunc(out.Dischi, func(a, b discoPx) int {
		return cmp.Or(strings.Compare(a.Nodo, b.Nodo), strings.Compare(a.Nome, b.Nome))
	})
	slices.SortStableFunc(out.Pool, func(a, b poolPx) int { return cmp.Or(strings.Compare(a.Nodo, b.Nodo), strings.Compare(a.Nome, b.Nome)) })
	slices.SortStableFunc(out.Reti, func(a, b retePx) int {
		return cmp.Or(strings.Compare(a.Nodo, b.Nodo), strings.Compare(a.Ponte, b.Ponte))
	})
	return out, nil
}

type interfacciaPx struct {
	Iface, Type, Address, Cidr, Gateway, Slaves tPx
	Ports                                       tPx `json:"bridge_ports"`
	Modo                                        tPx `json:"bond_mode"`
	OvsPorts                                    tPx `json:"ovs_ports"`
}

type rametto struct {
	Name, State tPx
	Children    []rametto
}

func nodoDaApi(ctx context.Context, c lettorePx, n *nodoPx, nota func(string)) (dischi []discoPx, pool []poolPx, reti []retePx) {
	p := "/nodes/" + n.Nome
	var s struct {
		Cpu, Uptime nPx
		Cpuinfo     struct {
			Model                tPx
			Sockets, Cores, Cpus nPx
		}
		Memory     struct{ Total, Used nPx }
		Pveversion tPx
		Kversion   tPx
		Kernel     struct{ Release tPx } `json:"current-kernel"`
	}
	if err := c.leggi(ctx, p+"/status", &s); err != nil {
		nota(n.Nome + " not read: " + err.Error())
		return
	}
	n.Letto = true
	n.Cpu, n.Socket, n.Core, n.Thread = string(s.Cpuinfo.Model), int(s.Cpuinfo.Sockets), int(s.Cpuinfo.Cores), int(s.Cpuinfo.Cpus)
	n.Uso, n.Ram, n.RamUsata, n.Secondi = max(n.Uso, float64(s.Cpu)*100), float64(s.Memory.Total), float64(s.Memory.Used), float64(s.Uptime)
	n.Versione = cmp.Or(gruppo(`^pve-manager/([^/]+)`, string(s.Pveversion)), string(s.Pveversion))
	n.Kernel = cmp.Or(string(s.Kernel.Release), gruppo(`^Linux (\S+)`, string(s.Kversion)))
	var ab struct{ Status, Level tPx }
	if c.leggi(ctx, p+"/subscription", &ab) == nil {
		n.Abbonamento = string(ab.Status)
	}
	n.Aggiornamenti = -1
	var ag []struct{ Package tPx }
	if c.leggi(ctx, p+"/apt/update", &ag) == nil {
		n.Aggiornamenti = len(ag)
	}
	var ds []struct {
		Devpath, Model, Serial, Type, Used, Health tPx
		Size                                       nPx
		Wearout                                    any
	}
	if err := c.leggi(ctx, p+"/disks/list", &ds); err != nil {
		nota(n.Nome + ", disks not read: " + err.Error())
	}
	for _, x := range ds {
		d := discoPx{Nodo: n.Nome, Nome: strings.TrimPrefix(string(x.Devpath), "/dev/"), Modello: string(x.Model), Seriale: string(x.Serial), Tipo: strings.ToUpper(string(x.Type)),
			Byte: float64(x.Size), Uso: string(x.Used), Salute: string(x.Health), Male: saluteMale(string(x.Health))}
		if w, si := x.Wearout.(float64); si && w >= 0 && w <= 100 { // Proxmox dice quanta vita resta, non quanta se n'è andata
			u := 100 - int(w)
			d.Usura = &u
		}
		dischi = append(dischi, d)
	}
	var zs []struct {
		Name, Health      tPx
		Size, Alloc, Frag nPx
	}
	c.leggi(ctx, p+"/disks/zfs", &zs) // un nodo senza ZFS risponde con un errore: non è un guasto
	for _, z := range zs {
		q := poolPx{Nome: string(z.Name), Tipo: "ZFS", Nodo: n.Nome, Totale: float64(z.Size), Usato: float64(z.Alloc), Frammenti: float64(z.Frag), Stato: string(z.Health), Male: z.Health != "ONLINE"}
		var x struct {
			Scan, Errors tPx
			Children     []rametto
		}
		if c.leggi(ctx, p+"/disks/zfs/"+url.PathEscape(string(z.Name)), &x) == nil {
			q.Controllo = string(x.Scan)
			var tipi []string
			rotti := 0
			var giu func([]rametto)
			giu = func(l []rametto) {
				for _, r := range l {
					if t := gruppo(`^(mirror|raidz\d?|draid\d?)`, string(r.Name)); t != "" && !slices.Contains(tipi, t) {
						tipi = append(tipi, t)
					}
					if len(r.Children) == 0 && r.State != "" && r.State != "ONLINE" && r.State != "AVAIL" && r.State != "INUSE" { // INUSE: un disco di riserva entrato al posto di un altro
						rotti++
					}
					giu(r.Children)
				}
			}
			giu(x.Children)
			q.Componenti = cmp.Or(strings.Join(tipi, ", "), "no redundancy")
			if rotti > 0 {
				q.Male, q.Stato = true, q.Stato+", "+plurale(rotti, "disk")+" missing or failed"
			}
			if x.Errors != "" && x.Errors != "No known data errors" {
				q.Male, q.Stato = true, q.Stato+", data errors"
			}
		}
		pool = append(pool, q)
	}
	var is []interfacciaPx
	if err := c.leggi(ctx, p+"/network", &is); err != nil {
		nota(n.Nome + ", networks not read: " + err.Error())
	}
	per := map[string]interfacciaPx{}
	for _, i := range is {
		per[string(i.Iface)] = i
		if a, err := netip.ParseAddr(string(i.Address)); err == nil && a.Is4() && !slices.Contains(n.IP, a.String()) {
			if n.IP = append(n.IP, a.String()); i.Gateway != "" { // quello con l'uscita è l'indirizzo di tutti i giorni
				n.IP = slices.Insert(n.IP[:len(n.IP)-1], 0, a.String())
			}
		}
	}
	for _, i := range is {
		if i.Type != "bridge" && i.Type != "OVSBridge" {
			continue
		}
		var l []string
		for _, q := range strings.Fields(cmp.Or(string(i.Ports), string(i.OvsPorts))) {
			if b := per[q]; b.Slaves != "" {
				q += ": " + strings.Join(strings.Fields(string(b.Slaves)), " + ")
				if b.Modo != "" {
					q += ", " + string(b.Modo)
				}
			}
			l = append(l, q)
		}
		reti = append(reti, retePx{Nodo: n.Nome, Ponte: string(i.Iface), Schede: strings.Join(l, "; "), Vlan: []int{}, Indirizzo: cmp.Or(string(i.Cidr), string(i.Address))})
	}
	return
}

var tipiArchivio = map[string]string{"pbs": "Backup server", "zfspool": "ZFS", "lvmthin": "LVM-thin", "lvm": "LVM", "nfs": "NFS", "cifs": "SMB", "dir": "Folder", "rbd": "Ceph", "cephfs": "CephFS", "iscsi": "iSCSI", "btrfs": "BTRFS"}

type copiaPx struct {
	vm     int
	quando float64
	dove   string // lo storage, oppure l'errore
}

func archiviDi(ctx context.Context, c lettorePx, nodo string, tocca func(string) bool) (l []archivioPx, b []copiaPx, guasto error) {
	var x []struct {
		Storage, Type, Content               tPx
		Active, Enabled, Shared, Total, Used nPx
	}
	if err := c.leggi(ctx, "/nodes/"+nodo+"/storage", &x); err != nil {
		return nil, nil, fmt.Errorf("%s, storage not read: %w", nodo, err)
	}
	for _, s := range x {
		if s.Enabled == 0 {
			continue
		}
		a := archivioPx{Nome: string(s.Storage), Tipo: cmp.Or(tipiArchivio[string(s.Type)], string(s.Type)), Nodo: nodo, Attivo: s.Active != 0, Totale: float64(s.Total), Usato: float64(s.Used)}
		if s.Shared != 0 {
			a.Nodo = "all"
		}
		l = append(l, a)
		if !a.Attivo || !slices.Contains(strings.Split(string(s.Content), ","), "backup") || s.Shared != 0 && !tocca(a.Nome) {
			continue
		}
		var k []struct{ Vmid, Ctime nPx }
		if err := c.leggi(ctx, "/nodes/"+nodo+"/storage/"+url.PathEscape(a.Nome)+"/content?content=backup", &k); err != nil {
			guasto = fmt.Errorf("backups on %s not read: %w", a.Nome, err)
			continue
		}
		for _, q := range k {
			b = append(b, copiaPx{int(q.Vmid), float64(q.Ctime), a.Nome})
		}
	}
	slices.SortFunc(l, func(a, b archivioPx) int { return strings.Compare(a.Nome, b.Nome) })
	return
}

var reBackupKo = regexp.MustCompile(`ERROR: Backup of VM (\d+) failed - (.*)`)

// backupFalliti: l'elenco dei lavori dice solo «job errors»; quale macchina, sta nel registro del lavoro.
func backupFalliti(ctx context.Context, c lettorePx, nodo string) (l []copiaPx) {
	var x []struct {
		Upid, ID, Status tPx
		Endtime          nPx
	}
	if c.leggi(ctx, "/nodes/"+nodo+"/tasks?typefilter=vzdump&limit=300", &x) != nil {
		return
	}
	letti := 0
	for _, t := range x {
		s := string(t.Status)
		if t.Endtime == 0 || s == "" || s == "OK" || s == "running" || strings.HasPrefix(s, "WARNINGS") {
			continue
		}
		if letti++; letti > 12 {
			return
		}
		var r []struct{ T tPx }
		trovati := 0
		if c.leggi(ctx, "/nodes/"+nodo+"/tasks/"+url.PathEscape(string(t.Upid))+"/log?limit=20000", &r) == nil {
			for _, q := range r {
				if m := reBackupKo.FindStringSubmatch(string(q.T)); m != nil {
					n, _ := strconv.Atoi(m[1])
					l = append(l, copiaPx{n, float64(t.Endtime), taglia(m[2], 120)})
					trovati++
				}
			}
		}
		if n, err := strconv.Atoi(string(t.ID)); err == nil && trovati == 0 {
			l = append(l, copiaPx{n, float64(t.Endtime), taglia(s, 120)})
		}
	}
	return
}

var (
	reDiscoVm  = regexp.MustCompile(`^(ide|sata|scsi|virtio|mp|efidisk|tpmstate)\d+$|^rootfs$`)
	reSchedaVm = regexp.MustCompile(`^net\d+$`)
	reMacPx    = regexp.MustCompile(`(?i)\b([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b`)
	sistemiPx  = map[string]string{"l26": "Linux", "l24": "Linux", "win11": "Windows 11, Server 2022 or 2025", "win10": "Windows 10, Server 2016 or 2019", "win8": "Windows 8 or Server 2012",
		"win7": "Windows 7 or Server 2008 R2", "w2k8": "Windows Vista or Server 2008", "wxp": "Windows XP or Server 2003", "w2k3": "Windows Server 2003", "w2k": "Windows 2000", "solaris": "Solaris"}
)

func byteDi(t string) float64 {
	if t == "" {
		return 0
	}
	k := strings.IndexByte("KMGT", t[len(t)-1])
	f, err := strconv.ParseFloat(strings.TrimRight(t, "KMGT"), 64)
	if err != nil {
		return 0
	}
	return f * math.Pow(1024, float64(k+1))
}

func opzioniPx(t string) map[string]string {
	m := map[string]string{}
	for i, p := range strings.Split(t, ",") {
		k, v, si := strings.Cut(p, "=")
		if !si && i == 0 {
			k, v = "", p
		}
		m[k] = v
	}
	return m
}

func macchinaDaApi(ctx context.Context, c lettorePx, v *macchinaPx) {
	p := fmt.Sprintf("/nodes/%s/%s/%d", v.Nodo, map[bool]string{true: "lxc", false: "qemu"}[v.Contenitore], v.ID)
	conf := map[string]tPx{} // dentro possono esserci appunti e utenze: si prendono solo le voci che servono
	if c.leggi(ctx, p+"/config", &conf) != nil {
		return
	}
	var voci []string
	for k := range conf {
		voci = append(voci, k)
	}
	slices.Sort(voci)
	for _, k := range voci {
		t := string(conf[k])
		if reDiscoVm.MatchString(k) {
			o := opzioniPx(t)
			dove, _, _ := strings.Cut(o[""], ":")
			if o["media"] == "cdrom" || o[""] == "none" || dove == "" {
				continue
			}
			if strings.HasPrefix(dove, "/") {
				dove = "host disk"
			}
			v.Dischi = append(v.Dischi, discoMacchinaPx{k, dove, byteDi(o["size"])})
		} else if reSchedaVm.MatchString(k) {
			o := opzioniPx(t)
			n, _ := strconv.Atoi(o["tag"])
			v.Schede = append(v.Schede, schedaPx{Nome: k, Mac: strings.ToLower(reMacPx.FindString(t)), Ponte: o["bridge"], Vlan: n})
		}
	}
	v.Avvio = conf["onboot"] == "1"
	v.Sistema = cmp.Or(sistemiPx[string(conf["ostype"])], map[bool]string{true: string(conf["ostype"])}[v.Contenitore])
	var foto []struct {
		Name     tPx
		Snaptime nPx
	}
	if c.leggi(ctx, p+"/snapshot", &foto) == nil {
		for _, f := range foto {
			if f.Name == "current" {
				continue
			}
			v.Foto++
			if t := float64(f.Snaptime); t > 0 && (v.FotoVecchia == 0 || t < v.FotoVecchia) {
				v.FotoVecchia = t
			}
		}
	}
	if !v.Accesa {
		return
	}
	indirizzo := func(mac, ip string) {
		a, err := netip.ParseAddr(strings.Split(ip, "/")[0])
		if err != nil || !a.Is4() || a.IsLoopback() || a.IsLinkLocalUnicast() {
			return
		}
		for i := range v.Schede {
			if strings.EqualFold(v.Schede[i].Mac, mac) && !slices.Contains(v.Schede[i].IP, a.String()) {
				v.Schede[i].IP = append(v.Schede[i].IP, a.String())
			}
		}
	}
	if v.Contenitore {
		var l []struct{ Hwaddr, Inet tPx }
		if c.leggi(ctx, p+"/interfaces", &l) == nil {
			for _, x := range l {
				indirizzo(string(x.Hwaddr), string(x.Inet))
			}
		}
		return
	}
	if a := string(conf["agent"]); !strings.HasPrefix(a, "1") && !strings.Contains(a, "enabled=1") {
		return
	}
	var l struct {
		Result []struct {
			Mac tPx `json:"hardware-address"`
			IP  []struct {
				IP tPx `json:"ip-address"`
			} `json:"ip-addresses"`
		}
	}
	if c.leggi(ctx, p+"/agent/network-get-interfaces", &l) != nil {
		return // l'agente non risponde: inutile insistere
	}
	for _, x := range l.Result {
		for _, i := range x.IP {
			indirizzo(string(x.Mac), string(i.IP))
		}
	}
	var o struct {
		Result struct {
			Nome tPx `json:"pretty-name"`
		}
	}
	if c.leggi(ctx, p+"/agent/get-osinfo", &o) == nil {
		v.Sistema = cmp.Or(string(o.Result.Nome), v.Sistema)
	}
}
