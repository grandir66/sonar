package main

// Riconoscimento ATTIVO: chiede agli apparati come si chiamano e che cosa sono. Nessuna password, nessun tentativo di accesso:
// solo le domande che fanno già PC e telefoni (mDNS, SSDP, NetBIOS, DNS) e la pagina iniziale del loro sito, se ne hanno uno.

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"errors"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// scoperta: cosa ha detto di sé un apparato. Sono testi suoi, quindi da non credere sulla parola e da ripulire sempre.
type scoperta struct {
	nomi, modelli, servizi, web, upnp []string
	prodotto                          *prodotto
}

func (x *scoperta) vuota() bool {
	return len(x.nomi)+len(x.modelli)+len(x.servizi)+len(x.web)+len(x.upnp) == 0
}

func agg(l *[]string, t string) {
	if t = pulisci([]byte(t)); t != "" && !slices.Contains(*l, t) && len(*l) < 12 {
		*l = append(*l, t)
	}
}

func (s *sessione) riconosci(id []string, q colTag) error {
	miei, err := q.controlla()
	if err != nil {
		return err
	}
	s.Lock()
	defer s.Unlock()
	if err := s.stessoPosto(""); err != nil {
		return err
	}
	s.stato.Lock()
	per := perID(vista(s.stato.S))
	s.stato.Unlock()
	var l []bersaglio // qui la chiave è l'apparato: VLAN|MAC
	var ip []string
	for _, i := range id {
		d := per[i]
		if d == nil || d.Mac == "" || len(d.IP) == 0 || !interno(d.IP[0]) || slices.ContainsFunc(l, func(c bersaglio) bool { return c.chiave == i }) {
			continue
		}
		if d.produzione() && len(id) > 1 {
			return errors.New(d.chi() + " is an industrial device: query it on its own, from its details panel")
		}
		l = append(l, bersaglio{i, d.IP[0]})
		ip = append(ip, d.IP[0])
	}
	if len(l) == 0 {
		return errors.New("no device with an address to query")
	}
	if len(l) > bersagliMax {
		return errors.New("too many devices: narrow them down with the filters")
	}
	con, scheda := "mDNS, SSDP, NetBIOS, DNS, web page", s.porta
	q.Tag = q.Tag && slices.ContainsFunc(l, func(b bersaglio) bool { return b.vlan() != 0 })
	if q.Tag {
		con += ", with VLAN tag"
		s.stato.Lock()
		s.stato.mio = macDi(scheda)
		s.stato.Unlock()
	}
	s.comincia(controllo{Cosa: "Identify devices", Dove: elencoCorto(ip), Con: con, Quanti: len(l)}, func(ctx context.Context, a *attivita, st *stato) error {
		via, note, chiudi := smista(ctx, scheda, l, q.Tag, miei)
		defer chiudi()
		provati := 0
		var g sync.WaitGroup
		var m sync.Mutex
		fatti, buoni := 0, 0
		posti := make(chan struct{}, 16)
		for _, c := range l {
			g.Go(func() {
				posti <- struct{}{}
				defer func() { <-posti }()
				if ctx.Err() != nil {
					return
				}
				x := &scoperta{}
				ctx, si := via(c)
				if si {
					x = interroga(ctx, c.ip)
					st.riconosciuto(c.chiave, x)
				}
				m.Lock()
				defer m.Unlock()
				if si {
					provati++
				}
				fatti++
				if !x.vuota() {
					buoni++
				}
				s.avanza(a, fatti, buoni)
				s.Lock()
				s.giro++
				s.Unlock()
			})
		}
		g.Wait()
		return s.annota(a, note, provati)
	})
	return nil
}

func (s *stato) riconosciuto(id string, x *scoperta) {
	s.Lock()
	defer s.Unlock()
	s.segna(float64(time.Now().Unix()))
	r := s.S.Mac.di(id)
	if r == nil {
		return
	}
	for k, l := range map[string][]string{"modello": x.modelli, "servizio": x.servizi, "web": x.web, "upnp": x.upnp, "nome": x.nomi} {
		for _, t := range l {
			s.info(r, k, t)
		}
	}
	_, mac := divisa(id)
	s.mettiProdotti(mac, x.prodotto)
}

func interroga(ctx context.Context, ip string) *scoperta {
	ctx, basta := context.WithTimeout(ctx, 12*time.Second)
	defer basta()
	var parti [5]scoperta // una per domanda: i nomi escono sempre nello stesso ordine
	var g sync.WaitGroup
	for i, f := range []func(context.Context, string, *scoperta){chiediNetbios, chiediMDNS, chiediDNS, chiediSSDP, chiediWeb} {
		g.Go(func() {
			defer func() { recover() }() // una risposta storta si butta
			f(ctx, ip, &parti[i])
		})
	}
	g.Wait()
	x := &scoperta{}
	for _, p := range parti {
		if p.prodotto != nil {
			x.prodotto = p.prodotto
		}
		for _, q := range []struct {
			a *[]string
			l []string
		}{{&x.nomi, p.nomi}, {&x.modelli, p.modelli}, {&x.servizi, p.servizi}, {&x.web, p.web}, {&x.upnp, p.upnp}} {
			for _, t := range q.l {
				agg(q.a, t)
			}
		}
	}
	return x
}

// domanda manda un pacchetto e passa a f ogni risposta, finché non tace.
func domanda(ctx context.Context, ip, porta string, b []byte, attesa time.Duration, f func([]byte)) {
	c, err := allaccia(ctx, "udp4", net.JoinHostPort(ip, porta), 2*time.Second)
	if err != nil {
		return
	}
	defer c.Close()
	buf := make([]byte, 9000)
	for range 2 {
		if _, err := c.Write(b); err != nil || ctx.Err() != nil {
			return
		}
		sentito := false
		c.SetReadDeadline(time.Now().Add(attesa))
		for range 20 {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			sentito = true
			func() {
				defer func() { recover() }()
				f(buf[:n:n])
			}()
			c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		}
		if sentito {
			return
		}
	}
}

func chiediNetbios(ctx context.Context, ip string, x *scoperta) {
	q := append([]byte{0x44, 0x41, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32}, "CK"+strings.Repeat("To", 30)...)
	domanda(ctx, ip, "137", append(q, 0, 0, 0x21, 0, 1), time.Second, func(d []byte) { leggiNetbios(d, x) })
}

func leggiNetbios(d []byte, x *scoperta) {
	_, o := nomeDNS(d, 12)
	o += 10
	n := int(d[o])
	for i := range min(n, 40) {
		v := d[o+1+i*18 : o+19+i*18]
		if v[15] == 0 && v[16]&0x80 == 0 { // nome del computer, non del gruppo
			agg(&x.nomi, strings.TrimSpace(string(v[:15])))
		}
	}
}

func domandaDNS(nomi ...string) []byte {
	b := []byte{0, 0, 0, 0, 0, byte(len(nomi)), 0, 0, 0, 0, 0, 0}
	for _, n := range nomi {
		for _, p := range strings.Split(n, ".") {
			p = p[:min(len(p), 63)]
			b = append(append(b, byte(len(p))), p...)
		}
		b = append(b, 0, 0, 12, 0, 1)
	}
	return b
}

func chiediMDNS(ctx context.Context, ip string, x *scoperta) {
	p := strings.Split(ip, ".")
	slices.Reverse(p)
	var tipi []string
	leggi := func(d []byte) { leggiMDNS(d, x, &tipi) }
	domanda(ctx, ip, "5353", domandaDNS("_services._dns-sd._udp.local", strings.Join(p, ".")+".in-addr.arpa"), 1200*time.Millisecond, leggi)
	if len(tipi) > 0 {
		domanda(ctx, ip, "5353", domandaDNS(tipi[:min(len(tipi), 12)]...), 1200*time.Millisecond, leggi)
	}
}

var reTipoMDNS = regexp.MustCompile(`^_[A-Za-z0-9-]+\._(tcp|udp)\.local$`)

// leggiMDNS: servizi, nome e modello. Il modello sta nei testi liberi (TXT), ogni marca con la sua sigla.
func leggiMDNS(d []byte, x *scoperta, tipi *[]string) {
	o := 12
	for range min(u16(d, 4), 60) {
		_, o = nomeDNS(d, o)
		o += 4
	}
	for range min(u16(d, 6)+u16(d, 8)+u16(d, 10), 120) {
		var n string
		n, o = nomeDNS(d, o)
		ty, ln := u16(d, o), u16(d, o+8)
		o += 10
		switch ty {
		case 12:
			q, _ := nomeDNS(d, o)
			switch {
			case strings.HasPrefix(n, "_services."):
				if reTipoMDNS.MatchString(q) && !slices.Contains(*tipi, q) {
					*tipi = append(*tipi, q)
					agg(&x.servizi, q)
				}
			case strings.HasSuffix(n, ".in-addr.arpa"):
				agg(&x.nomi, q)
			case strings.HasSuffix(n, ".local"):
				agg(&x.servizi, q)
			}
		case 1:
			if strings.HasSuffix(n, ".local") {
				agg(&x.nomi, n)
			}
		case 16:
			for t := fetta(d, o, o+ln); len(t) > 0; {
				k := int(t[0])
				c, v, ok := strings.Cut(string(fetta(t, 1, 1+k)), "=")
				if c = strings.ToLower(c); ok && (c == "model" || c == "md" || c == "ty" || c == "am" || c == "usb_mdl") {
					agg(&x.modelli, v)
				}
				t = t[min(len(t), 1+k):]
			}
		}
		o += ln
	}
}

func chiediDNS(ctx context.Context, ip string, x *scoperta) {
	ctx, basta := context.WithTimeout(ctx, 4*time.Second)
	defer basta()
	l, _ := net.DefaultResolver.LookupAddr(ctx, ip)
	if len(l) > 0 {
		agg(&x.nomi, strings.TrimSuffix(l[0], "."))
	}
}

var reLocation = regexp.MustCompile(`(?im)^location: *(\S+)`)

func chiediSSDP(ctx context.Context, ip string, x *scoperta) {
	dove := ""
	domanda(ctx, ip, "1900", []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n"), 1500*time.Millisecond, func(d []byte) {
		if m := reServer.FindSubmatch(d); m != nil {
			agg(&x.upnp, string(m[1]))
		}
		if m := reLocation.FindSubmatch(d); m != nil && dove == "" {
			dove = string(m[1])
		}
	})
	// la descrizione si scarica solo dall'apparato stesso: l'indirizzo lo sceglie lui
	u, err := url.Parse(dove)
	if dove == "" || err != nil || u.Scheme != "http" || u.Hostname() != ip {
		return
	}
	b, _ := scarica(ctx, u.String())
	leggiUPnP(b, x)
}

func leggiUPnP(b []byte, x *scoperta) {
	var r struct {
		D struct {
			Nome    string `xml:"friendlyName"`
			Marca   string `xml:"manufacturer"`
			Modello string `xml:"modelName"`
			Numero  string `xml:"modelNumber"`
			Seriale string `xml:"serialNumber"`
		} `xml:"device"`
	}
	if xml.Unmarshal(b, &r) != nil {
		return
	}
	agg(&x.nomi, r.D.Nome)
	agg(&x.modelli, strings.Join(strings.Fields(r.D.Marca+" "+r.D.Modello+" "+r.D.Numero), " "))
	if t := r.D.Marca + " " + r.D.Modello; r.D.Modello != "" && !reSistema.MatchString(t) {
		x.prodotto = (&prodotto{Da: daUPnP, Marca: r.D.Marca, Modello: r.D.Modello, Seriale: r.D.Seriale}).pulito()
	}
}

// scarica una pagina, al massimo 256 kB. Non segue rimandi verso altri apparati.
func scarica(ctx context.Context, u string) ([]byte, http.Header) { return scaricaCon(ctx, u, "", nil) }

// scaricaCon manda anche una domanda, per i servizi che la vogliono.
func scaricaCon(ctx context.Context, u, tipo string, corpo []byte) ([]byte, http.Header) {
	casa, err := url.Parse(u)
	if err != nil {
		return nil, nil
	}
	t := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, _, dove string) (net.Conn, error) {
		return allaccia(ctx, "tcp4", dove, 4*time.Second)
	}, DisableKeepAlives: true, TLSHandshakeTimeout: 4 * time.Second,
		// certificati fatti in casa e cifrature vecchie sono la norma: qui si guarda soltanto, non si manda niente di riservato
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}}
	c := http.Client{Transport: t, Timeout: 5 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Hostname() != casa.Hostname() || len(via) > 3 {
			return http.ErrUseLastResponse
		}
		return nil
	}}
	metodo := http.MethodGet
	if tipo != "" {
		metodo = http.MethodPost
	}
	r, err := http.NewRequestWithContext(ctx, metodo, u, bytes.NewReader(corpo))
	if err != nil {
		return nil, nil
	}
	if tipo != "" {
		r.Header.Set("Content-Type", tipo)
	}
	r.Header.Set("User-Agent", "Mozilla/5.0")
	a, err := c.Do(r)
	if err != nil {
		return nil, nil
	}
	defer a.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(a.Body, 256<<10))
	return b, a.Header
}

var reTitolo = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func chiediWeb(ctx context.Context, ip string, x *scoperta) {
	for _, s := range []string{"http://", "https://"} {
		b, h := scarica(ctx, s+ip+"/")
		if h == nil {
			continue
		}
		if m := reTitolo.FindSubmatch(b); m != nil {
			agg(&x.web, html.UnescapeString(string(bytes.TrimSpace(m[1]))))
		}
		agg(&x.web, h.Get("Server"))
		if len(x.web) > 0 {
			return
		}
	}
}

// Dal nome del prodotto al tipo. Solo parole che non lasciano dubbi.
var regoleTesto = []regolaTipo{
	{"Printers", regexp.MustCompile(`(?i)laserjet|officejet|deskjet|pagewide|imagerunner|bizhub|ecosys|workforce|\bprinter\b|stampante|phaser|versalink|altalink`)},
	{"NAS", regexp.MustCompile(`(?i)diskstation|rackstation|synology|\bqnap\b|\bqts\b|truenas|freenas|readynas`)},
	{"Cameras", regexp.MustCompile(`(?i)ip ?cam|network camera|\bnvr\b|\bdvr\b|hikvision|dahua|webcam`)},
	{tipoSwitch, regexp.MustCompile(`(?i)routeros|fortigate|pfsense|opnsense|edgerouter|edgeswitch|\bswitch\b|procurve|comware|openwrt|fritz!?box|webfig`)},
	{"TVs", regexp.MustCompile(`(?i)smart ?tv|bravia|chromecast|apple ?tv|\broku\b|webos`)},
	{"Phones", regexp.MustCompile(`(?i)yealink|\bSIP-T\d|^T[345]\d[A-Z]?$|\bsnom\b|grandstream|polycom|ip phone`)},
	{"Server", regexp.MustCompile(`(?i)proxmox|-pve\b|esxi|vmware|idrac|\bilo\b|xclarity|windows server`)},
	{"Other", regexp.MustCompile(`(?i)\bsonos\b|philips hue|hue bridge|\btado\b|shelly|tasmota|home assistant`)},
}

func tipoDaTesto(r *record) string {
	t := strings.Join(slices.Concat(r.Info.di("modello"), r.Info.di("web"), r.Info.di("upnp")), " ")
	for _, x := range regoleTesto {
		if t != "" && x.re.MatchString(t) {
			return x.nome
		}
	}
	return ""
}
