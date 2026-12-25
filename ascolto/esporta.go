package main

// Tabelle CSV, report e PDF.

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

//go:embed web/report.css
var cssReport string

func quando(t float64, f string) string {
	if t == 0 {
		return "-"
	}
	return time.Unix(int64(t), 0).Format(f)
}

// tabellaCSV: un nome annunciato in rete non deve diventare una formula.
func tabellaCSV(righe [][]string) []byte {
	b := bytes.NewBufferString("\xef\xbb\xbf")
	w := csv.NewWriter(b)
	w.Comma, w.UseCRLF = ';', true
	for _, r := range righe {
		for i, x := range r {
			if x != "" && x != "-" && strings.ContainsRune("=+-@", rune(x[0])) {
				r[i] = "'" + x
			}
		}
		w.Write(r)
	}
	w.Flush()
	return b.Bytes()
}

// perIndirizzo ordina gli apparati per IP; chi non ne ha va in fondo.
func perIndirizzo(a, b *dispositivo) int {
	if len(a.IP) == 0 || len(b.IP) == 0 {
		return cmp.Compare(len(b.IP), len(a.IP)) * min(1, len(a.IP)+len(b.IP))
	}
	return confrontaIP(a.IP[0], b.IP[0])
}

func csvInventario(v *vistaRete) []byte {
	out := [][]string{{"VLAN", "IP", "MAC", "Name", "Type", "Evidence", "Vendor", "Roles", "Offers", "Details", "Protocols", "First seen", "Last seen", "Found by", "Open ports", "Switch", "Switch port", "Model", "Operating system", "Domain", "Problems found", "Manufacturer", "Product model", "Serial", "Firmware", "Runs on", "Active Directory domain", "Last sign-in", "To check"}}
	l := append(slices.Clone(v.Dispositivi), v.NonSentiti...)
	slices.SortStableFunc(l, func(a, b *dispositivo) int { return cmp.Or(ordineVlan(a.Vlan)-ordineVlan(b.Vlan), perIndirizzo(a, b)) })
	for _, d := range l {
		var det, off []string
		for _, k := range d.Info.chiavi {
			det = append(det, k+": "+strings.Join(d.Info.m[k], ", "))
		}
		for _, z := range d.Offre {
			off = append(off, z.Nome+" "+z.Porta)
		}
		if len(off) == 0 {
			off = d.Annuncia
		}
		const f = "02/01/2006 15:04:05"
		pr := cmp.Or(d.Prodotto, &prodotto{})
		out = append(out, []string{elencoVlan([]int{d.Vlan}), strings.Join(d.IP, " "), d.Mac, d.Nome, d.Tipo, d.TipoDa, d.Prod, strings.Join(d.Ruoli, ", "),
			strings.Join(off, ", "), strings.Join(det, " | "), strings.Join(d.Proto, ", "), quando(d.Primo, f), quando(d.Ultimo, f), d.comeTrovato(), d.elencoPorte(), d.dove(0), d.dove(1), strings.Join(d.Info.di("modello"), ", "),
			cmp.Or(d.sunto().Sistema, d.sistemaPx(), d.sistemaAD()), d.datoAFondo("Domain"), d.AFondo.elencoProblemi(), pr.Marca, pr.Modello, pr.Seriale, pr.Firmware, d.sunto().Host, d.sunto().Dominio, quando(d.sunto().Accesso, "02/01/2006"), d.sunto().Male})
	}
	return tabellaCSV(out)
}

func (d *dispositivo) comeTrovato() string {
	if d.Dichiarato != "" {
		return strings.TrimSuffix("not heard, from "+d.Dichiarato+": "+d.Nota, ": ")
	}
	if d.N == 0 && d.Cercato > 0 {
		return "searching"
	}
	if d.N == 0 && d.Tabella > 0 {
		return "from a switch table"
	}
	return "listening"
}

// dove: lo switch o la porta a cui è attaccato, solo quando è certo.
func (d *dispositivo) dove(i int) string {
	if d.Attacco == nil || !d.Attacco.Certo {
		return ""
	}
	return []string{d.Attacco.Switch, d.Attacco.Porta}[i]
}

func csvConfronto(c *confronto) []byte {
	r := [][]string{{"What", "Device", "IP", "MAC", "Type", "Before", "Now"}}
	for _, x := range c.Righe {
		r = append(r, []string{map[string]string{"nuovo": "New", "cambiato": "Changed", "manca": "Not seen now"}[x.Cosa], x.Chi, x.IP, x.Mac, x.Tipo, x.Prima, x.Ora})
	}
	return tabellaCSV(r)
}

func righePorte(x switchVisto, per map[string]*dispositivo) (r [][]string) {
	for _, p := range x.Porte {
		if !p.Accesa && p.Quanti == 0 && p.Errori == 0 {
			continue
		}
		var l []string
		for _, id := range p.Apparati[:min(len(p.Apparati), 8)] {
			l = append(l, per[id].chi())
		}
		if n := len(p.Apparati); n > 8 {
			l = append(l, fmt.Sprintf("and %d more", n-8))
		}
		v := ""
		if p.Vlan > 0 {
			v = strconv.Itoa(p.Vlan)
		}
		r = append(r, []string{cmp.Or(x.Nome, x.IP), p.Nome, p.Note, se(p.Accesa), strconv.Itoa(p.Mbit), v, strconv.FormatUint(p.Errori, 10), strings.TrimSpace(p.Vicino + " " + p.VicinoP), strings.Join(l, ", ")})
	}
	return
}

var titoliPorte = []string{"Switch", "Port", "Label", "Up", "Mbit/s", "VLAN", "Errors", "Connected to", "Devices"}

func (d *dispositivo) elencoPorte() string {
	if d.Porte == nil {
		return ""
	}
	if len(d.Porte.Aperte) == 0 {
		return "none"
	}
	var l []string
	for _, p := range d.Porte.Aperte {
		l = append(l, strings.TrimSpace(p.Nome+" "+p.Porta+" "+p.Versione))
	}
	return strings.Join(l, ", ")
}

func perID(v *vistaRete) map[string]*dispositivo {
	m := map[string]*dispositivo{}
	for _, d := range v.Dispositivi {
		m[d.ID] = d
	}
	return m
}

func csvLegami(v *vistaRete) []byte {
	out := [][]string{{"From", "From name", "To", "To name", "Protocols", "Bytes", "Packets", "Requested via ARP"}}
	per := perID(v)
	capo := func(id string) (string, string) {
		d := per[id]
		if d == nil {
			return "Internet", ""
		}
		if len(d.IP) > 0 {
			return d.IP[0], d.Nome
		}
		return d.Mac, d.Nome
	}
	for _, l := range v.Legami {
		a, an := capo(l.A)
		b, bn := capo(l.B)
		out = append(out, []string{a, an, b, bn, strings.Join(l.Proto.chiavi, ", "), strconv.FormatInt(l.Byte, 10), strconv.Itoa(l.N), se(l.Cerca)})
	}
	return tabellaCSV(out)
}

func se2(x bool, t string) string {
	if x {
		return t
	}
	return ""
}

func se(x bool) string {
	if x {
		return "yes"
	}
	return ""
}

func tabella(titoli []string, righe [][]string) string {
	var b strings.Builder
	b.WriteString("<table><thead><tr>")
	for _, t := range titoli {
		b.WriteString("<th>" + html.EscapeString(t) + "</th>")
	}
	b.WriteString("</tr></thead><tbody>")
	for _, r := range righe {
		b.WriteString("<tr>")
		for _, c := range r {
			b.WriteString("<td>" + html.EscapeString(c) + "</td>")
		}
		b.WriteString("</tr>")
	}
	b.WriteString("</tbody></table>")
	return b.String()
}

// ordineVlan: quelle non note in fondo.
func ordineVlan(v int) int {
	if v < 0 {
		return 5000
	}
	return v
}

func nomeVlan(v int) string {
	if v == 0 {
		return "untagged"
	}
	if v < 0 {
		return "VLAN not known"
	}
	return "VLAN " + strconv.Itoa(v)
}

func report(v *vistaRete, svg string, pagine []string) string {
	e := html.EscapeString
	titolo := cmp.Or(v.Titolo, "Sonar")
	inizio := 0.0
	if v.Inizio != nil {
		inizio = *v.Inizio
	}
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	tab := func(t []string, r [][]string) { b.WriteString(tabella(t, r)) }
	const f = "02/01/2006 15:04"
	p("<h1>%s</h1><p>Passive listening from %s to %s. %d distinct MACs, %d packets. Devices that are off or silent do not appear. "+
		"Device types and network uses are likely guesses, based on announcements and network card vendors.</p>", e(titolo), quando(inizio, f), quando(v.Ora, f), v.MacDistinti, v.Pacchetti)
	p(`<div class="mappa">%s</div><h2>Networks</h2>`, svg)
	var r [][]string
	for _, x := range v.Reti {
		var ip, da []string
		for _, g := range x.Gateway {
			ip, da = append(ip, g.IP), append(da, g.Da)
		}
		r = append(r, []string{x.Cidr, nomeVlan(x.Vlan), cmp.Or(x.Nome, "mostly: "+x.Ipotesi), strconv.Itoa(x.N), cmp.Or(strings.Join(ip, ", "), "not seen"), strings.Join(da, ", ")})
	}
	tab([]string{"Network", "VLAN", "Name", "Devices", "Gateway", "How"}, r)
	p("<h2>Routers and links</h2>")
	r = nil
	for _, x := range v.Router {
		var reti []string
		for _, q := range x.Reti {
			_, c := divisa(q)
			reti = append(reti, c)
		}
		r = append(r, []string{cmp.Or(x.Nome, x.Prod), strings.Join(x.IP, ", "), x.Mac, strings.Join(reti, ", "), strings.Join(x.Ruoli, ", ")})
	}
	tab([]string{"Device", "Addresses", "MAC", "Networks served", "Roles"}, r)
	if len(v.Vicini) > 0 {
		p("<h3>Switch we were connected to</h3>")
		r = nil
		for _, x := range v.Vicini {
			r = append(r, []string{x.di("nome"), x.di("modello"), cmp.Or(x.di("porta"), x.di("porta_descr")), x.di("gestione"), x.di("mac")})
		}
		tab([]string{"Name", "Model", "Port", "Management", "MAC"}, r)
	}
	if len(v.Percorso) > 0 {
		var t []string
		for _, x := range v.Percorso {
			t = append(t, fmt.Sprintf("%d. %s", x.N, cmp.Or(x.IP, "no reply")))
		}
		p("<h3>Path to the Internet (active scan)</h3><p>%s</p>", e(strings.Join(t, " → ")))
	}
	if len(v.Switch) > 0 {
		p("<h2>Links between switches</h2>")
		r = nil
		for _, c := range v.Cavi {
			r = append(r, []string{cmp.Or(v.Switch[c.A].Nome, v.Switch[c.A].IP), c.PortaA, c.NomeB, c.PortaB, strconv.Itoa(c.Mbit), c.Da})
		}
		tab([]string{"From", "Port", "To", "Port", "Mbit/s", "How we know"}, r)
		r = nil
		for _, x := range v.Switch {
			r = append(r, righePorte(x, perID(v))...)
		}
		p("<h2>Switch ports</h2>")
		tab(titoliPorte, r)
		for _, x := range v.Switch {
			if x.Errori != nil {
				p("<h2>Port errors of %s</h2><p>Two readings %d seconds apart. %d ports without relevant errors.%s</p>", e(cmp.Or(x.Nome, x.IP)), x.Errori.Secondi, x.Errori.Sane,
					e(se2(len(x.Errori.Mancano) > 0, " Not provided by this switch: "+strings.Join(x.Errori.Mancano, ", ")+".")))
				tab(titoliErrori, righeErrori(x))
			}
		}
	}
	p("<h2>To check</h2>")
	if len(v.Avvisi) == 0 {
		p("<p>Nothing to report.</p>")
	} else {
		r = nil
		for _, a := range v.Avvisi {
			r = append(r, []string{a.Testo})
		}
		tab([]string{"What"}, r)
	}
	p("<h2>Devices by type</h2>")
	tipi := nuova[int]()
	for _, d := range v.Dispositivi {
		tipi.metti(d.Tipo, tipi.di(d.Tipo)+1)
	}
	slices.SortStableFunc(tipi.chiavi, func(x, y string) int { return tipi.m[y] - tipi.m[x] })
	r = nil
	for _, t := range tipi.chiavi {
		r = append(r, []string{t, strconv.Itoa(tipi.m[t])})
	}
	tab([]string{"Type", "Count"}, r)
	p("<h2>Protocols detected</h2>")
	r = nil
	for _, x := range v.Protocolli {
		r = append(r, []string{x.Nome, x.Famiglia, x.Cosa, se(x.Chiaro), strconv.Itoa(x.N), elencoVlan(x.Vlan)})
	}
	tab([]string{"Protocol", "Family", "What it does", "Unencrypted", "Devices", "VLAN"}, r)
	if len(v.Servizi) > 0 {
		p("<h2>Services in use</h2>")
		per := perID(v)
		r = nil
		for _, z := range v.Servizi[:min(len(v.Servizi), 150)] {
			r = append(r, []string{per[z.Server].chi(), z.Nome, z.Porta, strconv.Itoa(z.Clienti), se(z.Fuori > 0)})
		}
		tab([]string{"Server", "Service", "Port", "Devices using it", "Also from the Internet"}, r)
	}
	if len(v.Controlli) > 0 {
		p("<h2>Active scans</h2><p>These scans transmitted on the network, at the request of the person using the program.</p>")
		r = nil
		for _, c := range v.Controlli {
			r = append(r, []string{quando(c.Ora, f), c.Cosa, c.Dove, c.Con, strconv.Itoa(c.Quanti), strconv.Itoa(c.Trovati), c.Esito})
		}
		tab([]string{"When", "Scan", "Where", "With", "Addresses", "Replied", "Result"}, r)
		r = nil
		for _, d := range v.Dispositivi {
			if d.Porte != nil && len(d.Porte.Aperte) > 0 {
				r = append(r, []string{d.IP[0], d.Nome, d.elencoPorte()})
			}
		}
		if len(r) > 0 {
			p("<h2>Open ports</h2>")
			tab([]string{"IP", "Name", "Ports and services"}, r)
		}
		r = nil
		var q [][]string
		for _, d := range v.Dispositivi {
			if d.AFondo != nil {
				for _, x := range d.AFondo.Dati {
					r = append(r, []string{d.IP[0], d.Nome, x.Cosa, x.Valore, x.Da})
				}
				for _, x := range d.AFondo.Problemi {
					q = append(q, []string{d.IP[0], d.Nome, x.Testo, x.Da})
				}
			}
		}
		if len(r) > 0 {
			p("<h2>Deep scan</h2><p>Declared by the devices or guessed by nmap.</p>")
			tab([]string{"IP", "Name", "What", "Value", "From"}, r)
		}
		if len(q) > 0 {
			p("<h2>Problems found by the Deep scan</h2>")
			tab([]string{"IP", "Name", "Problem", "From"}, q)
		}
	}
	if len(v.Proxmox) > 0 {
		for _, t := range tabellePx(v) {
			p("<h2>Hypervisors: %s</h2>", e(t.nome))
			tab(t.titoli, t.righe)
		}
	}
	for _, t := range tabelleAD(v.Dominio) {
		p("<h2>Active Directory: %s</h2>", e(t.nome))
		tab(t.titoli, t.righe)
	}
	for _, s := range pagine {
		p(`<div class="mappa" style="break-before:page;break-after:auto">%s</div>`, s)
	}
	p(`<h2 class="nuova">Device list</h2>`)
	for _, x := range v.Vlan {
		var l []*dispositivo
		for _, d := range v.Dispositivi {
			if d.Vlan == x.ID {
				l = append(l, d)
			}
		}
		slices.SortStableFunc(l, perIndirizzo)
		r = nil
		for _, d := range l {
			ip := strings.Join(d.IP[:min(len(d.IP), 3)], ", ")
			if n := len(d.IP); n > 3 {
				ip += fmt.Sprintf(" and %d more", n-3)
			}
			r = append(r, []string{ip, d.Mac, d.Nome, d.Tipo, d.Prod, strings.Join(d.Proto, ", ")})
		}
		n := nomeVlan(x.ID)
		p(`<h3>%s: %d</h3><div class="fitto">`, strings.ToUpper(n[:1])+n[1:], x.N)
		tab([]string{"IP", "MAC", "Name", "Type", "Vendor", "Protocols"}, r)
		p("</div>")
	}
	return `<!doctype html><html lang="en"><meta charset="utf-8"><title>` + e(titolo) + "</title><style>" + cssReport + "</style><body>" + b.String() + "</body></html>"
}

// pdf stampa il report con Chrome, Edge o Chromium: falso se non ce n'è uno o non ci riesce.
func pdf(origine, dest string) bool {
	l := []string{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", "/Applications/Chromium.app/Contents/MacOS/Chromium"}
	for _, n := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "chrome", "msedge"} {
		l = append(l, trova(n))
	}
	for _, x := range l {
		if _, err := os.Stat(x); x == "" || err != nil {
			continue
		}
		t, err := os.MkdirTemp("", "sonar-pdf-")
		if err != nil {
			return false
		}
		arg := []string{"--headless", "--disable-gpu", "--no-pdf-header-footer", "--user-data-dir=" + t, "--print-to-pdf=" + dest, (&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(origine), "/")}).String()}
		if os.Geteuid() == 0 {
			arg = append([]string{"--no-sandbox"}, arg...)
		}
		c, basta := context.WithTimeout(context.Background(), time.Minute)
		exec.CommandContext(c, x, arg...).Run()
		basta()
		os.RemoveAll(t)
		if _, err := os.Stat(dest); err == nil {
			return true
		}
	}
	return false
}

// drawioBuono: un solo documento XML di draw.io, ben formato. I testi presi dalla rete arrivano già protetti due volte, per l'XML e per l'HTML delle scritte.
func drawioBuono(s string) bool {
	d, primo := xml.NewDecoder(strings.NewReader(s)), true
	for {
		t, err := d.Token()
		if err == io.EOF {
			return !primo
		}
		if err != nil {
			return false
		}
		if e, ok := t.(xml.StartElement); ok {
			if primo && e.Name.Local != "mxfile" {
				return false
			}
			primo = false
			for _, a := range e.Attr {
				if (a.Name.Local == "label" || a.Name.Local == "value") && reDisegnoCattivo.MatchString(a.Value) {
					return false
				}
			}
		}
	}
}

type disegni struct {
	Svg, Svg2, Png, Png2 string
	Svg3, Png3           string // il diagramma, se c'è
	Pagine               []string
	Drawio               string
}

// solo dentro i tag: un nome di apparato può contenere qualunque testo, ma lì è già protetto
var reDisegnoCattivo = regexp.MustCompile(`(?i)<\s*(script|foreignObject|a|iframe|image|use)\b|<[^>]*\son\w+\s*=`)

func (s *sessione) esporta(x disegni) (map[string]any, error) {
	for _, q := range append([]string{x.Svg, x.Svg2, x.Svg3}, x.Pagine...) {
		if reDisegnoCattivo.MatchString(q) {
			return nil, errors.New("invalid drawing")
		}
	}
	var png [2][]byte
	for i, q := range []string{x.Png, x.Png2} {
		_, b, _ := strings.Cut(q, ",")
		var err error
		if png[i], err = base64.StdEncoding.DecodeString(b); err != nil || len(b) == 0 {
			return nil, errors.New("invalid image")
		}
	}
	if x.Drawio != "" && !drawioBuono(x.Drawio) {
		return nil, errors.New("invalid drawing")
	}
	s.Lock()
	st := s.stato
	st.Lock()
	v := vista(st.S)
	st.Unlock()
	if len(v.Dispositivi) == 0 {
		s.Unlock()
		return nil, errors.New("there is nothing to export yet")
	}
	_, err := s.scrivi()
	d, conf := s.dir, s.conf
	s.Unlock()
	if err != nil {
		return nil, err
	}
	var png3 []byte
	if _, b, _ := strings.Cut(x.Png3, ","); b != "" && x.Svg3 != "" {
		if png3, err = base64.StdEncoding.DecodeString(b); err != nil {
			return nil, errors.New("invalid image")
		}
	}
	file := map[string][]byte{
		"map.png": png[0], "map.svg": []byte(x.Svg), "device-map.png": png[1], "device-map.svg": []byte(x.Svg2),
		"connections.csv": csvLegami(v), "inventory.csv": csvInventario(v), "products.csv": tabellaCSV(righeProdotti(v.Inventario)), "report.html": []byte(report(v, x.Svg, x.Pagine[:min(len(x.Pagine), 200)])),
	}
	if png3 != nil {
		file["diagram.png"], file["diagram.svg"] = png3, []byte(x.Svg3)
	}
	if len(v.Switch) > 0 {
		r := [][]string{titoliPorte}
		for _, x := range v.Switch {
			r = append(r, righePorte(x, perID(v))...)
		}
		file["switch-ports.csv"] = tabellaCSV(r)
		r = [][]string{titoliErrori}
		for _, x := range v.Switch {
			r = append(r, righeErrori(x)...)
		}
		if len(r) > 1 {
			file["port-errors.csv"] = tabellaCSV(r)
		}
	}
	if len(v.Proxmox) > 0 {
		for _, t := range tabellePx(v) {
			file[t.file] = tabellaCSV(append([][]string{t.titoli}, t.righe...))
		}
	}
	for _, t := range tabelleAD(v.Dominio) {
		file[t.file] = tabellaCSV(append([][]string{t.titoli}, t.righe...))
	}
	if x.Drawio != "" { // ogni volta un file nuovo: quello di prima può essere già stato sistemato a mano
		file["network "+time.Now().Format("2006-01-02 15.04.05")+".drawio"] = []byte(x.Drawio)
	}
	if conf != nil && conf.di == st {
		file["comparison.csv"] = csvConfronto(conf)
	}
	for n, b := range file {
		if err := os.WriteFile(filepath.Join(d, n), b, 0o600); err != nil {
			return nil, err
		}
	}
	p := filepath.Join(d, "report.pdf")
	os.Remove(p)
	return map[string]any{"cartella": d, "pdf": pdf(filepath.Join(d, "report.html"), p)}, nil
}
