package main

// Il frontale di uno switch: quali porte sono prese vere, in che ordine, e la tabella del cablaggio per Excel.
// SNMP elenca insieme prese, VLAN, ponti e gruppi: si distinguono dal tipo, quando c'è, e dal nome.

import (
	"archive/zip"
	"bytes"
	"cmp"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// 1 altro, 24 interna, 53 virtuale, 131 tunnel, 135 e 136 VLAN, 161 gruppo di porte, 209 ponte
var tipiVirtuali = []uint64{1, 24, 53, 131, 135, 136, 161, 209}

// posto di una porta nel disegno. N è il numero scritto sopra la presa.
type posto struct {
	Gruppo string `json:"gruppo"`
	N      int    `json:"n"`
}

var (
	// UniFi ed EdgeSwitch 0/1; HP e altri 1/1; MikroTik ether1, sfp-sfpplus1, sfp28-1, qsfp28-1-1; Cisco Gi1/0/1; Linux eth0, swp1
	rePresa = regexp.MustCompile(`(?i)^((?:\d+/)+|ether|combo|q?sfp[a-z0-9]*-(?:[a-z]+|(?:\d+-)?)|(?:fa|gi|te|tw|twe|fo|hu|fastethernet|gigabitethernet|tengigabitethernet|twentyfivegige|fortygigabitethernet|hundredgige) ?(?:\d+/)*|(?:ge|xe|et)-?(?:\d+/)*|eth|swp|lan|port ?)?(\d{1,3})$`)
	// quante prese in rame ha uno switch che ne dichiara in tutto tante così: le altre sono in fibra
	inRame = map[int]int{10: 8, 18: 16, 20: 16, 26: 24, 28: 24, 50: 48, 52: 48, 54: 48}
)

// prese: numero di porta → posto. Vuoto se dai nomi non si capisce.
func (x *switchLetto) prese() map[int]posto {
	out, quante, zero := map[int]posto{}, map[string]int{}, false
	for _, p := range x.Porte {
		m := rePresa.FindStringSubmatch(p.Nome)
		if m == nil || slices.Contains(tipiVirtuali, uint64(p.Tipo)) && p.Tipo != 0 {
			continue
		}
		n, _ := strconv.Atoi(m[2])
		out[p.I] = posto{strings.TrimSpace(m[1]), n}
		zero = zero || m[1] == "0/"
	}
	for i, q := range out {
		if zero && q.Gruppo != "0/" { // dove le prese sono 0/n, 3/n sono gruppi di porte e 5/1 il processore
			delete(out, i)
			continue
		}
		quante[q.Gruppo]++
	}
	for i, q := range out {
		if r := inRame[quante[q.Gruppo]]; r > 0 && strings.HasSuffix(q.Gruppo, "/") && q.N > r {
			q.Gruppo += " uplink"
			out[i] = q
		}
	}
	if len(out) < 2 {
		return nil
	}
	return out
}

var titoliCablaggio = []string{"Port", "Label", "State", "Mbit/s", "VLAN", "Connected to", "IP", "MAC", "Patch panel", "Wall outlet", "Floor", "Room", "User", "Notes"}

// righeCablaggio: una riga per presa; le ultime colonne restano vuote, le riempie chi guarda l'armadio.
func righeCablaggio(x switchVisto, per map[string]*dispositivo) (r [][]string) {
	nessuna := !slices.ContainsFunc(x.Porte, func(p portaVista) bool { return p.Posto != nil })
	for _, p := range x.Porte {
		if p.Posto == nil && !nessuna {
			continue
		}
		stato, vlan, mbit, ip, mac := "nothing connected", "", "", "", ""
		if p.Accesa {
			stato = "in use"
			if p.Mbit > 0 {
				mbit = strconv.Itoa(p.Mbit)
			}
		}
		if p.Vlan > 0 {
			vlan = strconv.Itoa(p.Vlan)
		}
		chi := strings.TrimSpace(p.Vicino + " " + p.VicinoP)
		var l []string
		for _, id := range p.Apparati {
			l = append(l, per[id].chi())
		}
		if len(p.Apparati) == 1 {
			d := per[p.Apparati[0]]
			mac = d.Mac
			if len(d.IP) > 0 {
				ip = d.IP[0]
			}
		}
		if chi == "" {
			chi = strings.Join(l[:min(len(l), 4)], ", ")
			if len(l) > 4 {
				chi += fmt.Sprintf(" and %d more", len(l)-4)
			}
		}
		r = append(r, []string{p.Nome, p.Note, stato, mbit, vlan, chi, ip, mac, "", "", "", "", "", ""})
	}
	return
}

type foglio struct {
	nome   string
	righe  [][]string // la prima è l'intestazione
	larghe []int
}

var largheCablaggio = []int{16, 24, 18, 9, 8, 34, 16, 19, 14, 14, 9, 16, 20, 30}

// nomeFoglio: Excel vuole al più 31 caratteri, senza alcuni segni, e nessun nome uguale a un altro.
func nomeFoglio(n string, gia map[string]bool) string {
	n = strings.Trim(strings.Map(func(r rune) rune {
		if strings.ContainsRune(`[]:*?/\`, r) {
			return '-'
		}
		return r
	}, n), "' ")
	n = cmp.Or(n, "Switch")
	out := taglia(n, 31)
	for i := 2; gia[strings.ToLower(out)]; i++ {
		out = taglia(n, 27) + " " + strconv.Itoa(i)
	}
	gia[strings.ToLower(out)] = true
	return out
}

// excel scrive un file .xlsx: testo semplice, intestazione ferma e filtri. I valori sono testo, mai formule.
func excel(l []foglio) ([]byte, error) {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	metti := func(nome, t string) error {
		w, err := z.Create(nome)
		if err == nil {
			_, err = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n" + t))
		}
		return err
	}
	e := func(s string) string {
		var o bytes.Buffer
		xml.EscapeText(&o, []byte(s))
		return o.String()
	}
	const ns = `xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"`
	const rel = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
	var tipi, fogli, legami strings.Builder
	gia := map[string]bool{}
	var err error
	for i, f := range l {
		n := i + 1
		fmt.Fprintf(&tipi, `<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`, n)
		fmt.Fprintf(&fogli, `<sheet name="%s" sheetId="%d" r:id="rId%d"/>`, e(nomeFoglio(f.nome, gia)), n, n)
		fmt.Fprintf(&legami, `<Relationship Id="rId%d" Type="%s/worksheet" Target="worksheets/sheet%d.xml"/>`, n, rel, n)
		var s strings.Builder
		s.WriteString(`<worksheet ` + ns + `><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>`)
		for c, w := range f.larghe {
			fmt.Fprintf(&s, `<col min="%d" max="%d" width="%d" customWidth="1"/>`, c+1, c+1, w)
		}
		s.WriteString(`</cols><sheetData>`)
		for r, riga := range f.righe {
			stile := 2
			if r == 0 {
				stile = 1
			}
			fmt.Fprintf(&s, `<row r="%d">`, r+1)
			for c, t := range riga {
				if _, err := strconv.Atoi(t); err == nil && r > 0 && (f.righe[0][c] == "Mbit/s" || f.righe[0][c] == "VLAN") {
					fmt.Fprintf(&s, `<c r="%c%d" s="%d"><v>%s</v></c>`, 'A'+c, r+1, stile, t)
				} else if t == "" {
					fmt.Fprintf(&s, `<c r="%c%d" s="%d"/>`, 'A'+c, r+1, stile)
				} else {
					fmt.Fprintf(&s, `<c r="%c%d" s="%d" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>`, 'A'+c, r+1, stile, e(t))
				}
			}
			s.WriteString(`</row>`)
		}
		fmt.Fprintf(&s, `</sheetData><autoFilter ref="A1:%c%d"/><pageSetup paperSize="9" orientation="landscape" fitToHeight="0"/></worksheet>`, 'A'+len(f.righe[0])-1, max(1, len(f.righe)))
		err = errors.Join(err, metti(fmt.Sprintf("xl/worksheets/sheet%d.xml", n), s.String()))
	}
	bordo := `<left style="thin"><color rgb="FFC3D0DB"/></left><right style="thin"><color rgb="FFC3D0DB"/></right><top style="thin"><color rgb="FFC3D0DB"/></top><bottom style="thin"><color rgb="FFC3D0DB"/></bottom><diagonal/>`
	err = errors.Join(err,
		metti("[Content_Types].xml", `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>`+tipi.String()+`</Types>`),
		metti("_rels/.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="`+rel+`/officeDocument" Target="xl/workbook.xml"/></Relationships>`),
		metti("xl/workbook.xml", `<workbook `+ns+` xmlns:r="`+rel+`"><sheets>`+fogli.String()+`</sheets></workbook>`),
		metti("xl/_rels/workbook.xml.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`+legami.String()+fmt.Sprintf(`<Relationship Id="rId%d" Type="%s/styles" Target="styles.xml"/></Relationships>`, len(l)+1, rel)),
		metti("xl/styles.xml", `<styleSheet `+ns+`><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF14263A"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border><border>`+bordo+`</border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1"/><xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1"/></cellXfs></styleSheet>`),
		z.Close())
	return b.Bytes(), err
}

// cablaggio scrive un foglio per ogni switch letto. Il nome del file ha l'ora: chi ha già riempito quello di prima non lo perde.
func (s *sessione) cablaggio() (map[string]string, error) {
	s.Lock()
	defer s.Unlock()
	s.stato.Lock()
	v := vista(s.stato.S)
	s.stato.Unlock()
	var l []foglio
	for _, x := range v.Switch {
		if !x.Annunciato {
			l = append(l, foglio{cmp.Or(x.Nome, x.IP), append([][]string{titoliCablaggio}, righeCablaggio(x, perID(v))...), largheCablaggio})
		}
	}
	if len(l) == 0 {
		return nil, errors.New("no switch has been read yet")
	}
	b, err := excel(l)
	if err != nil {
		return nil, err
	}
	if _, err := s.scrivi(); err != nil {
		return nil, err
	}
	f := filepath.Join(s.dir, "cabling "+time.Now().Format("2006-01-02 15.04.05")+".xlsx")
	return map[string]string{"file": f}, os.WriteFile(f, b, 0o600)
}
