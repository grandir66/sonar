package main

// Difetti trovati finendo di leggere i file che il 25/12/2026 erano stati letti solo in parte.

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// controllerFinto risponde a ogni ricerca con gli oggetti dati, nell'ordine; un esito diverso da zero è un rifiuto.
type rispostaAD struct {
	esito   byte
	oggetti []map[string][]string // la voce "dn" è il nome
}

func controllerFinto(t *testing.T, r ...rispostaAD) *clienteLDAP {
	qui, la := net.Pipe()
	t.Cleanup(func() { qui.Close() })
	go func() {
		c := &clienteLDAP{conn: la, r: bufio.NewReader(la)}
		for _, x := range r {
			b, err := c.riceve()
			if err != nil {
				return
			}
			_, corpo, _, _ := leggiBer(b)
			l, _ := pezzi(corpo)
			id := ber(2, l[0].corpo)
			for _, o := range x.oggetti {
				var voci [][]byte
				for k, v := range o {
					var y [][]byte
					for _, z := range v {
						y = append(y, berTesto(z))
					}
					if k != "dn" {
						voci = append(voci, ber(0x30, berTesto(k), ber(0x31, y...)))
					}
				}
				la.Write(ber(0x30, id, ber(0x64, berTesto(o["dn"][0]), ber(0x30, voci...))))
			}
			la.Write(ber(0x30, id, ber(0x65, ber(10, []byte{x.esito}), berTesto(""), berTesto(""))))
		}
	}()
	return &clienteLDAP{conn: qui, r: bufio.NewReader(qui)}
}

func grezzoVuoto() *grezzoAD {
	return &grezzoAD{dominioLetto: &dominioLetto{}, base: "DC=example,DC=local", perSid: map[string]string{}, perDn: map[string]string{}, gruppi: map[string]*gruppoAD{}, mancano: map[string]bool{}}
}

// Il filtro di una fiducia lo mette chi si fida: su una fiducia solo in uscita dall'altra parte non c'è niente da accendere qui.
func TestFiduciaSenzaAllarme(t *testing.T) {
	g := grezzoVuoto()
	f := func(n, dir, tipo, attr string) map[string][]string {
		return map[string][]string{"dn": {"CN=" + n}, "trustPartner": {n}, "trustDirection": {dir}, "trustType": {tipo}, "trustAttributes": {attr}}
	}
	if err := g.leggiTrust(t.Context(), controllerFinto(t, rispostaAD{oggetti: []map[string][]string{f("a", "1", "2", "0"), f("b", "2", "2", "0"), f("c", "3", "2", "4"), f("d", "2", "3", "0")}})); err != nil {
		t.Fatal(err)
	}
	var l []string
	for _, x := range g.Trust {
		l = append(l, x.Nome+" "+x.Filtro)
	}
	uguale(t, strings.Join(l, ", "), "a not needed, b off, c on, d not needed")
}

// Un gruppo di cui il controller non dà tutti i membri faceva perdere l'intera lettura.
func TestGruppoLettoAMeta(t *testing.T) {
	g := grezzoVuoto()
	c := controllerFinto(t, rispostaAD{oggetti: []map[string][]string{
		{"dn": {"CN=Big,DC=example,DC=local"}, "sAMAccountName": {"Big"}, "member;range=0-1": {"CN=a", "CN=b"}},
		{"dn": {"CN=Small,DC=example,DC=local"}, "sAMAccountName": {"Small"}, "member": {"CN=c"}}}}, rispostaAD{esito: 50})
	if err := g.leggiGruppi(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if len(g.Gruppi) != 2 || fmt.Sprint(g.Gruppi[1].membri) != "[cn=c]" || len(g.Note) != 1 || !strings.HasPrefix(g.Note[0], "all the members of Big not read") {
		t.Errorf("%d gruppi, note %q", len(g.Gruppi), g.Note)
	}
}

// Chi può scrivere ogni voce di un gruppo può aggiungere membri; di un gruppo non si reimposta la password.
func TestPoteriSuUnGruppo(t *testing.T) {
	sid := []byte{1, 5, 0, 0, 0, 0, 0, 5}
	for _, n := range []uint32{21, 1, 2, 3, 1500} {
		sid = binary.LittleEndian.AppendUint32(sid, n)
	}
	permesso := func(maschera uint32) string {
		voce := append(binary.LittleEndian.AppendUint32([]byte{0, 0, byte(8 + len(sid)), 0}, maschera), sid...)
		b := append(make([]byte, 20), 2, 0, byte(8+len(voce)), 0, 1, 0, 0, 0)
		b[0], b[16] = 1, 20
		return string(append(b, voce...))
	}
	for m, atteso := range map[uint32]string{dirScriviVal: "[add members]", dirEsteso: "[]", dirTutto: "[full control]"} {
		g := grezzoVuoto()
		g.diritto(vociLDAP{"ntsecuritydescriptor": {[]byte(permesso(m))}}, "Sales", "group")
		l := []string{}
		for _, d := range g.diritti {
			l = append(l, d.poteri...)
		}
		uguale(t, fmt.Sprint(l), atteso)
	}
}

// Un blocco già scaduto lascia scritta la sua ora: l'utente non è più bloccato.
func TestBloccoScaduto(t *testing.T) {
	v := vociLDAP{"lockouttime": {[]byte("133800000000000000")}}
	uguale(t, bloccatoAD(v), true) // il controller non dice altro
	v["msds-user-account-control-computed"] = [][]byte{[]byte("0")}
	uguale(t, bloccatoAD(v), false)
	v["msds-user-account-control-computed"] = [][]byte{[]byte("16")}
	uguale(t, bloccatoAD(v), true)
}

// Gruppi dentro gruppi, con due strade a ogni passo: seguendole tutte erano 2^40 giri.
func TestGruppiMoltoAnnidati(t *testing.T) {
	g := dominioFinto()
	metti := func(nome string, membri ...string) string {
		dn := "cn=" + strings.ToLower(nome) + ",cn=users,dc=example,dc=local"
		x := &gruppoAD{Nome: nome, membri: membri, oggettoAD: oggettoAD{dn: dn, sid: sidFinto + "-9" + nome}}
		g.Gruppi, g.gruppi[dn], g.perSid[x.sid], g.perDn[dn] = append(g.Gruppi, x), x, nome, nome
		return dn
	}
	var a, b string
	for i := range 40 {
		var m []string
		if i == 0 {
			m = []string{"cn=supplier1,ou=office,dc=example,dc=local"}
		} else {
			m = []string{a, b}
		}
		a, b = metti(fmt.Sprintf("A%d", i), m...), metti(fmt.Sprintf("B%d", i), m...)
	}
	for _, x := range g.Gruppi {
		if x.Nome == "Domain Admins" {
			x.membri = append(x.membri, a, b)
		}
	}
	fine := make(chan *mappaAdmin, 1)
	go func() { fine <- g.amministratori() }()
	select {
	case m := <-fine:
		if len(m.Passaggi) == 0 {
			t.Error("nessun gruppo di passaggio")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("non finisce")
	}
}

type pxFinto map[string]string

func (p pxFinto) leggi(_ context.Context, dove string, v any) error {
	if x, ok := p[dove]; ok {
		return json.Unmarshal([]byte(x), v)
	}
	return fmt.Errorf("manca %s", dove)
}

// Un disco di riserva entrato in servizio è sano: contarlo fra i guasti raddoppiava il numero.
func TestDiscoDiRiserva(t *testing.T) {
	p := "/nodes/pve-01"
	_, pool, _ := nodoDaApi(t.Context(), pxFinto{p + "/status": `{}`, p + "/disks/zfs": `[{"name":"tank","health":"DEGRADED","size":100,"alloc":50}]`,
		p + "/disks/zfs/" + url.PathEscape("tank"): `{"errors":"No known data errors","children":[{"name":"mirror-0","state":"DEGRADED","children":[{"name":"a","state":"ONLINE"},{"name":"b","state":"UNAVAIL"},{"name":"c","state":"ONLINE"}]},{"name":"spares","children":[{"name":"c","state":"INUSE"},{"name":"d","state":"AVAIL"}]}]}`},
		&nodoPx{Nome: "pve-01"}, func(string) {})
	if len(pool) != 1 || pool[0].Stato != "DEGRADED, 1 disk missing or failed" {
		t.Errorf("%+v", pool)
	}
}

// La memoria finita non è un guasto dell'hardware, e i problemi gravi non restano fuori quando sono tanti.
func TestProblemiDelNodo(t *testing.T) {
	p := &proxmoxLetto{Quorum: true, Ora: 1.79e9, Nodi: []*nodoPx{{Nome: "pve-01", Acceso: true, Letto: true, Versione: "9.1", kernelMale: []string{"Out of memory: Killed process 1 (kvm)", "blk_update_request: I/O error, dev sda"}}}}
	for i := range 100 {
		p.Dischi = append(p.Dischi, discoPx{Nodo: "pve-01", Nome: fmt.Sprintf("sd%d", i), Guai: []string{"1 bad sector"}})
	}
	p.Archivi = []archivioPx{{Nome: "san", Nodo: "all"}}
	p.trovaProblemi()
	if len(p.Problemi) != 80 || p.Problemi[0].Testo != "Storage san is not reachable" {
		t.Errorf("%d, il primo: %+v", len(p.Problemi), p.Problemi[0])
	}
	for _, x := range []string{"pve-01: 1 hardware error in", "pve-01: ran out of memory and stopped a program 1 time in"} {
		if !slices.ContainsFunc(p.Problemi, func(q problemaPx) bool { return strings.HasPrefix(q.Testo, x) }) {
			t.Error("manca:", x)
		}
	}
}

// Un hypervisor senza macchine, o un dominio senza computer, dava alla pagina un elenco nullo: la pagina non si apriva.
// E il legame con la mappa si ricava ogni volta: quello scritto in un file salvato non conta.
func TestVisteSenzaNulli(t *testing.T) {
	d := &dati{}
	d.completa()
	d.Proxmox.metti("x", &proxmoxLetto{Nodi: []*nodoPx{{Nome: "pve-01", Apparato: "vecchio"}}})
	d.Dominio.metti("y", &dominioLetto{Nome: "example.local"})
	v := vista(d)
	uguale(t, v.Proxmox[0].Nodi[0].Apparato, "")
	b, _ := json.Marshal(map[string]any{"m": v.Proxmox[0].Macchine, "c": v.Dominio[0].Computer, "p": v.Dominio[0].Problemi, "a": v.Dominio[0].Admin.Conti})
	uguale(t, string(b), `{"a":[],"c":[],"m":[],"p":[]}`)
}

// Il trattino che vuol dire «niente» non è una formula.
func TestTrattinoNelCSV(t *testing.T) {
	uguale(t, string(tabellaCSV([][]string{{"-", "-1", "=A1"}})), "\ufeff-;'-1;'=A1\r\n")
}

// Il controller che rifiuta l'elenco delle sedi faceva restare vuoto quello dei controller.
func TestSediRifiutate(t *testing.T) {
	dc := func() *grezzoAD {
		g := grezzoVuoto()
		g.conf, g.sedi, g.reti = "CN=Configuration,DC=example,DC=local", -1, -1
		g.Computer = []*computerAD{{Nome: "DC-01", Controller: true}}
		return g
	}
	server := rispostaAD{oggetti: []map[string][]string{{"dn": {"CN=DC-01,CN=Servers,CN=HQ,CN=Sites," + dc().conf}, "cn": {"DC-01"}}}}
	resto := []rispostaAD{{}, server, {}, {}, {}, {}, {}} // cataloghi, server, cinque ruoli
	g := dc()
	if err := g.leggiSedi(t.Context(), controllerFinto(t, append([]rispostaAD{{esito: 50}}, resto...)...)); err != nil {
		t.Fatal(err)
	}
	if len(g.Controller) != 1 || g.sedi != -1 || g.reti != -1 || len(g.Note) != 1 || !strings.HasPrefix(g.Note[0], "sites not read") {
		t.Errorf("%d controller, sedi %d, reti %d, note %q", len(g.Controller), g.sedi, g.reti, g.Note)
	}
	// le reti rifiutate non diventano «nessuna rete dichiarata», e la sede del controller c'è
	g = dc()
	sedi := rispostaAD{oggetti: []map[string][]string{{"dn": {"CN=HQ,CN=Sites," + g.conf}, "cn": {"HQ"}}}}
	if err := g.leggiSedi(t.Context(), controllerFinto(t, append([]rispostaAD{sedi, {esito: 50}}, resto...)...)); err != nil {
		t.Fatal(err)
	}
	if len(g.Controller) != 1 || g.Controller[0].Sede != "HQ" || g.sedi != 1 || g.reti != -1 || len(g.Note) != 1 {
		t.Errorf("%+v, sedi %d, reti %d, note %q", g.Controller, g.sedi, g.reti, g.Note)
	}
}

// Anche un certificato con l'uso PKINIT fa entrare nel dominio.
func TestCertificatoPKINIT(t *testing.T) {
	g := grezzoVuoto()
	m := func(n, uso string) map[string][]string {
		return map[string][]string{"dn": {"CN=" + n}, "cn": {n}, "pKIExtendedKeyUsage": {uso}}
	}
	if err := g.leggiModelli(t.Context(), controllerFinto(t, rispostaAD{oggetti: []map[string][]string{{"dn": {"CN=CA"}, "cn": {"CA"}, "certificateTemplates": {"Kdc", "Web"}}}},
		rispostaAD{oggetti: []map[string][]string{m("Kdc", "1.3.6.1.5.2.3.4"), m("Web", "1.3.6.1.5.5.7.3.1")}})); err != nil {
		t.Fatal(err)
	}
	if len(g.modelli) != 2 || !g.modelli[0].entra || g.modelli[1].entra {
		t.Errorf("%+v", g.modelli)
	}
}
