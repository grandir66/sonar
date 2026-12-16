package main

// Lettura di VMware, da un vCenter o da un singolo ESXi, con l'API che hanno entrambi (SOAP, /sdk). Solo letture: basta un utente di sola lettura.
// Finisce nella stessa forma di Proxmox, così pagina, mappa, avvisi e tabelle sono gli stessi.
// L'API REST di vCenter non basta: non c'è su un ESXi da solo e non dice gli snapshot.

import (
	"bytes"
	"cmp"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const prodVMware = "VMware"

// ramo è un pezzo della risposta: nome, tipo dichiarato, testo e figli.
type ramo struct {
	nome, tipo, testo string
	figli             []*ramo
}

func leggiRami(r io.Reader) (*ramo, error) {
	d := xml.NewDecoder(r)
	cima := &ramo{}
	pila := []*ramo{cima}
	for {
		t, err := d.Token()
		if err == io.EOF {
			return cima, nil
		}
		if err != nil {
			return nil, err
		}
		u := pila[len(pila)-1]
		switch x := t.(type) {
		case xml.StartElement:
			n := &ramo{nome: x.Name.Local}
			for _, a := range x.Attr {
				if a.Name.Local == "type" {
					_, dopo, si := strings.Cut(a.Value, ":")
					if n.tipo = a.Value; si {
						n.tipo = dopo
					}
				}
			}
			u.figli = append(u.figli, n)
			if pila = append(pila, n); len(pila) > 200 {
				return nil, errors.New("answer too deep")
			}
		case xml.EndElement:
			pila = pila[:len(pila)-1]
		case xml.CharData:
			if len(u.figli) == 0 {
				u.testo += string(x)
			}
		}
	}
}

// di scende per nome, «summary.hardware.model»; se manca un pezzo restituisce un ramo vuoto, mai nullo.
func (r *ramo) di(strada string) *ramo {
	for _, n := range strings.Split(strada, ".") {
		i := slices.IndexFunc(r.figli, func(f *ramo) bool { return f.nome == n })
		if i < 0 {
			return &ramo{}
		}
		r = r.figli[i]
	}
	return r
}

func (r *ramo) tutti(nome string) (l []*ramo) {
	for _, f := range r.figli {
		if f.nome == nome {
			l = append(l, f)
		}
	}
	return
}

func (r *ramo) t(strada string) string { return testoPx(r.di(strada).testo) }
func (r *ramo) n(strada string) float64 {
	f, _ := strconv.ParseFloat(strings.TrimSpace(r.di(strada).testo), 64)
	return f
}
func (r *ramo) si(strada string) bool { return strings.TrimSpace(r.di(strada).testo) == "true" }

type clienteVM struct {
	indirizzo, versione string
	h                   *http.Client
	servizi             *ramo
}

func nuovoClienteVM(host, porta, impronta string) *clienteVM {
	c := &clienteVM{indirizzo: "https://" + net.JoinHostPort(host, porta) + "/sdk", h: clienteFidato(impronta)}
	c.h.Timeout = 3 * time.Minute
	c.h.Jar, _ = cookiejar.New(nil)
	return c
}

type guastoVM struct{ tipo, testo string }

func (g guastoVM) Error() string { return "VMware answered: " + cmp.Or(g.testo, g.tipo) }

func (c *clienteVM) chiama(ctx context.Context, metodo, tipo, oggetto, corpo string) (*ramo, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, `<?xml version="1.0" encoding="UTF-8"?><e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><e:Body><%s xmlns="urn:vim25"><_this type="%s">%s</_this>%s</%s></e:Body></e:Envelope>`,
		metodo, tipo, xmlTesto(oggetto), corpo, metodo)
	r, err := http.NewRequestWithContext(ctx, "POST", c.indirizzo, &b)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "text/xml; charset=utf-8")
	r.Header.Set("SOAPAction", "urn:vim25/"+cmp.Or(c.versione, "6.0"))
	a, err := c.h.Do(r)
	if err != nil {
		return nil, errors.New(senzaURL(err))
	}
	defer a.Body.Close()
	x, err := leggiRami(io.LimitReader(a.Body, 256<<20))
	if err != nil {
		return nil, fmt.Errorf("the answer is not from VMware (%d)", a.StatusCode)
	}
	q := x.di("Envelope.Body")
	if g := q.di("Fault"); g.nome != "" {
		t := ""
		if d := g.di("detail"); len(d.figli) > 0 {
			t = strings.TrimSuffix(d.figli[0].nome, "Fault")
		}
		return nil, guastoVM{t, g.t("faultstring")}
	}
	if v := q.di(metodo + "Response"); v.nome != "" {
		return v, nil
	}
	return nil, fmt.Errorf("the answer is not from VMware (%d)", a.StatusCode)
}

func xmlTesto(t string) string {
	var b bytes.Buffer
	xml.EscapeText(&b, []byte(t))
	return b.String()
}

func (c *clienteVM) entra(ctx context.Context, utente, parola string) error {
	r, err := c.chiama(ctx, "RetrieveServiceContent", "ServiceInstance", "ServiceInstance", "")
	if err != nil {
		return fmt.Errorf("this server does not speak like a vCenter or an ESXi: %w", err)
	}
	c.servizi = r.di("returnval")
	if v := c.servizi.t("about.apiVersion"); regexp.MustCompile(`^[0-9.]{1,12}$`).MatchString(v) {
		c.versione = v
	}
	s := c.servizi.di("sessionManager")
	_, err = c.chiama(ctx, "Login", "SessionManager", s.testo, "<userName>"+xmlTesto(utente)+"</userName><password>"+xmlTesto(parola)+"</password>")
	var g guastoVM
	if errors.As(err, &g) {
		switch g.tipo {
		case "InvalidLogin":
			return errors.New("VMware rejected the user or the password")
		case "NoPermission":
			return errors.New("this user is not allowed to sign in to VMware")
		}
	}
	return err
}

func (c *clienteVM) esci() {
	ctx, basta := context.WithTimeout(context.Background(), 5*time.Second)
	defer basta()
	c.chiama(ctx, "Logout", "SessionManager", c.servizi.di("sessionManager").testo, "")
	c.h.CloseIdleConnections()
}

// oggettoVM è un oggetto dell'inventario con le proprietà chieste, ognuna col suo percorso intero per nome.
type oggettoVM struct {
	id   string
	voci map[string]*ramo
}

func (o oggettoVM) v(nome string) *ramo {
	if r := o.voci[nome]; r != nil {
		return r
	}
	return &ramo{}
}

func leggiOggetti(r *ramo) (l []oggettoVM) {
	for _, x := range r.tutti("objects") {
		o := oggettoVM{id: strings.TrimSpace(x.di("obj").testo), voci: map[string]*ramo{}}
		for _, p := range x.tutti("propSet") {
			o.voci[p.di("name").testo] = p.di("val")
		}
		l = append(l, o)
	}
	return
}

// cerca legge le proprietà dette di tutti gli oggetti di un tipo.
func (c *clienteVM) cerca(ctx context.Context, tipo string, voci ...string) ([]oggettoVM, error) {
	v, err := c.chiama(ctx, "CreateContainerView", "ViewManager", c.servizi.di("viewManager").testo,
		`<container type="Folder">`+xmlTesto(c.servizi.di("rootFolder").testo)+"</container><type>"+tipo+"</type><recursive>true</recursive>")
	if err != nil {
		return nil, err
	}
	return c.leggi(ctx, tipo, voci, `<obj type="ContainerView">`+xmlTesto(v.di("returnval").testo)+
		`</obj><skip>true</skip><selectSet xsi:type="TraversalSpec"><name>v</name><type>ContainerView</type><path>view</path><skip>false</skip></selectSet>`)
}

func (c *clienteVM) uno(ctx context.Context, tipo, id string, voci ...string) (oggettoVM, error) {
	l, err := c.leggi(ctx, tipo, voci, `<obj type="`+tipo+`">`+xmlTesto(id)+`</obj>`)
	if err != nil || len(l) == 0 {
		return oggettoVM{}, err
	}
	return l[0], nil
}

func (c *clienteVM) leggi(ctx context.Context, tipo string, voci []string, dove string) (l []oggettoVM, err error) {
	p := c.servizi.di("propertyCollector").testo
	r, err := c.chiama(ctx, "RetrievePropertiesEx", "PropertyCollector", p, "<specSet><propSet><type>"+tipo+"</type><pathSet>"+
		strings.Join(voci, "</pathSet><pathSet>")+"</pathSet></propSet><objectSet>"+dove+"</objectSet></specSet><options><maxObjects>100</maxObjects></options>")
	for err == nil {
		x := r.di("returnval")
		l = append(l, leggiOggetti(x)...)
		g := x.di("token").testo
		if g == "" || len(l) > 20000 {
			return l, nil
		}
		r, err = c.chiama(ctx, "ContinueRetrievePropertiesEx", "PropertyCollector", p, "<token>"+xmlTesto(g)+"</token>")
	}
	return nil, err
}

var (
	reServizioVM = regexp.MustCompile(`(?i)^vCLS[-_ (]`) // macchine che vCenter crea e ricrea per sé
	reDeltaVM    = regexp.MustCompile(`(?i)-\d{6}\.vmdk$`)
	reDatastore  = regexp.MustCompile(`^\[([^\]]+)\]`)
)

func nomeVM(t string) string {
	if u, err := url.PathUnescape(t); err == nil { // nei nomi VMware scrive %2f al posto della barra
		return testoPx(u)
	}
	return t
}

func numeroVM(id string) int {
	n, _ := strconv.Atoi(gruppo(`(\d+)$`, id))
	return n
}

func leggiVMware(ctx context.Context, c *clienteVM, avanza func(fatti, quanti int)) (*proxmoxLetto, error) {
	out := &proxmoxLetto{Prodotto: prodVMware, Quorum: true, Nodi: []*nodoPx{}, Macchine: []*macchinaPx{}, Archivi: []archivioPx{}, Pool: []poolPx{}, Dischi: []discoPx{},
		Reti: []retePx{}, Lavori: []lavoroPx{}, Problemi: []problemaPx{}, Note: []string{}}
	ab := c.servizi.di("about")
	out.Cluster = ab.t("apiType") == "VirtualCenter"
	out.Versione = strings.TrimSpace(ab.t("name") + " " + ab.t("version") + " build " + ab.t("build"))
	nota := func(cosa string, err error) {
		if err != nil {
			out.Note = append(out.Note, cosa+" not read: "+err.Error())
		}
	}
	avanza(0, 7)
	host, err := c.cerca(ctx, "HostSystem", "name", "runtime.connectionState", "runtime.inMaintenanceMode", "summary.hardware", "summary.quickStats", "config.product",
		"hardware.biosInfo", "hardware.systemInfo", "runtime.healthSystemRuntime", "config.network", "config.storageDevice.scsiLun", "config.storageDevice.multipathInfo")
	if err != nil {
		return nil, fmt.Errorf("the hosts cannot be read: %w", err)
	}
	if len(host) == 0 {
		return nil, errors.New("this user does not see any host: it needs at least the Read-only role on the whole inventory")
	}
	avanza(1, 7)
	// port group distribuiti: chiave → nome, VLAN e switch
	type gruppoRete struct {
		nome, sw string
		vlan     int
	}
	dvs, distribuiti := map[string]string{}, map[string]gruppoRete{}
	if out.Cluster {
		l, err := c.cerca(ctx, "DistributedVirtualSwitch", "name", "uuid")
		nota("distributed switches", err)
		for _, o := range l {
			dvs[o.id] = nomeVM(o.v("name").testo)
		}
		l, err = c.cerca(ctx, "DistributedVirtualPortgroup", "name", "key", "config.defaultPortConfig", "config.distributedVirtualSwitch")
		nota("distributed port groups", err)
		for _, o := range l {
			distribuiti[strings.TrimSpace(o.v("key").testo)] = gruppoRete{nomeVM(o.v("name").testo), dvs[strings.TrimSpace(o.v("config.distributedVirtualSwitch").testo)], vlanVM(o.v("config.defaultPortConfig").di("vlan"))}
		}
	}
	avanza(2, 7)
	nodi, porte := map[string]*nodoPx{}, map[string]map[string]gruppoRete{}
	dischi := map[string]int{}
	for _, o := range host {
		n := &nodoPx{Nome: nomeVM(o.v("name").testo), IP: []string{}, Aggiornamenti: -1, schede: map[string][3]string{}}
		n.Acceso = o.v("runtime.connectionState").testo == "connected"
		n.Manutenzione = o.v("runtime.inMaintenanceMode").testo == "true"
		nodi[o.id] = n
		out.Nodi = append(out.Nodi, n)
		h, q, pr := o.v("summary.hardware"), o.v("summary.quickStats"), o.v("config.product")
		n.Letto, n.Hardware = n.Acceso, n.Acceso && o.v("runtime.healthSystemRuntime").nome != ""
		n.Modello, n.Cpu = strings.TrimSpace(h.t("vendor")+" "+h.t("model")), strings.Join(strings.Fields(h.t("cpuModel")), " ")
		n.Socket, n.Core, n.Thread = int(h.n("numCpuPkgs")), int(h.n("numCpuCores")), int(h.n("numCpuThreads"))
		n.Ram, n.RamUsata, n.Secondi = h.n("memorySize"), q.n("overallMemoryUsage")*1048576, q.n("uptime")
		if f := h.n("cpuMhz") * h.n("numCpuCores"); f > 0 {
			n.Uso = min(100, q.n("overallCpuUsage")/f*100)
		}
		if n.Versione = pr.t("version"); n.Versione != "" && pr.t("build") != "" {
			n.Versione += " build " + pr.t("build")
		}
		if b := o.v("hardware.biosInfo"); b.t("biosVersion") != "" {
			n.Bios = b.t("biosVersion")
			if d := b.t("releaseDate"); len(d) >= 10 {
				n.Bios += ", " + d[8:10] + "/" + d[5:7] + "/" + d[:4]
			}
		}
		n.Seriale = serialeVM(o.v("hardware.systemInfo"), h)
		for _, s := range o.v("runtime.healthSystemRuntime").di("systemHealthInfo").tutti("numericSensorInfo") {
			nome, stato := s.t("name"), s.t("healthState.key")
			if strings.EqualFold(s.t("sensorType"), "temperature") && len(n.Temperature) < 60 {
				if g := s.n("currentReading") * potenza10(s.n("unitModifier")); g > 0 && g < 150 {
					n.Temperature = append(n.Temperature, temperaturaPx{Nome: nome, Gradi: g})
				}
			}
			if k := strings.ToLower(stato); k == "red" || k == "yellow" {
				n.sensori = append(n.sensori, problemaPx{Testo: cmp.Or(nome, "a sensor"), Grave: k == "red"})
			}
		}
		// reti
		w, porteQui, velo := o.v("config.network"), map[string]gruppoRete{}, map[string]string{}
		porte[o.id] = porteQui
		for _, p := range w.tutti("pnic") {
			d, v := p.t("device"), int(p.n("linkSpeed.speedMb"))
			velo[p.di("key").testo] = d
			n.schede[d] = [3]string{strings.ToLower(p.t("mac")), strconv.Itoa(v), ""}
			n.mettiMac(p.t("mac"))
		}
		for _, p := range w.tutti("portgroup") {
			s := p.di("spec")
			porteQui[s.t("name")] = gruppoRete{s.t("name"), s.t("vswitchName"), int(s.n("vlanId"))}
		}
		indirizzi := map[string][]string{}
		for _, v := range w.tutti("vnic") {
			n.mettiMac(v.t("spec.mac"))
			a, err := netip.ParseAddr(v.t("spec.ip.ipAddress"))
			if err != nil || !a.Is4() {
				continue
			}
			if !slices.Contains(n.IP, a.String()) {
				n.IP = append(n.IP, a.String())
			}
			sw := porteQui[v.t("portgroup")].sw
			if k := v.t("spec.distributedVirtualPort.portgroupKey"); k != "" {
				sw = distribuiti[k].sw
			}
			indirizzi[sw] = append(indirizzi[sw], a.String())
		}
		for _, k := range []string{"vswitch", "proxySwitch"} {
			for _, s := range w.tutti(k) {
				r := retePx{Nodo: n.Nome, Ponte: nomeVM(cmp.Or(s.t("name"), s.t("dvsName"))), Vlan: []int{}}
				var l []string
				for _, p := range s.tutti("pnic") {
					if d := velo[p.testo]; d != "" {
						l = append(l, d)
					}
				}
				r.Schede, r.Indirizzo = strings.Join(l, " + "), strings.Join(indirizzi[r.Ponte], ", ")
				r.Velocita = n.velocita(r.Schede)
				out.Reti = append(out.Reti, r)
			}
		}
		// dischi: una LUN vista da più host si conta una volta
		for _, d := range o.v("config.storageDevice.scsiLun").tutti("ScsiLun") {
			if d.t("deviceType") != "disk" {
				continue
			}
			nome := cmp.Or(d.t("canonicalName"), d.t("deviceName"))
			if i, si := dischi[nome]; si && strings.HasPrefix(nome, "naa.") {
				out.Dischi[i].Nodo = "shared"
				continue
			}
			x := discoPx{Nodo: n.Nome, Nome: nome, Modello: strings.TrimSpace(d.t("vendor") + " " + d.t("model")), Seriale: serialeLeggibile(d.t("serialNumber")), Byte: d.n("capacity.block") * d.n("capacity.blockSize"), Tipo: "HDD"}
			if d.si("ssd") {
				x.Tipo = "SSD"
			}
			var st []string
			for _, s := range d.tutti("operationalState") {
				st = append(st, testoPx(s.testo))
			}
			if x.Salute = strings.Join(st, ", "); x.Salute == "ok" {
				x.Salute = "OK"
			}
			x.Male = slices.ContainsFunc(st, func(s string) bool {
				return slices.Contains([]string{"error", "lostCommunication", "degraded", "timeout"}, s)
			})
			dischi[nome] = len(out.Dischi)
			out.Dischi = append(out.Dischi, x)
		}
		for _, l := range o.v("config.storageDevice.multipathInfo").tutti("lun") {
			for _, p := range l.tutti("path") {
				if cmp.Or(p.t("state"), p.t("pathState")) == "dead" {
					n.stradeMorte++
				}
			}
		}
	}
	slices.SortFunc(out.Nodi, func(a, b *nodoPx) int { return strings.Compare(a.Nome, b.Nome) })
	out.Nome = out.Nodi[0].Nome

	// le annotazioni delle macchine non si chiedono: spesso ci sono scritte password
	vm, err := c.cerca(ctx, "VirtualMachine", "name", "config.template", "config.version", "config.guestFullName", "config.firmware", "config.hardware", "runtime.powerState",
		"runtime.connectionState", "runtime.host", "runtime.consolidationNeeded", "guest.guestFullName", "guest.net", "guest.disk", "guest.toolsRunningStatus", "guest.toolsVersionStatus2", "snapshot")
	if err != nil {
		return nil, fmt.Errorf("the machines cannot be read: %w", err)
	}
	avanza(3, 7)
	nomi := map[string]string{}
	for _, o := range vm {
		v := &macchinaPx{ID: numeroVM(o.id), Nome: nomeVM(o.v("name").testo), Accesa: o.v("runtime.powerState").testo == "poweredOn", Modello: o.v("config.template").testo == "true",
			Dischi: []discoMacchinaPx{}, Schede: []schedaPx{}, Hardware: testoPx(o.v("config.version").testo), Firmware: strings.ToUpper(testoPx(o.v("config.firmware").testo)),
			Sistema: testoPx(cmp.Or(o.v("guest.guestFullName").testo, o.v("config.guestFullName").testo))}
		if reServizioVM.MatchString(v.Nome) {
			continue
		}
		idHost := strings.TrimSpace(o.v("runtime.host").testo)
		if n := nodi[idHost]; n != nil {
			v.Nodo = n.Nome
		}
		nomi[o.id] = v.Nome
		if s := o.v("runtime.connectionState").testo; s != "connected" && s != "" {
			v.Guasto = "is " + testoPx(s)
		} else if o.v("runtime.consolidationNeeded").testo == "true" {
			v.Guasto = "needs its disks consolidated after a snapshot"
		}
		hw := o.v("config.hardware")
		v.Cpu, v.Ram = int(hw.n("numCPU")), hw.n("memoryMB")*1048576
		delta := false
		for _, d := range hw.tutti("device") {
			b := d.di("backing")
			switch {
			case d.tipo == "VirtualDisk":
				dove := cmp.Or(gruppo(reDatastore.String(), b.t("fileName")), "unknown")
				if strings.Contains(b.tipo, "RawDiskMapping") || strings.Contains(b.tipo, "RawDiskVer") {
					dove, v.Grezzi = "raw device, "+dove, true
				}
				delta = delta || reDeltaVM.MatchString(b.t("fileName"))
				v.Dischi = append(v.Dischi, discoMacchinaPx{cmp.Or(d.t("deviceInfo.label"), "disk"), dove, max(d.n("capacityInBytes"), d.n("capacityInKB")*1024)})
			case d.di("macAddress").testo != "":
				s := schedaPx{Nome: cmp.Or(d.t("deviceInfo.label"), "network"), Mac: strings.ToLower(d.t("macAddress"))}
				g := porte[idHost][b.t("deviceName")]
				if k := b.t("port.portgroupKey"); k != "" {
					g = distribuiti[k]
				}
				s.Ponte, s.Vlan = nomeVM(cmp.Or(g.nome, b.t("deviceName"), "not connected")), g.vlan
				v.Schede = append(v.Schede, s)
				for i := range out.Reti {
					if r := &out.Reti[i]; r.Nodo == v.Nodo && r.Ponte == g.sw && g.sw != "" && !slices.Contains(r.Vlan, g.vlan) {
						r.Vlan = append(r.Vlan, g.vlan)
					}
				}
			}
		}
		for _, g := range o.v("guest.net").figli {
			for _, i := range g.tutti("ipAddress") {
				a, err := netip.ParseAddr(strings.TrimSpace(i.testo))
				if err != nil || !a.Is4() || a.IsLoopback() || a.IsLinkLocalUnicast() {
					continue
				}
				for k := range v.Schede {
					if strings.EqualFold(v.Schede[k].Mac, g.t("macAddress")) && !slices.Contains(v.Schede[k].IP, a.String()) {
						v.Schede[k].IP = append(v.Schede[k].IP, a.String())
					}
				}
			}
		}
		for _, d := range o.v("guest.disk").figli {
			if t := d.n("capacity"); t > 0 && len(v.Volumi) < 40 {
				v.Volumi = append(v.Volumi, volumePx{d.t("diskPath"), t, d.n("freeSpace")})
			}
		}
		var giu func([]*ramo)
		giu = func(l []*ramo) {
			for _, s := range l {
				v.Foto++
				if t, err := time.Parse(time.RFC3339, strings.TrimSpace(s.di("createTime").testo)); err == nil && (v.FotoVecchia == 0 || float64(t.Unix()) < v.FotoVecchia) {
					v.FotoVecchia = float64(t.Unix())
				}
				giu(s.tutti("childSnapshotList"))
			}
		}
		giu(o.v("snapshot").tutti("rootSnapshotList"))
		if delta && v.Foto == 0 && v.Guasto == "" {
			v.Guasto = "runs on a leftover snapshot that VMware no longer lists"
		}
		switch r, s := o.v("guest.toolsRunningStatus").testo, o.v("guest.toolsVersionStatus2").testo; {
		case s == "guestToolsNotInstalled":
			v.Strumenti = "not installed"
		case r == "guestToolsRunning" && (s == "guestToolsNeedUpgrade" || strings.Contains(s, "TooOld") || strings.Contains(s, "SupportedOld") || s == "guestToolsBlacklisted"):
			v.Strumenti = "running, old version"
		case r == "guestToolsRunning":
			v.Strumenti = "running"
		case r != "":
			v.Strumenti = "not running"
		}
		out.Macchine = append(out.Macchine, v)
	}
	slices.SortFunc(out.Macchine, func(a, b *macchinaPx) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Nome), strings.ToLower(b.Nome)), a.ID-b.ID)
	})
	for i := range out.Reti {
		slices.Sort(out.Reti[i].Vlan)
	}

	ds, err := c.cerca(ctx, "Datastore", "summary", "host")
	nota("datastores", err)
	avanza(4, 7)
	for _, o := range ds {
		s := o.v("summary")
		a := archivioPx{Nome: nomeVM(s.di("name").testo), Tipo: s.t("type"), Attivo: s.si("accessible"), Totale: s.n("capacity")}
		a.Usato = max(0, a.Totale-s.n("freeSpace"))
		nomi[o.id] = a.Nome
		if m := o.v("host").figli; len(m) == 1 {
			if n := nodi[strings.TrimSpace(m[0].di("key").testo)]; n != nil {
				a.Nodo = n.Nome
			}
		}
		a.Nodo = cmp.Or(a.Nodo, "all")
		out.Archivi = append(out.Archivi, a)
	}
	slices.SortFunc(out.Archivi, func(a, b archivioPx) int {
		return cmp.Or(strings.Compare(a.Nome, b.Nome), strings.Compare(a.Nodo, b.Nodo))
	})
	for id, n := range nodi {
		nomi[id] = n.Nome
	}
	if out.Cluster {
		cl, err := c.cerca(ctx, "ClusterComputeResource", "name", "configuration", "host")
		nota("clusters", err)
		var l []string
		for _, o := range cl {
			nome := nomeVM(o.v("name").testo)
			nomi[o.id] = nome
			l = append(l, nome)
			g := gruppoPx{Nome: nome, Ha: o.v("configuration").si("dasConfig.enabled"), Drs: o.v("configuration").si("drsConfig.enabled")}
			for _, h := range o.v("host").figli {
				if n := nodi[strings.TrimSpace(h.testo)]; n != nil {
					g.Nodi++
					n.Gruppo = nome
				}
			}
			out.Gruppi = append(out.Gruppi, g)
		}
		out.Nome = cmp.Or(strings.Join(l, ", "), out.Nome)
	}
	avanza(5, 7)
	out.allarmi = c.allarmi(ctx, nomi)
	avanza(6, 7)
	// di ogni licenza si tiene solo il nome: la chiave non entra mai in ciò che si salva
	if o, err := c.uno(ctx, "LicenseManager", c.servizi.di("licenseManager").testo, "licenses"); err == nil {
		for _, l := range o.v("licenses").figli {
			if t := l.t("name"); t != "" && !slices.Contains(out.Licenze, t) && len(out.Licenze) < 10 {
				out.Licenze = append(out.Licenze, t)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	avanza(7, 7)
	return out, nil
}

func vlanVM(r *ramo) int {
	if strings.Contains(r.tipo, "Trunk") {
		return 4095
	}
	return int(r.n("vlanId"))
}

func potenza10(n float64) float64 {
	x := 1.0
	for ; n < 0; n++ {
		x /= 10
	}
	for ; n > 0; n-- {
		x *= 10
	}
	return x
}

func (n *nodoPx) mettiMac(m string) {
	if m = reMacPx.FindString(strings.ToLower(m)); m != "" && m != "00:00:00:00:00:00" && !slices.Contains(n.Mac, m) && len(n.Mac) < 60 {
		n.Mac = append(n.Mac, m)
	}
}

func serialeVM(sistema, riassunto *ramo) string {
	if t := sistema.t("serialNumber"); t != "" {
		return t
	}
	for _, r := range []*ramo{sistema, riassunto} {
		for _, k := range []string{"SerialNumberTag", "ServiceTag", "EnclosureSerialNumberTag"} {
			for _, x := range r.tutti("otherIdentifyingInfo") {
				if v := x.t("identifierValue"); x.t("identifierType.key") == k && v != "" && !strings.EqualFold(v, "unknown") && !strings.EqualFold(v, "none") {
					return v
				}
			}
		}
	}
	return ""
}

// serialeLeggibile: certi dischi dicono «unavailable» o zeri.
func serialeLeggibile(t string) string {
	if strings.EqualFold(t, "unavailable") || strings.Trim(t, "0 ") == "" {
		return ""
	}
	return t
}

func (c *clienteVM) allarmi(ctx context.Context, nomi map[string]string) (l []problemaPx) {
	r, err := c.uno(ctx, "Folder", c.servizi.di("rootFolder").testo, "triggeredAlarmState")
	if err != nil {
		return
	}
	titoli := map[string]string{}
	for _, a := range r.v("triggeredAlarmState").figli {
		s := a.t("overallStatus")
		if s != "red" && s != "yellow" || len(l) >= 30 {
			continue
		}
		id := strings.TrimSpace(a.di("alarm").testo)
		if _, si := titoli[id]; !si {
			o, _ := c.uno(ctx, "Alarm", id, "info.name")
			titoli[id] = testoPx(o.v("info.name").testo)
		}
		t := fmt.Sprintf("VMware alarm on %s: %s", cmp.Or(nomi[strings.TrimSpace(a.di("entity").testo)], a.t("entity")), cmp.Or(titoli[id], "unnamed"))
		if a.si("acknowledged") {
			t += " (acknowledged)"
		}
		l = append(l, problemaPx{Testo: t, Grave: s == "red"})
	}
	return
}

// problemiVMware aggiunge ciò che vale solo per VMware; il resto è in comune con Proxmox.
func (p *proxmoxLetto) problemiVMware(dice func(bool, int, string, ...any)) {
	for _, n := range p.Nodi {
		if !n.Letto {
			continue
		}
		if g, _ := strconv.Atoi(strings.Split(n.Versione, ".")[0]); g > 0 && g < 8 {
			dice(false, 0, "%s: ESXi %s no longer gets updates", n.Nome, strings.Split(n.Versione, " ")[0])
		}
		if n.Manutenzione {
			dice(false, 0, "%s is in maintenance mode", n.Nome)
		}
		for _, s := range n.sensori {
			stato := "warning"
			if s.Grave {
				stato = "alert"
			}
			dice(s.Grave, 0, "%s: hardware %s, %s", n.Nome, stato, s.Testo)
		}
		if n.stradeMorte > 0 {
			dice(true, 0, "%s: %s towards the storage", n.Nome, plurale(n.stradeMorte, "dead path"))
		}
	}
	for _, g := range p.Gruppi {
		if g.Nodi > 1 && !g.Ha {
			dice(false, 0, "VMware cluster %s: HA is off, the machines do not restart by themselves if a host fails", g.Nome)
		}
	}
	for _, l := range p.Licenze {
		if strings.Contains(strings.ToLower(l), "evaluation") {
			dice(false, 0, "VMware %s runs on an evaluation license", p.Nome)
		}
	}
	for _, a := range p.allarmi {
		dice(a.Grave, 0, "%s", a.Testo)
	}
	var senza, vecchi, hw, pieni, grezzi []string
	for _, v := range p.Macchine {
		if v.Modello {
			continue
		}
		if v.Guasto != "" {
			dice(true, v.ID, "%s %s", v.Nome, v.Guasto)
		}
		if v.Accesa {
			switch v.Strumenti {
			case "not installed", "not running":
				senza = append(senza, v.Nome)
			case "running, old version":
				vecchi = append(vecchi, v.Nome)
			}
		}
		if n := numeroVM(v.Hardware); n > 0 && n < 14 {
			hw = append(hw, v.Nome)
		}
		if v.Grezzi {
			grezzi = append(grezzi, v.Nome)
		}
		for _, d := range v.Volumi {
			if u := 100 * (1 - d.Libero/d.Totale); u >= 90 {
				pieni = append(pieni, fmt.Sprintf("%s %s %.0f%%", v.Nome, d.Nome, u))
			}
		}
	}
	for _, x := range []struct {
		l []string
		t string
	}{{senza, "VMware Tools not running on %s: %s"}, {vecchi, "VMware Tools to update on %s: %s"}, {hw, "Virtual hardware older than ESXi 6.7 on %s: %s"}, {grezzi, "Raw device disks, to plan before a migration, on %s: %s"}} {
		if len(x.l) > 0 {
			dice(false, 0, x.t, plurale(len(x.l), "machine"), elencoCorto(x.l))
		}
	}
	if len(pieni) > 0 {
		dice(false, 0, "%s almost full inside the machines: %s", plurale(len(pieni), "disk"), elencoCorto(pieni))
	}
}

func (s *sessione) leggiDaVMware(q domandaPx) error {
	h, p, err := indirizzoPx(q.Indirizzo, "443")
	if err != nil {
		return err
	}
	ut := strings.TrimSpace(q.Utente)
	if ut == "" || q.Password == "" {
		return errors.New("enter user and password")
	}
	if q.Tls == "" {
		return errors.New("check the server fingerprint first")
	}
	s.Lock()
	defer s.Unlock()
	if err := s.prontoPerPx(); err != nil {
		return err
	}
	s.comincia(controllo{Cosa: "Read VMware", Dove: h, Con: "its API", Quanti: 7}, func(ctx context.Context, a *attivita, st *stato) error {
		c := nuovoClienteVM(h, p, q.Tls)
		if err := c.entra(ctx, ut, q.Password); err != nil {
			return err
		}
		defer c.esci()
		ricordaImpronta(net.JoinHostPort(h, p), q.impronte)
		out, err := leggiVMware(ctx, c, func(f, t int) { s.avanza(a, f, 0) })
		if err != nil {
			return err
		}
		out.Ora, out.Indirizzo = float64(time.Now().Unix()), h
		s.tieniPx(a, st, cmp.Or(c.servizi.t("about.instanceUuid"), "esxi "+out.Nome), out)
		return nil
	})
	return nil
}
