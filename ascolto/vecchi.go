package main

// I file salvati fino alla 0.5.0 hanno dentro le parole italiane: si traducono aprendoli.

import "strings"

var paroleVecchie = map[string]string{
	"Macchine virtuali":                    "Virtual machines",
	"Stampanti":                            "Printers",
	"Telefoni":                             "Phones",
	"Access point e radio":                 "Access points and radios",
	"Terminali di raccolta dati":           "Handheld terminals",
	"Telecamere":                           "Cameras",
	"Cellulari":                            "Smartphones",
	"Automazione e produzione":             "Industrial automation",
	"Switch e router":                      "Switches and routers",
	"Server fisici":                        "Physical servers",
	"Apparati Apple":                       "Apple devices",
	"PC e portatili":                       "PCs and laptops",
	"Altro":                                "Other",
	"Televisori":                           "TVs",
	"server DHCP":                          "DHCP server",
	"router HSRP":                          "router (HSRP)",
	"router OSPF":                          "router (OSPF)",
	"router VRRP":                          "router (VRRP)",
	"router IPv6":                          "router (IPv6)",
	"letto via SNMP":                       "read via SNMP",
	"Stampa":                               "Printing",
	"Catalogo globale":                     "Global Catalog",
	"Aggiornamenti Windows":                "Windows updates",
	"RPC Windows":                          "Windows RPC",
	"MQTT cifrato":                         "MQTT encrypted",
	"Licenze Sentinel":                     "Sentinel licensing",
	"Scansione Canon":                      "Canon scanning",
	"Scansione Epson":                      "Epson scanning",
	"Cerca apparati":                       "Find devices",
	"Controlla porte":                      "Scan ports",
	"Riconosci apparati":                   "Identify devices",
	"Leggi switch":                         "Read switches",
	"controllo semplice":                   "basic scan",
	"completato":                           "completed",
	"non riuscito":                         "failed",
	"dedotto dalle tabelle":                "deduced from switch tables",
	"Nuovo apparato":                       "New device",
	"mDNS, SSDP, NetBIOS, DNS, pagina web": "mDNS, SSDP, NetBIOS, DNS, web page",
}

var iniziVecchi = [][2]string{{"Riconosciuto: ", "Identified: "}, {"Nome trovato: ", "Name found: "}, {"Collegati a: ", "Connected to: "}, {"Nuova VLAN: ", "New VLAN: "}}

func parola(t string) string {
	if x, ok := paroleVecchie[t]; ok {
		return x
	}
	return t
}

func (d *dati) traduci() {
	for i := range d.Eventi {
		e := &d.Eventi[i]
		e.Testo = parola(e.Testo)
		if n, ok := strings.CutPrefix(e.Testo, "Letti "); ok {
			e.Testo = plurale(intero(strings.TrimSuffix(n, " switch")), "switch") + " read"
		}
		for _, x := range iniziVecchi {
			if r, ok := strings.CutPrefix(e.Testo, x[0]); ok {
				e.Testo = x[1] + parola(r)
			}
		}
	}
	for i := range d.Controlli {
		c := &d.Controlli[i]
		c.Cosa, c.Con, c.Esito = parola(c.Cosa), parola(c.Con), parola(c.Esito)
	}
	for k, c := range d.Correzioni.m {
		c.Tipo = parola(c.Tipo)
		d.Correzioni.m[k] = c
	}
	for _, r := range d.Mac.m {
		for _, k := range []string{"ruolo", "ponte"} {
			l := r.Info.di(k)
			for i := range l {
				l[i] = parola(l[i])
			}
		}
	}
	for _, e := range d.Porte.m {
		if e == nil {
			continue
		}
		e.Con = parola(e.Con)
		for i := range e.Aperte {
			e.Aperte[i].Nome = parola(e.Aperte[i].Nome)
		}
	}
}
