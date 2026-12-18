package main

// Ciò che hypervisor, Active Directory e Deep scan sanno di un apparato sentito in rete, in poche voci: per i riquadri, l'elenco e i file.
// Si ricava a ogni disegno, non si salva. Ogni voce dice da dove viene.

import (
	"fmt"
	"slices"
)

const giorniFermo = 90

type sunto struct {
	Sistema   string  `json:"sistema,omitempty"`
	SistemaDa string  `json:"sistema_da,omitempty"`
	Host      string  `json:"host,omitempty"` // il nodo su cui gira una macchina virtuale
	HostDa    string  `json:"host_da,omitempty"`
	Virtuale  bool    `json:"virtuale,omitempty"`
	Dominio   string  `json:"dominio,omitempty"`
	Accesso   float64 `json:"accesso,omitempty"` // ultimo accesso al dominio
	Male      string  `json:"male,omitempty"`
}

func sunti(l []*dispositivo, px []*proxmoxLetto, dom []*dominioLetto) {
	for _, d := range l {
		s := sunto{}
		if d.AFondo != nil && d.AFondo.Sistema != "" {
			s.Sistema, s.SistemaDa = d.AFondo.Sistema, "Deep scan"
		}
		if p := d.Px; p != nil && p.Px < len(px) {
			da := px[p.Px].chi()
			if s.Sistema == "" && p.Sistema != "" {
				s.Sistema, s.SistemaDa = p.Sistema, da
			}
			if i := slices.IndexFunc(px[p.Px].Macchine, func(v *macchinaPx) bool { return v != nil && v.ID == p.Vm }); p.Vm != 0 && p.Nodo == "" && !p.Gestore && i >= 0 {
				s.Host, s.HostDa, s.Virtuale = px[p.Px].Macchine[i].Nodo, da, true
			}
		}
		// solo se il legame è certo: un indirizzo che il DNS del dominio dà può essere di un altro
		if p := d.Ad; p != nil && p.Certo && p.Dominio < len(dom) {
			m := dom[p.Dominio]
			s.Dominio = m.Nome
			if p.Sistema != "" {
				s.Sistema, s.SistemaDa = p.Sistema, "Active Directory"
			}
			if i := slices.IndexFunc(m.Computer, func(c *computerAD) bool { return c.Nome == p.Computer }); i >= 0 {
				c := m.Computer[i]
				s.Accesso = c.Ultimo
				switch g := int((m.Ora - c.Ultimo) / 86400); {
				case c.Spento:
					s.Male = "disabled in the domain"
				case c.Ultimo > 0 && g > giorniFermo:
					s.Male = fmt.Sprintf("no sign-in to the domain for %d days", g)
				case c.Vecchio:
					s.Male = "system out of support"
				}
			}
		}
		if s != (sunto{}) {
			d.Sunto = &s
		}
	}
}

func (d *dispositivo) sunto() *sunto {
	if d.Sunto == nil {
		return &sunto{}
	}
	return d.Sunto
}
