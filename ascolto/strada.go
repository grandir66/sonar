package main

// Da quale parte si raggiunge uno switch. Con una VPN o due reti collegate la strada scelta dal sistema può essere quella da
// cui la risposta non torna, e uno switch può accettare un indirizzo del computer e non un altro: si provano tutte.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"time"
)

// errRifiuta: SNMP è acceso, ma alla community non risponde. Il perché non si sa: chi rifiuta tace, e non vuol dire per forza che sia sbagliata.
var errRifiuta = errors.New("SNMP is on but did not answer this community")

// saluto SNMPv3: ogni servizio che lo conosce risponde anche a chi non ha credenziali.
var saluto, _ = hex.DecodeString("303a020103300f02024a69020300ffe30401040201030410300e0400020100020100040004000400301204000400a00c020237f00201000201003000")

func schede() []string {
	var out []string
	l, _ := net.Interfaces()
	for _, i := range l {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagBroadcast == 0 || i.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		dd, _ := i.Addrs()
		if slices.ContainsFunc(dd, func(a net.Addr) bool {
			n, ok := a.(*net.IPNet)
			return ok && n.IP.To4() != nil && !n.IP.IsLinkLocalUnicast()
		}) {
			out = append(out, i.Name)
		}
	}
	return out
}

func versioneSNMP(b []byte) (n uint64) {
	defer func() {
		if recover() != nil {
			n = 99
		}
	}()
	l := lettoreBER(b)
	_, c := l.prossimo()
	m := lettoreBER(c)
	_, v := m.prossimo()
	return voce{b: v}.numero()
}

func trovaStrada(ctx context.Context, indirizzo, com string) (*snmp, error) {
	if !strings.Contains(indirizzo, ":") {
		indirizzo += ":161"
	}
	ip, _, _ := strings.Cut(indirizzo, ":")
	vie := []string{""}
	if !strings.HasPrefix(ip, "127.") {
		if s := schedaPer(ip); s != "" {
			vie = []string{s, ""}
		}
		for _, s := range schede() {
			if !slices.Contains(vie, s) {
				vie = append(vie, s)
			}
		}
	}
	acceso := false
	buf := make([]byte, 65535)
	u3, eV3, errCred := credV3(com)
	if errCred != nil {
		return nil, errCred
	}
	if eV3 { // versione 3: prima il saluto, da cui l'apparato dice chi è; poi una domanda vera con utente e password
		var ultimo error = errMuto
		for range 2 {
			for _, via := range vie {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				d := net.Dialer{}
				if via != "" {
					d.Control = legaA(via)
				}
				c, err := d.Dial("udp4", indirizzo)
				if err != nil {
					continue
				}
				s := &snmp{c, "", 2 * time.Second, 25, false, u3}
				id := randID()
				c.Write(u3.messaggio(id, ber(0xa0, berNumero(id), berNumero(0), berNumero(0), ber(0x30))))
				c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
				saputo := false
				for !saputo {
					n, err := c.Read(buf)
					if err != nil {
						break
					}
					_, rap, err := u3.leggi(buf[:n:n], id)
					saputo = err == nil && rap != "" && len(u3.motore) > 0
				}
				if saputo {
					if _, err := s.chiedi3(ctx, "1.3.6.1.2.1.1.1.0", false); err == nil {
						c.SetReadDeadline(time.Time{})
						return s, nil
					} else if errors.As(err, new(errV3)) {
						c.Close()
						return nil, err
					} else {
						ultimo = err
					}
				}
				c.Close()
			}
		}
		return nil, ultimo
	}
	for range 2 {
		for _, via := range vie {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			d := net.Dialer{}
			if via != "" {
				d.Control = legaA(via)
			}
			c, err := d.Dial("udp4", indirizzo)
			if err != nil {
				continue
			}
			id, id1 := rand.Uint32()>>1, rand.Uint32()>>1
			vecchia := false // ha risposto solo alla versione 1 (certi switch, es. Comware, tengono le community solo lì)
			c.Write(ber(0x30, berNumero(0), ber(4, []byte(com)), ber(0xa0, berNumero(id1), berNumero(0), berNumero(0), ber(0x30, ber(0x30, berOID("1.3.6.1.2.1.1.1.0"), ber(5))))))
			c.Write(ber(0x30, berNumero(1), ber(4, []byte(com)), ber(0xa0, berNumero(id), berNumero(0), berNumero(0), ber(0x30, ber(0x30, berOID("1.3.6.1.2.1.1.1.0"), ber(5))))))
			c.Write(bytes.Clone(saluto))
			c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
			for {
				n, err := c.Read(buf)
				if err != nil {
					break
				}
				if _, err := leggiRisposta(buf[:n:n], id); err == nil {
					return &snmp{c, com, 2 * time.Second, 25, false, nil}, nil
				}
				if _, err := leggiRisposta(buf[:n:n], id1); err == nil {
					vecchia = true
					c.SetReadDeadline(time.Now().Add(300 * time.Millisecond)) // ancora un attimo: se arriva anche la 2c si usa quella
					continue
				}
				acceso = acceso || versioneSNMP(buf[:n:n]) == 3
			}
			if vecchia {
				c.SetReadDeadline(time.Time{})
				return &snmp{c, com, 2 * time.Second, 25, true, nil}, nil
			}
			c.Close()
		}
	}
	if acceso {
		return nil, errRifiuta
	}
	return nil, errMuto
}
