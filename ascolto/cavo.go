package main

// Una VPN accesa può prendersi anche le strade verso la rete a cui si è attaccati: il pacchetto
// finirebbe nel tunnel e sul cavo non si vedrebbe nessuno. Qui si obbliga a uscire dalla scheda giusta.

import (
	"net"
	"net/netip"
	"syscall"
	"time"
)

type uscitaDa func(rete, indirizzo string, c syscall.RawConn) error

// legaA: se il sistema non lo permette si prosegue con la strada normale.
func legaA(scheda string) uscitaDa {
	i, err := net.InterfaceByName(scheda)
	if err != nil {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { _ = legaScheda(int(fd), i) })
	}
}

// schedaPer: la scheda di rete, non una VPN, che ha quell'indirizzo nella sua stessa rete. Vuota: si passa da un router.
func schedaPer(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	l, _ := net.Interfaces()
	for _, i := range l {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagBroadcast == 0 || i.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		dd, _ := i.Addrs()
		for _, d := range dd {
			if n, err := netip.ParsePrefix(d.String()); err == nil && n.Addr().Is4() && n.Masked().Contains(a) {
				return i.Name
			}
		}
	}
	return ""
}

// chiama: un Dialer che esce dalla scheda giusta per quell'indirizzo. Solo per UDP: con TCP e la VPN accesa l'andata
// passerebbe dal router e il ritorno no, e un router con firewall la taglia.
func chiama(ip string, attesa time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: attesa}
	if s := schedaPer(ip); s != "" {
		d.Control = legaA(s)
	}
	return d
}

func domandaARP(mac net.HardwareAddr, io, chi netip.Addr) []byte {
	b := append([]byte{255, 255, 255, 255, 255, 255}, mac...)
	b = append(b, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1)
	b = append(append(b, mac...), io.AsSlice()...)
	b = append(append(b, 0, 0, 0, 0, 0, 0), chi.AsSlice()...)
	return append(b, make([]byte, 60-len(b))...)
}

// risposteARP: chi ha risposto, e con quale indirizzo fisico. Solo risposte, non domande di altri.
func risposteARP(b []byte) (ip, mac string) {
	if len(b) < 42 || u16(b, 12) != 0x806 || u16(b, 14) != 1 || u16(b, 16) != 0x800 || u16(b, 20) != 2 {
		return "", ""
	}
	return ip4(b[28:32]), testoMac(b[22:28])
}

// rubata: il sistema manda altrove (una VPN) ciò che è diretto alla rete di questa scheda.
func rubata(io, chi netip.Addr) bool {
	c, err := net.Dial("udp4", netip.AddrPortFrom(chi, 9).String())
	if err != nil {
		return false
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap() != io
}
