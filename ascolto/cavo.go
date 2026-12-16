package main

// Una VPN accesa può prendersi anche le strade verso la rete a cui si è attaccati: il pacchetto
// finirebbe nel tunnel e sul cavo non si vedrebbe nessuno. Qui si obbliga a uscire dalla scheda giusta.

import (
	"encoding/binary"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"sync"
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

// domandaARP: con una VLAN il pacchetto parte col tag 802.1Q. Là non abbiamo un indirizzo, quindi si chiede a nome di nessuno (0.0.0.0,
// RFC 5227): rispondono lo stesso e nessuno si segna un indirizzo falso.
func domandaARP(mac net.HardwareAddr, io, chi netip.Addr, vlan int) []byte {
	b := append([]byte{255, 255, 255, 255, 255, 255}, mac...)
	lungo := 60
	if vlan != 0 {
		b = append(b, 0x81, 0, byte(vlan>>8)&15, byte(vlan))
		io, lungo = netip.IPv4Unspecified(), 64
	}
	b = append(b, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1)
	b = append(append(b, mac...), io.AsSlice()...)
	b = append(append(b, 0, 0, 0, 0, 0, 0), chi.AsSlice()...)
	return append(b, make([]byte, lungo-len(b))...)
}

// risposteARP: chi ha risposto, in quale VLAN e con quale indirizzo fisico. Solo risposte, non domande di altri.
func risposteARP(b []byte) (vlan int, ip, mac string) {
	if len(b) >= 18 && u16(b, 12) == 0x8100 {
		vlan, b = u16(b, 14)&4095, b[4:]
	}
	if len(b) < 42 || u16(b, 12) != 0x806 || u16(b, 14) != 1 || u16(b, 16) != 0x800 || u16(b, 20) != 2 {
		return 0, "", ""
	}
	return vlan, ip4(b[28:32]), testoMac(b[22:28])
}

func chiaveARP(vlan int, ip string) string { return strconv.Itoa(vlan) + "|" + ip }

// rubata: il sistema manda altrove (una VPN) ciò che è diretto alla rete di questa scheda.
func rubata(io, chi netip.Addr) bool {
	c, err := net.Dial("udp4", netip.AddrPortFrom(chi, 9).String())
	if err != nil {
		return false
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap() != io
}

// istruzione del filtro BPF: stessa forma su Mac e su Linux.
type istruzione struct {
	cosa   uint16
	si, no uint8
	k      uint32
}

const bpfMezza, bpfIntera, bpfUguale, bpfEsci = 0x28, 0x20, 0x15, 0x06

// soloARP: anche col tag ancora al suo posto.
var soloARP = []istruzione{
	{bpfMezza, 0, 0, 12}, {bpfUguale, 3, 0, 0x806}, {bpfUguale, 0, 3, 0x8100},
	{bpfMezza, 0, 0, 16}, {bpfUguale, 0, 1, 0x806},
	{bpfEsci, 0, 0, 128}, {bpfEsci, 0, 0, 0},
}

// perMe: solo ciò che è diretto a questa scheda, o a tutti.
func perMe(m net.HardwareAddr) []istruzione {
	return []istruzione{
		{bpfIntera, 0, 0, 0}, {bpfUguale, 3, 0, 0xffffffff}, {bpfUguale, 0, 3, binary.BigEndian.Uint32(m)},
		{bpfMezza, 0, 0, 4}, {bpfUguale, 0, 1, uint32(binary.BigEndian.Uint16(m[4:]))},
		{bpfEsci, 0, 0, 1 << 16}, {bpfEsci, 0, 0, 0},
	}
}

// arpDiretto manda le richieste ARP da sé, come arp-scan: funziona anche se una VPN si è presa la strada verso la rete.
type arpDiretto struct {
	c       *filo
	io      netip.Addr
	mu      sync.Mutex
	sentiti map[string]string
}

func apriARP(scheda string, io netip.Addr) (*arpDiretto, error) {
	a := &arpDiretto{io: io, sentiti: map[string]string{}}
	var err error
	a.c, err = apriCavo(scheda, soloARP, func(b []byte) {
		if vlan, ip, m := risposteARP(b); ip != "" {
			a.mu.Lock()
			a.sentiti[chiaveARP(vlan, ip)] = m
			a.mu.Unlock()
		}
	})
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (a *arpDiretto) chiedi(vlan int, ip netip.Addr) error {
	return a.c.manda(domandaARP(a.c.mac, a.io, ip, vlan))
}

func (a *arpDiretto) vicini() map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return maps.Clone(a.sentiti)
}

func (a *arpDiretto) chiudi() { a.c.chiudi() }
