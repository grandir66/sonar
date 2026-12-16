package main

// Parlare con un apparato dentro una VLAN col tag, senza toccare le impostazioni del computer: il sistema là non ha un indirizzo, quindi i
// pacchetti (ARP, DHCP, UDP, TCP) li scriviamo noi. Un TCP ridotto all'osso, quanto basta per provare una porta e leggere una pagina.
// Il sistema ignora le trame di una VLAN che non conosce: non risponde al posto nostro.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"syscall"
	"time"
)

type pila struct {
	manda func([]byte) error
	mac   net.HardwareAddr
	vlan  int

	mu       sync.Mutex
	io       netip.Addr
	rete     netip.Prefix
	arp      map[netip.Addr]net.HardwareAddr
	novita   chan struct{} // si chiude a ogni risposta ARP nuova
	udp      map[uint16]*udpVlan
	tcp      map[uint16]*tcpVlan
	porta    uint16
	servente netip.Addr // chi ci ha prestato l'indirizzo, se è venuto dal DHCP
	uscita   netip.Addr
	chiusa   func()
}

func nuovaPila(mac net.HardwareAddr, vlan int, manda func([]byte) error) *pila {
	return &pila{manda: manda, mac: mac, vlan: vlan, arp: map[netip.Addr]net.HardwareAddr{}, novita: make(chan struct{}),
		udp: map[uint16]*udpVlan{}, tcp: map[uint16]*tcpVlan{}, porta: uint16(40000 + rand.IntN(20000)), chiusa: func() {}}
}

var tuttiMac = net.HardwareAddr{255, 255, 255, 255, 255, 255}

func (p *pila) trama(a net.HardwareAddr, tipo uint16, d []byte) error {
	b := append(append(make([]byte, 0, 18+len(d)), a...), p.mac...)
	b = append(b, 0x81, 0, byte(p.vlan>>8)&15, byte(p.vlan), byte(tipo>>8), byte(tipo))
	b = append(b, d...)
	if len(b) < 64 {
		b = append(b, make([]byte, 64-len(b))...)
	}
	return p.manda(b)
}

func (p *pila) mandaARP(op byte, a net.HardwareAddr, io, chi netip.Addr) error {
	b := append([]byte{0, 1, 8, 0, 6, 4, 0, op}, p.mac...)
	b = append(b, io.AsSlice()...)
	if op == 1 {
		return p.trama(tuttiMac, 0x806, append(append(b, 0, 0, 0, 0, 0, 0), chi.AsSlice()...))
	}
	return p.trama(a, 0x806, append(append(b, a...), chi.AsSlice()...))
}

func sommaIP(s uint32, b []byte) uint32 {
	for ; len(b) > 1; b = b[2:] {
		s += uint32(b[0])<<8 | uint32(b[1])
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	return s
}

func chiudiSomma(s uint32) uint16 {
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

// mandaIP: proto 6 o 17; il posto della somma di controllo nel segmento dipende da quale dei due.
func (p *pila) mandaIP(a net.HardwareAddr, da, per netip.Addr, proto byte, seg []byte) error {
	h := make([]byte, 20, 20+len(seg))
	h[0], h[6], h[8], h[9] = 0x45, 0x40, 64, proto
	binary.BigEndian.PutUint16(h[2:], uint16(20+len(seg)))
	binary.BigEndian.PutUint16(h[4:], uint16(rand.Uint32()))
	copy(h[12:], da.AsSlice())
	copy(h[16:], per.AsSlice())
	binary.BigEndian.PutUint16(h[10:], chiudiSomma(sommaIP(0, h)))
	posto := 16
	if proto == 17 {
		posto = 6
	}
	x := chiudiSomma(sommaIP(sommaIP(uint32(proto)+uint32(len(seg)), h[12:20]), seg))
	if proto == 17 && x == 0 {
		x = 0xffff
	}
	binary.BigEndian.PutUint16(seg[posto:], x)
	return p.trama(a, 0x800, append(h, seg...))
}

// riceve una trama dal cavo. Tutto ciò che arriva è di altri: ogni lunghezza si controlla.
func (p *pila) riceve(b []byte) {
	if len(b) < 18 || u16(b, 12) != 0x8100 || u16(b, 14)&4095 != p.vlan {
		return
	}
	d := b[18:]
	switch u16(b, 16) {
	case 0x806:
		if len(d) < 28 || u16(d, 0) != 1 || u16(d, 2) != 0x800 {
			return
		}
		chi, per := netip.AddrFrom4([4]byte(d[14:18])), netip.AddrFrom4([4]byte(d[24:28]))
		m := net.HardwareAddr(slices.Clone(d[8:14]))
		p.mu.Lock()
		noi := p.io.IsValid() && per == p.io
		if u16(d, 6) == 2 && m[0]&1 == 0 || noi && !chi.IsUnspecified() {
			p.arp[chi] = m
			close(p.novita)
			p.novita = make(chan struct{})
		}
		p.mu.Unlock()
		if noi && u16(d, 6) == 1 {
			p.mandaARP(2, m, per, chi)
		}
	case 0x800:
		if len(d) < 20 || d[0]>>4 != 4 {
			return
		}
		h, n := int(d[0]&15)*4, u16(d, 2)
		if h < 20 || n < h || n > len(d) || u16(d, 6)&0x3fff != 0 {
			return
		}
		chi, per, seg := netip.AddrFrom4([4]byte(d[12:16])), netip.AddrFrom4([4]byte(d[16:20])), d[h:n]
		switch {
		case d[9] == 17 && len(seg) >= 8:
			p.mu.Lock()
			c := p.udp[uint16(u16(seg, 2))]
			ok := c != nil && (c.tutti || chi == c.a.Addr() && per == p.io)
			p.mu.Unlock()
			if ok {
				select {
				case c.arrivi <- slices.Clone(seg[8:]):
				default:
				}
			}
		case d[9] == 6 && len(seg) >= 20:
			p.mu.Lock()
			c := p.tcp[uint16(u16(seg, 2))]
			ok := c != nil && chi == c.a.Addr() && per == p.io && uint16(u16(seg, 0)) == c.a.Port()
			p.mu.Unlock()
			if o := int(seg[12]>>4) * 4; ok && o >= 20 && o <= len(seg) {
				c.arriva(seg, o)
			}
		}
	}
}

// macDiIP chiede l'indirizzo fisico. da: il nostro indirizzo, o nessuno se stiamo solo guardando se è occupato.
func (p *pila) macDiIP(ctx context.Context, ip, da netip.Addr, volte int, attesa time.Duration) net.HardwareAddr {
	for range volte {
		p.mu.Lock()
		m, n := p.arp[ip], p.novita
		p.mu.Unlock()
		if m != nil {
			return m
		}
		if p.mandaARP(1, nil, da, ip) != nil {
			return nil
		}
		for fine := time.After(attesa); n != nil; {
			select {
			case <-n:
				p.mu.Lock()
				m, n = p.arp[ip], p.novita
				p.mu.Unlock()
				if m != nil {
					return m
				}
			case <-fine:
				n = nil
			case <-ctx.Done():
				return nil
			}
		}
	}
	return nil
}

var errAssente = errors.New("no reply on this VLAN")

func (p *pila) allaccia(ctx context.Context, rete, dove string, attesa time.Duration) (net.Conn, error) {
	a, err := netip.ParseAddrPort(dove)
	if err != nil {
		return nil, err
	}
	m := p.macDiIP(ctx, a.Addr(), p.io, 3, 400*time.Millisecond)
	if m == nil {
		return nil, errAssente
	}
	p.mu.Lock()
	for p.tcp[p.porta] != nil || p.udp[p.porta] != nil || p.porta < 1024 {
		p.porta = 40000 + (p.porta+1)%20000
	}
	n := p.porta
	p.porta = 40000 + (p.porta+1)%20000
	if rete == "udp4" {
		c := &udpVlan{p: p, a: a, mac: m, porta: n, arrivi: make(chan []byte, 64), chiuso: make(chan struct{})}
		p.udp[n] = c
		p.mu.Unlock()
		return c, nil
	}
	c := &tcpVlan{p: p, a: a, mac: m, porta: n, snd: rand.Uint32(), mss: 536}
	c.nuove = sync.NewCond(&c.mu)
	c.una = c.snd
	p.tcp[n] = c
	p.mu.Unlock()
	if err := c.apri(ctx, attesa); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (p *pila) chiudi() {
	p.mu.Lock()
	da, s, u := p.io, p.servente, p.uscita
	p.mu.Unlock()
	if s.IsValid() { // l'indirizzo era in prestito: si restituisce
		via := s
		if !p.rete.Contains(s) {
			via = u
		}
		if via.IsValid() {
			if m := p.macDiIP(context.Background(), via, da, 2, 300*time.Millisecond); m != nil {
				p.mandaUDP(m, da, s, 68, 67, p.dhcp(7, rand.Uint32(), da, netip.Addr{}, s))
			}
		}
	}
	p.chiusa()
}

func (p *pila) mandaUDP(m net.HardwareAddr, da, per netip.Addr, dp, pp uint16, d []byte) error {
	b := make([]byte, 8, 8+len(d))
	binary.BigEndian.PutUint16(b, dp)
	binary.BigEndian.PutUint16(b[2:], pp)
	binary.BigEndian.PutUint16(b[4:], uint16(8+len(d)))
	return p.mandaIP(m, da, per, 17, append(b, d...))
}

// --- DHCP: un indirizzo in prestito per il tempo del controllo ---

func (p *pila) dhcp(tipo byte, xid uint32, mio, voglio, servente netip.Addr) []byte {
	b := make([]byte, 240)
	b[0], b[1], b[2] = 1, 1, 6
	binary.BigEndian.PutUint32(b[4:], xid)
	if mio.IsValid() {
		copy(b[12:], mio.AsSlice())
	}
	copy(b[28:], p.mac)
	copy(b[236:], []byte{99, 130, 83, 99})
	b = append(b, 53, 1, tipo)
	if voglio.IsValid() {
		b = append(append(b, 50, 4), voglio.AsSlice()...)
	}
	if servente.IsValid() {
		b = append(append(b, 54, 4), servente.AsSlice()...)
	}
	if tipo != 7 {
		b = append(b, 55, 2, 1, 3)
	}
	b = append(b, 255)
	return append(b, make([]byte, max(0, 300-len(b)))...)
}

type prestito struct {
	tipo                  byte
	io, servente, gateway netip.Addr
	bit                   int
}

func leggiDHCP(b []byte, xid uint32, mac net.HardwareAddr) (o prestito, ok bool) {
	if len(b) < 244 || b[0] != 2 || binary.BigEndian.Uint32(b[4:]) != xid || string(b[28:34]) != string(mac) || string(b[236:240]) != "\x63\x82\x53\x63" {
		return
	}
	o.io, o.bit = netip.AddrFrom4([4]byte(b[16:20])), 24
	for d := b[240:]; len(d) > 1 && d[0] != 255; {
		if d[0] == 0 {
			d = d[1:]
			continue
		}
		n := int(d[1])
		if 2+n > len(d) {
			break
		}
		v := d[2 : 2+n]
		switch {
		case d[0] == 53 && n == 1:
			o.tipo = v[0]
		case d[0] == 54 && n == 4:
			o.servente = netip.AddrFrom4([4]byte(v))
		case d[0] == 3 && n >= 4:
			o.gateway = netip.AddrFrom4([4]byte(v[:4]))
		case d[0] == 1 && n == 4:
			o.bit, _ = net.IPMask(v).Size()
		}
		d = d[2+n:]
	}
	return o, o.tipo != 0 && o.servente.IsValid()
}

func (p *pila) chiediIndirizzo(ctx context.Context) error {
	c := &udpVlan{p: p, porta: 68, tutti: true, arrivi: make(chan []byte, 16), chiuso: make(chan struct{})}
	p.mu.Lock()
	p.udp[68] = c
	p.mu.Unlock()
	defer c.Close()
	nessuno, tutti := netip.IPv4Unspecified(), netip.AddrFrom4([4]byte{255, 255, 255, 255})
	parla := func(tipo byte, xid uint32, voglio, s netip.Addr, buoni ...byte) (prestito, error) {
		for _, t := range []time.Duration{2, 3, 4} {
			if err := p.mandaUDP(tuttiMac, nessuno, tutti, 68, 67, p.dhcp(tipo, xid, netip.Addr{}, voglio, s)); err != nil {
				return prestito{}, err
			}
			for fine := time.After(t * time.Second); fine != nil; {
				select {
				case b := <-c.arrivi:
					if o, ok := leggiDHCP(b, xid, p.mac); ok && slices.Contains(buoni, o.tipo) {
						return o, nil
					}
				case <-fine:
					fine = nil
				case <-ctx.Done():
					return prestito{}, ctx.Err()
				}
			}
		}
		return prestito{}, errors.New("DHCP gave no address, type a free one")
	}
	xid := rand.Uint32()
	o, err := parla(1, xid, netip.Addr{}, netip.Addr{}, 2)
	if err != nil {
		return err
	}
	k, err := parla(3, xid, o.io, o.servente, 5, 6)
	if err != nil {
		return err
	}
	if k.tipo == 6 || !k.io.IsValid() || k.io.IsUnspecified() || !interno(k.io.String()) {
		return errors.New("DHCP refused an address, type a free one")
	}
	return p.usa(ctx, netip.PrefixFrom(k.io, k.bit), k.servente, k.gateway)
}

// usa un indirizzo solo se non ce l'ha già qualcuno.
func (p *pila) usa(ctx context.Context, n netip.Prefix, servente, uscita netip.Addr) error {
	if m := p.macDiIP(ctx, n.Addr(), netip.IPv4Unspecified(), 3, 300*time.Millisecond); m != nil && m.String() != p.mac.String() {
		return fmt.Errorf("%s is already used by %s, type a free one", n.Addr(), m)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	p.mu.Lock()
	p.io, p.rete, p.servente, p.uscita = n.Addr(), n.Masked(), servente, uscita
	p.mu.Unlock()
	return nil
}

// --- UDP ---

type udpVlan struct {
	p      *pila
	a      netip.AddrPort
	mac    net.HardwareAddr
	porta  uint16
	tutti  bool // DHCP: non abbiamo ancora un indirizzo
	arrivi chan []byte
	chiuso chan struct{}
	una    sync.Once
	mu     sync.Mutex
	scade  time.Time
}

func (c *udpVlan) Read(b []byte) (int, error) {
	c.mu.Lock()
	s := c.scade
	c.mu.Unlock()
	var t <-chan time.Time
	if !s.IsZero() {
		t = time.After(time.Until(s))
	}
	select {
	case d := <-c.arrivi:
		return copy(b, d), nil
	case <-t:
		return 0, os.ErrDeadlineExceeded
	case <-c.chiuso:
		return 0, net.ErrClosed
	}
}

func (c *udpVlan) Write(b []byte) (int, error) {
	return len(b), c.p.mandaUDP(c.mac, c.p.io, c.a.Addr(), c.porta, c.a.Port(), b)
}

func (c *udpVlan) Close() error {
	c.una.Do(func() {
		close(c.chiuso)
		c.p.mu.Lock()
		delete(c.p.udp, c.porta)
		c.p.mu.Unlock()
	})
	return nil
}

func (c *udpVlan) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.scade = t
	c.mu.Unlock()
	return nil
}
func (c *udpVlan) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }
func (c *udpVlan) SetWriteDeadline(time.Time) error { return nil }
func (c *udpVlan) RemoteAddr() net.Addr             { return net.UDPAddrFromAddrPort(c.a) }
func (c *udpVlan) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(netip.AddrPortFrom(c.p.io, c.porta))
}

// --- TCP ---

const tcpFIN, tcpSYN, tcpRST, tcpPSH, tcpACK = 1, 2, 4, 8, 16

// tcpVlan: un segmento alla volta in uscita, solo segmenti in ordine in entrata (gli altri li rimanda chi li ha mandati).
type tcpVlan struct {
	p     *pila
	a     netip.AddrPort
	mac   net.HardwareAddr
	porta uint16

	mu             sync.Mutex
	nuove          *sync.Cond
	aperta, finita bool // finita: l'altro non manda più niente
	err            error
	snd, una, rcv  uint32
	mss            int
	buf            []byte
	legge, scrive  time.Time
}

func (c *tcpVlan) manda(seq uint32, f byte, d []byte) error {
	h := 20
	if f&tcpSYN != 0 {
		h = 24
	}
	b := make([]byte, h, h+len(d))
	binary.BigEndian.PutUint16(b, c.porta)
	binary.BigEndian.PutUint16(b[2:], c.a.Port())
	binary.BigEndian.PutUint32(b[4:], seq)
	if f&tcpACK != 0 {
		binary.BigEndian.PutUint32(b[8:], c.rcv)
	}
	b[12], b[13] = byte(h/4)<<4, f
	binary.BigEndian.PutUint16(b[14:], 0xffff)
	if h == 24 {
		copy(b[20:], []byte{2, 4, 5, 0x78}) // al massimo 1400 byte per segmento
	}
	return c.p.mandaIP(c.mac, c.p.io, c.a.Addr(), 6, append(b, d...))
}

// aspetta una novità, al massimo fino a t. Col lucchetto.
func (c *tcpVlan) aspetta(t time.Time) {
	if !t.IsZero() {
		s := time.AfterFunc(time.Until(t), func() { c.mu.Lock(); c.nuove.Broadcast(); c.mu.Unlock() })
		defer s.Stop()
	}
	c.nuove.Wait()
}

func (c *tcpVlan) apri(ctx context.Context, attesa time.Duration) error {
	basta := context.AfterFunc(ctx, func() { c.mu.Lock(); c.nuove.Broadcast(); c.mu.Unlock() })
	defer basta()
	c.mu.Lock()
	defer c.mu.Unlock()
	fine := time.Now().Add(attesa)
	primo := c.snd
	c.snd++
	var ripeti time.Time
	for !c.aperta {
		ora := time.Now()
		switch {
		case c.err != nil:
			return c.err
		case ctx.Err() != nil:
			return ctx.Err()
		case !ora.Before(fine):
			return os.ErrDeadlineExceeded
		case !ora.Before(ripeti):
			if err := c.manda(primo, tcpSYN, nil); err != nil {
				return err
			}
			ripeti = ora.Add(450 * time.Millisecond)
		}
		t := fine
		if ripeti.Before(t) {
			t = ripeti
		}
		c.aspetta(t)
	}
	return nil
}

func (c *tcpVlan) arriva(seg []byte, o int) {
	seq, ack, f, d := binary.BigEndian.Uint32(seg[4:]), binary.BigEndian.Uint32(seg[8:]), seg[13], seg[o:]
	c.mu.Lock()
	defer c.mu.Unlock()
	defer c.nuove.Broadcast()
	if c.err != nil {
		return
	}
	if !c.aperta {
		if f&tcpACK == 0 || ack != c.snd {
			return
		}
		if f&tcpRST != 0 {
			c.err = syscall.ECONNREFUSED
		} else if f&tcpSYN != 0 {
			c.aperta, c.una, c.rcv = true, ack, seq+1
			for q := seg[20:o]; len(q) > 1 && q[0] != 0; {
				if q[0] == 1 {
					q = q[1:]
					continue
				}
				if q[0] == 2 && len(q) >= 4 {
					c.mss = min(max(u16(q, 2), 200), 1400)
				}
				q = q[min(len(q), max(2, int(q[1]))):]
			}
			c.manda(c.snd, tcpACK, nil)
		}
		return
	}
	if f&tcpRST != 0 {
		if seq-c.rcv < 0xffff {
			c.err = syscall.ECONNRESET
		}
		return
	}
	if f&tcpACK != 0 && int32(ack-c.una) > 0 && int32(ack-c.snd) <= 0 {
		c.una = ack
	}
	manda := len(d) > 0 || f&(tcpFIN|tcpSYN) != 0
	if indietro := c.rcv - seq; int32(indietro) >= 0 && int(indietro) <= len(d) && !c.finita {
		if d = d[indietro:]; len(c.buf)+len(d) <= 1<<19 {
			c.buf = append(c.buf, d...)
			c.rcv += uint32(len(d))
			if f&tcpFIN != 0 {
				c.rcv++
				c.finita = true
			}
		}
	}
	if manda {
		c.manda(c.snd, tcpACK, nil)
	}
}

func (c *tcpVlan) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.buf) == 0 {
		switch {
		case c.finita:
			return 0, io.EOF
		case c.err != nil:
			return 0, c.err
		case !c.legge.IsZero() && !time.Now().Before(c.legge):
			return 0, os.ErrDeadlineExceeded
		}
		c.aspetta(c.legge)
	}
	n := copy(b, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *tcpVlan) Write(b []byte) (n int, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(b) > 0 {
		d := b[:min(len(b), c.mss)]
		seq := c.snd
		c.snd += uint32(len(d))
		ripeti, volte := time.Time{}, 0
		for c.una != c.snd {
			ora := time.Now()
			switch {
			case c.err != nil:
				return n, c.err
			case !c.scrive.IsZero() && !ora.Before(c.scrive), volte > 6:
				return n, os.ErrDeadlineExceeded
			case !ora.Before(ripeti):
				if err := c.manda(seq, tcpACK|tcpPSH, d); err != nil {
					return n, err
				}
				volte++
				ripeti = ora.Add(500 * time.Millisecond)
			}
			c.aspetta(ripeti)
		}
		n += len(d)
		b = b[len(d):]
	}
	return
}

func (c *tcpVlan) Close() error {
	c.mu.Lock()
	if c.aperta && c.err == nil {
		c.manda(c.snd, tcpRST|tcpACK, nil)
	}
	if c.err == nil {
		c.err = net.ErrClosed
	}
	c.nuove.Broadcast()
	c.mu.Unlock()
	c.p.mu.Lock()
	delete(c.p.tcp, c.porta)
	c.p.mu.Unlock()
	return nil
}

func (c *tcpVlan) scadenza(q *time.Time, t time.Time) error {
	c.mu.Lock()
	*q = t
	c.nuove.Broadcast()
	c.mu.Unlock()
	return nil
}
func (c *tcpVlan) SetReadDeadline(t time.Time) error  { return c.scadenza(&c.legge, t) }
func (c *tcpVlan) SetWriteDeadline(t time.Time) error { return c.scadenza(&c.scrive, t) }
func (c *tcpVlan) SetDeadline(t time.Time) error {
	c.scadenza(&c.legge, t)
	return c.scadenza(&c.scrive, t)
}
func (c *tcpVlan) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.a) }
func (c *tcpVlan) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(c.p.io, c.porta))
}
