package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

// cavoFinto unisce due pile come un cavo; perde una trama ogni tanto, se richiesto.
func cavoFinto(perde int) (a, b *pila) {
	n := 0
	ma, mb := net.HardwareAddr(bm(mP)), net.HardwareAddr(bm(mQ))
	va, vb := make(chan []byte, 1000), make(chan []byte, 1000)
	a = nuovaPila(ma, 5, func(t []byte) error {
		if n++; perde == 0 || n%perde != 0 {
			vb <- t
		}
		return nil
	})
	b = nuovaPila(mb, 5, func(t []byte) error { va <- t; return nil })
	go func() {
		for t := range va {
			a.riceve(t)
		}
	}()
	go func() {
		for t := range vb {
			b.riceve(t)
		}
	}()
	return
}

func TestPilaTCPeUDP(t *testing.T) {
	a, b := cavoFinto(0)
	a.io, b.io = netip.MustParseAddr("10.0.5.2"), netip.MustParseAddr("10.0.5.9")
	// dall'altra parte un server minimo: porta 80 aperta con una pagina, le altre chiuse
	ricevi := b.riceve
	pagina := "HTTP/1.0 200 OK\r\nServer: Prova/1\r\n\r\n<title>pannello</title>" + strings.Repeat("x", 3000)
	server := func(tr []byte) {
		if len(tr) < 18 || u16(tr, 16) != 0x800 || tr[18+9] != 6 {
			ricevi(tr)
			return
		}
		seg := tr[38 : 18+u16(tr, 20)]
		seq, ack, f, dp := binary.BigEndian.Uint32(seg[4:]), binary.BigEndian.Uint32(seg[8:]), seg[13], uint16(u16(seg, 0))
		dati := seg[int(seg[12]>>4)*4:]
		c := &tcpVlan{p: b, a: netip.AddrPortFrom(a.io, dp), mac: a.mac, porta: uint16(u16(seg, 2))}
		switch {
		case c.porta != 80:
			c.rcv = seq + 1
			c.manda(0, tcpRST|tcpACK, nil)
		case f&tcpSYN != 0:
			c.rcv = seq + 1
			c.manda(999, tcpSYN|tcpACK, nil)
		case len(dati) > 0:
			c.rcv = seq + uint32(len(dati))
			s := ack
			for p := []byte(pagina); len(p) > 0; {
				q := p[:min(len(p), 1000)]
				c.manda(s, tcpACK, q)
				c.manda(s, tcpACK, q) // ripetuto
				s += uint32(len(q))
				p = p[len(q):]
			}
			c.manda(s, tcpACK|tcpFIN, nil)
		}
	}
	a.manda = func(tr []byte) error { go server(tr); return nil }
	a.arp[b.io] = b.mac
	ctx := conPila(context.Background(), a)
	if _, err := a.allaccia(ctx, "tcp4", "10.0.5.9:81", time.Second); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatal("porta chiusa:", err)
	}
	corpo, h := scarica(ctx, "http://10.0.5.9/")
	if h.Get("Server") != "Prova/1" || len(corpo) != 3000+len("<title>pannello</title>") {
		t.Fatal(h, len(corpo))
	}
	aperti := 1
	for range 50 { // la pagina chiude il collegamento un attimo dopo averlo letto
		a.mu.Lock()
		aperti = len(a.tcp)
		a.mu.Unlock()
		if aperti == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if aperti != 0 {
		t.Error("collegamenti rimasti aperti")
	}
}

func TestPilaIndirizzoOccupatoESegmentiRotti(t *testing.T) {
	a, b := cavoFinto(0)
	b.io = netip.MustParseAddr("10.0.5.9")
	if err := a.usa(context.Background(), netip.MustParsePrefix("10.0.5.9/24"), netip.Addr{}, netip.Addr{}); err == nil {
		t.Error("preso un indirizzo occupato")
	}
	if err := a.usa(context.Background(), netip.MustParsePrefix("10.0.5.7/24"), netip.Addr{}, netip.Addr{}); err != nil {
		t.Error(err)
	}
	c, err := a.allaccia(context.Background(), "udp4", "10.0.5.9:53", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	if _, err := io.ReadAll(c); err == nil {
		t.Error("atteso il silenzio")
	}
	var buona []byte
	a.manda = func(t []byte) error { buona = t; return nil }
	c.Write([]byte("ciao"))
	for n := range buona { // tronca ovunque: mai un errore fatale
		b.riceve(buona[:n:n])
		for _, v := range []byte{0, 255} {
			x := append([]byte{}, buona...)
			x[n] = v
			b.riceve(x)
		}
	}
}

func TestDHCP(t *testing.T) {
	a, _ := cavoFinto(0)
	s := netip.MustParseAddr("10.0.5.1")
	var tipi []byte
	a.manda = func(tr []byte) error {
		if u16(tr, 16) != 0x800 {
			return nil
		}
		d := tr[18+28:]
		tipi = append(tipi, d[242])
		if d[242] == 7 {
			return nil
		}
		r := append([]byte{}, d[:240]...)
		r[0] = 2
		copy(r[16:], []byte{10, 0, 5, 77})
		r = append(r, 53, 1, d[242]+1+d[242]/3, 54, 4, 10, 0, 5, 1, 1, 4, 255, 255, 254, 0, 3, 4, 10, 0, 5, 1, 255)
		go a.udp[68].riceviProva(r)
		return nil
	}
	if err := a.chiediIndirizzo(context.Background()); err != nil {
		t.Fatal(err)
	}
	uguale(t, a.io.String()+" "+a.rete.String(), "10.0.5.77 10.0.4.0/23")
	a.arp[s] = bm(mQ)
	a.chiudi()
	uguale(t, tipi, []byte{1, 3, 7})
}

func (c *udpVlan) riceviProva(b []byte) { c.arrivi <- b }
