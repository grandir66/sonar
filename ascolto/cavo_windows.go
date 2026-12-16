package main

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"
)

func legaScheda(fd int, i *net.Interface) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(i.Index))
	return syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, 31, int(binary.NativeEndian.Uint32(b[:]))) // IP_UNICAST_IF
}

// wpcap è la libreria di Npcap, che arriva con Wireshark. Si prende solo dalla cartella di sistema.
var wpcap = sync.OnceValues(func() (map[string]*syscall.Proc, error) {
	manca := errors.New("Npcap is missing: install Wireshark and leave Npcap selected, then reopen Sonar")
	dir := filepath.Join(os.Getenv("SystemRoot"), "System32", "Npcap")
	d, _ := syscall.UTF16PtrFromString(dir)
	k, err := syscall.LoadDLL("kernel32.dll")
	if err != nil {
		return nil, err
	}
	if f, err := k.FindProc("SetDllDirectoryW"); err == nil {
		f.Call(uintptr(unsafe.Pointer(d))) // wpcap.dll cerca lì la sua Packet.dll
	}
	l, err := syscall.LoadDLL(filepath.Join(dir, "wpcap.dll"))
	if err != nil {
		return nil, manca
	}
	out := map[string]*syscall.Proc{}
	for _, n := range []string{"pcap_open_live", "pcap_setfilter", "pcap_setmintocopy", "pcap_next_ex", "pcap_sendpacket", "pcap_close"} {
		if out[n], err = l.FindProc(n); err != nil {
			return nil, manca
		}
	}
	return out, nil
})

type istruzioneWin struct {
	cosa   uint16
	si, no uint8
	k      uint32
}

type programmaWin struct {
	n uint32
	p *istruzioneWin
}

type testaWin struct{ sec, usec, presi, lungo uint32 }

// filo scrive e legge trame intere sulla scheda, tag della VLAN compreso. Su Windows il tag in arrivo c'è solo se il driver lo lascia passare.
type filo struct {
	p      uintptr
	f      map[string]*syscall.Proc
	mac    net.HardwareAddr
	mu     sync.Mutex
	fermo  atomic.Bool
	finito chan struct{}
}

func apriCavo(scheda string, filtro []istruzione, riceve func([]byte)) (*filo, error) {
	i, err := net.InterfaceByName(scheda)
	if err != nil {
		return nil, err
	}
	if len(i.HardwareAddr) != 6 {
		return nil, errors.New("not an Ethernet network")
	}
	f, err := wpcap()
	if err != nil {
		return nil, err
	}
	nome, err := dispositivoWin(scheda)
	if err != nil {
		return nil, err
	}
	n, _ := syscall.BytePtrFromString(nome)
	var perche [512]byte
	p, _, _ := f["pcap_open_live"].Call(uintptr(unsafe.Pointer(n)), 1<<16, 0, 50, uintptr(unsafe.Pointer(&perche[0])))
	if p == 0 {
		return nil, errors.New("Npcap cannot open this interface: " + taglia(testoC(perche[:]), 200))
	}
	var q []istruzioneWin
	for _, x := range filtro {
		q = append(q, istruzioneWin(x))
	}
	g := programmaWin{uint32(len(q)), &q[0]}
	if r, _, _ := f["pcap_setfilter"].Call(p, uintptr(unsafe.Pointer(&g))); int32(r) != 0 {
		f["pcap_close"].Call(p)
		return nil, errors.New("Npcap refused the filter")
	}
	f["pcap_setmintocopy"].Call(p, 0)
	c := &filo{p: p, f: f, mac: i.HardwareAddr, finito: make(chan struct{})}
	go c.leggi(riceve)
	return c, nil
}

func (c *filo) leggi(riceve func([]byte)) {
	defer close(c.finito)
	for !c.fermo.Load() {
		var h *testaWin
		var d *byte
		r, _, _ := c.f["pcap_next_ex"].Call(c.p, uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(&d)))
		if int32(r) < 0 {
			return
		}
		if r == 1 && h != nil && d != nil && h.presi <= 1<<16 {
			riceve(append([]byte(nil), unsafe.Slice(d, h.presi)...))
		}
	}
}

func (c *filo) manda(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fermo.Load() {
		return net.ErrClosed
	}
	if r, _, _ := c.f["pcap_sendpacket"].Call(c.p, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))); int32(r) != 0 {
		return errors.New("Npcap could not send the packet")
	}
	return nil
}

func (c *filo) chiudi() {
	if !c.fermo.Swap(true) {
		<-c.finito
		c.mu.Lock()
		defer c.mu.Unlock()
		c.f["pcap_close"].Call(c.p)
	}
}
