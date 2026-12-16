package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"unsafe"
)

func legaScheda(fd int, i *net.Interface) error {
	return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, 25, i.Index) // IP_BOUND_IF
}

// arpDiretto manda le richieste ARP da sé, come arp-scan: funziona anche se una VPN si è presa la strada verso la rete.
// Serve lo stesso permesso dell'ascolto; se non c'è si fa chiedere al sistema.
type arpDiretto struct {
	fd      int
	mac     net.HardwareAddr
	io      netip.Addr
	mu      sync.Mutex
	sentiti map[string]string
	fermo   bool
	finito  chan struct{}
}

func apriARP(scheda string, io netip.Addr) (*arpDiretto, error) {
	i, err := net.InterfaceByName(scheda)
	if err != nil {
		return nil, err
	}
	if len(i.HardwareAddr) != 6 {
		return nil, errors.New("not an Ethernet network")
	}
	fd := -1
	for n := range 256 {
		fd, err = syscall.Open(fmt.Sprintf("/dev/bpf%d", n), syscall.O_RDWR|syscall.O_CLOEXEC, 0)
		if err != syscall.EBUSY {
			break
		}
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return nil, errors.New("sending tagged packets needs access to the network devices of this Mac (group access_bpf): install ChmodBPF, which comes with Wireshark, then reopen Sonar")
	}
	if err != nil {
		return nil, err
	}
	solo := []syscall.BpfInsn{ // solo ARP
		*syscall.BpfStmt(syscall.BPF_LD|syscall.BPF_H|syscall.BPF_ABS, 12),
		*syscall.BpfJump(syscall.BPF_JMP|syscall.BPF_JEQ|syscall.BPF_K, 0x806, 3, 0),
		*syscall.BpfJump(syscall.BPF_JMP|syscall.BPF_JEQ|syscall.BPF_K, 0x8100, 0, 3), // col tag della VLAN
		*syscall.BpfStmt(syscall.BPF_LD|syscall.BPF_H|syscall.BPF_ABS, 16),
		*syscall.BpfJump(syscall.BPF_JMP|syscall.BPF_JEQ|syscall.BPF_K, 0x806, 0, 1),
		*syscall.BpfStmt(syscall.BPF_RET|syscall.BPF_K, 128),
		*syscall.BpfStmt(syscall.BPF_RET|syscall.BPF_K, 0),
	}
	lungo := 0
	for _, f := range []func() error{
		func() error { return syscall.SetBpfInterface(fd, scheda) },
		func() error { return syscall.SetBpfImmediate(fd, 1) },
		func() error { return syscall.SetBpfTimeout(fd, &syscall.Timeval{Usec: 200000}) },
		func() error { return syscall.SetBpf(fd, solo) },
		func() (e error) { lungo, e = syscall.BpfBuflen(fd); return },
	} {
		if err := f(); err != nil {
			syscall.Close(fd)
			return nil, err
		}
	}
	a := &arpDiretto{fd: fd, mac: i.HardwareAddr, io: io, sentiti: map[string]string{}, finito: make(chan struct{})}
	go a.leggi(make([]byte, lungo))
	return a, nil
}

func (a *arpDiretto) leggi(b []byte) {
	defer close(a.finito)
	for {
		a.mu.Lock()
		f := a.fermo
		a.mu.Unlock()
		if f {
			return
		}
		n, err := syscall.Read(a.fd, b)
		if err != nil && err != syscall.EINTR && err != syscall.EAGAIN {
			return
		}
		for d := b[:max(n, 0)]; len(d) >= int(unsafe.Sizeof(syscall.BpfHdr{})); {
			c, h := int(binary.LittleEndian.Uint32(d[8:])), int(binary.LittleEndian.Uint16(d[16:]))
			if h+c > len(d) {
				break
			}
			if vlan, ip, m := risposteARP(d[h : h+c]); ip != "" {
				a.mu.Lock()
				a.sentiti[chiaveARP(vlan, ip)] = m
				a.mu.Unlock()
			}
			d = d[min(len(d), (h+c+3)&^3):]
		}
	}
}

func (a *arpDiretto) chiedi(vlan int, ip netip.Addr) error {
	_, err := syscall.Write(a.fd, domandaARP(a.mac, a.io, ip, vlan))
	return err
}

func (a *arpDiretto) vicini() map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return maps.Clone(a.sentiti)
}

func (a *arpDiretto) chiudi() {
	a.mu.Lock()
	a.fermo = true
	a.mu.Unlock()
	<-a.finito
	syscall.Close(a.fd)
}
