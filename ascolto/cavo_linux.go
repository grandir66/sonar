package main

import (
	"encoding/binary"
	"errors"
	"maps"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
)

func legaScheda(fd int, i *net.Interface) error { return syscall.BindToDevice(fd, i.Name) }

// arpDiretto serve solo per le VLAN col tag: per la propria rete basta legarsi alla scheda, la strada diretta resta anche con la VPN accesa.
// Il kernel toglie il tag dai pacchetti in arrivo e lo consegna a parte (PACKET_AUXDATA).
type arpDiretto struct {
	fd      int
	mac     net.HardwareAddr
	io      netip.Addr
	mu      sync.Mutex
	sentiti map[string]string
	fermo   bool
	finito  chan struct{}
}

const solPacket, packetAux, tagValido = 263, 8, 1 << 4

func apriARP(scheda string, io netip.Addr) (*arpDiretto, error) {
	i, err := net.InterfaceByName(scheda)
	if err != nil {
		return nil, err
	}
	if len(i.HardwareAddr) != 6 {
		return nil, errors.New("not an Ethernet network")
	}
	tutti := binary.NativeEndian.Uint16([]byte{0, syscall.ETH_P_ALL})
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, int(tutti))
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			nome, _ := os.Executable()
			return nil, errors.New("sending tagged packets needs a permission. Run once: sudo setcap cap_net_raw+ep '" + nome + "', then reopen Sonar")
		}
		return nil, err
	}
	for _, f := range []func() error{
		func() error { return syscall.SetsockoptInt(fd, solPacket, packetAux, 1) },
		func() error {
			return syscall.AttachLsf(fd, []syscall.SockFilter{ // solo ARP, anche col tag ancora al suo posto
				*syscall.LsfStmt(syscall.BPF_LD|syscall.BPF_H|syscall.BPF_ABS, 12),
				*syscall.LsfJump(syscall.BPF_JMP|syscall.BPF_JEQ|syscall.BPF_K, 0x806, 1, 0),
				*syscall.LsfJump(syscall.BPF_JMP|syscall.BPF_JEQ|syscall.BPF_K, 0x8100, 0, 1),
				*syscall.LsfStmt(syscall.BPF_RET|syscall.BPF_K, 128),
				*syscall.LsfStmt(syscall.BPF_RET|syscall.BPF_K, 0),
			})
		},
		func() error {
			return syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Usec: 200000})
		},
		func() error { return syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: tutti, Ifindex: i.Index}) },
	} {
		if err := f(); err != nil {
			syscall.Close(fd)
			return nil, err
		}
	}
	a := &arpDiretto{fd: fd, mac: i.HardwareAddr, io: io, sentiti: map[string]string{}, finito: make(chan struct{})}
	go a.leggi()
	return a, nil
}

func (a *arpDiretto) leggi() {
	defer close(a.finito)
	b, di := make([]byte, 256), make([]byte, 256)
	for {
		a.mu.Lock()
		f := a.fermo
		a.mu.Unlock()
		if f {
			return
		}
		n, m, _, _, err := syscall.Recvmsg(a.fd, b, di, 0)
		if err != nil {
			if err == syscall.EINTR || err == syscall.EAGAIN {
				continue
			}
			return
		}
		vlan, ip, mac := risposteARP(b[:n])
		if ip == "" {
			continue
		}
		l, _ := syscall.ParseSocketControlMessage(di[:m])
		for _, x := range l {
			if x.Header.Level == solPacket && x.Header.Type == packetAux && len(x.Data) >= 18 && binary.NativeEndian.Uint32(x.Data)&tagValido != 0 {
				vlan = int(binary.NativeEndian.Uint16(x.Data[16:])) & 4095
			}
		}
		a.mu.Lock()
		a.sentiti[chiaveARP(vlan, ip)] = mac
		a.mu.Unlock()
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
