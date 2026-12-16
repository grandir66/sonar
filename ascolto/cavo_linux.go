package main

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"syscall"
)

func legaScheda(fd int, i *net.Interface) error { return syscall.BindToDevice(fd, i.Name) }

// filo scrive e legge trame intere sulla scheda, tag della VLAN compreso. Il kernel toglie il tag da quelle in arrivo e lo consegna
// a parte (PACKET_AUXDATA): qui lo si rimette al suo posto, così il resto è uguale al Mac.
type filo struct {
	fd     int
	mac    net.HardwareAddr
	fermo  atomic.Bool
	finito chan struct{}
}

const solPacket, packetAux, tagValido = 263, 8, 1 << 4

func apriCavo(scheda string, filtro []istruzione, riceve func([]byte)) (*filo, error) {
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
	var q []syscall.SockFilter
	for _, x := range filtro {
		q = append(q, syscall.SockFilter{Code: x.cosa, Jt: x.si, Jf: x.no, K: x.k})
	}
	for _, f := range []func() error{
		func() error { return syscall.SetsockoptInt(fd, solPacket, packetAux, 1) },
		func() error { return syscall.AttachLsf(fd, q) },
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
	c := &filo{fd: fd, mac: i.HardwareAddr, finito: make(chan struct{})}
	go c.leggi(riceve)
	return c, nil
}

func (c *filo) leggi(riceve func([]byte)) {
	defer close(c.finito)
	b, di := make([]byte, 1<<16), make([]byte, 256) // il kernel può consegnare più segmenti fusi in uno
	for !c.fermo.Load() {
		n, m, _, _, err := syscall.Recvmsg(c.fd, b[4:], di, 0)
		if err != nil {
			if err == syscall.EINTR || err == syscall.EAGAIN {
				continue
			}
			return
		}
		t := b[4 : 4+n]
		l, _ := syscall.ParseSocketControlMessage(di[:m])
		for _, x := range l {
			if n >= 14 && x.Header.Level == solPacket && x.Header.Type == packetAux && len(x.Data) >= 18 && binary.NativeEndian.Uint32(x.Data)&tagValido != 0 {
				copy(b, b[4:16])
				binary.BigEndian.PutUint16(b[12:], 0x8100)
				binary.BigEndian.PutUint16(b[14:], binary.NativeEndian.Uint16(x.Data[16:]))
				t = b[:4+n]
			}
		}
		riceve(t)
	}
}

func (c *filo) manda(b []byte) error { _, err := syscall.Write(c.fd, b); return err }

func (c *filo) chiudi() {
	if !c.fermo.Swap(true) {
		<-c.finito
		syscall.Close(c.fd)
	}
}
