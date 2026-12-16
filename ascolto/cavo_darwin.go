package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"unsafe"
)

func legaScheda(fd int, i *net.Interface) error {
	return syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, 25, i.Index) // IP_BOUND_IF
}

// filo scrive e legge trame intere sulla scheda, tag della VLAN compreso. Serve lo stesso permesso dell'ascolto.
type filo struct {
	fd     int
	mac    net.HardwareAddr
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
	var f []syscall.BpfInsn
	for _, x := range filtro {
		f = append(f, syscall.BpfInsn{Code: x.cosa, Jt: x.si, Jf: x.no, K: x.k})
	}
	lungo := 0
	for _, f := range []func() error{
		func() error { _, e := syscall.SetBpfBuflen(fd, 1<<18); return e },
		func() error { return syscall.SetBpfInterface(fd, scheda) },
		func() error { return syscall.SetBpfImmediate(fd, 1) },
		func() error { return syscall.SetBpfTimeout(fd, &syscall.Timeval{Usec: 200000}) },
		func() error { return syscall.SetBpf(fd, f) },
		func() (e error) { lungo, e = syscall.BpfBuflen(fd); return },
	} {
		if err := f(); err != nil {
			syscall.Close(fd)
			return nil, err
		}
	}
	c := &filo{fd: fd, mac: i.HardwareAddr, finito: make(chan struct{})}
	go c.leggi(make([]byte, lungo), riceve)
	return c, nil
}

func (c *filo) leggi(b []byte, riceve func([]byte)) {
	defer close(c.finito)
	for !c.fermo.Load() {
		n, err := syscall.Read(c.fd, b)
		if err != nil && err != syscall.EINTR && err != syscall.EAGAIN {
			return
		}
		for d := b[:max(n, 0)]; len(d) >= int(unsafe.Sizeof(syscall.BpfHdr{})); {
			q, h := int(binary.LittleEndian.Uint32(d[8:])), int(binary.LittleEndian.Uint16(d[16:]))
			if h+q > len(d) {
				break
			}
			riceve(d[h : h+q : h+q])
			d = d[min(len(d), (h+q+3)&^3):]
		}
	}
}

func (c *filo) manda(b []byte) error { _, err := syscall.Write(c.fd, b); return err }

func (c *filo) chiudi() {
	if !c.fermo.Swap(true) {
		<-c.finito
		syscall.Close(c.fd)
	}
}
