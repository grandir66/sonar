package main

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
)

func legaScheda(fd int, i *net.Interface) error { return syscall.BindToDevice(fd, i.Name) }

// Su Linux basta legarsi alla scheda: la strada diretta resta anche con la VPN accesa.
type arpDiretto struct{}

func apriARP(string, netip.Addr) (*arpDiretto, error) { return nil, errors.New("non serve") }
func (*arpDiretto) chiedi(netip.Addr) error           { return nil }
func (*arpDiretto) vicini() map[string]string         { return nil }
func (*arpDiretto) chiudi()                           {}
