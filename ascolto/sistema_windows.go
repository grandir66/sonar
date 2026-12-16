package main

// Windows: i nomi e gli indirizzi delle schede. L'ascolto lo fa dumpcap, che arriva con Wireshark.

import (
	"errors"
	"net"
	"strings"
	"syscall"
	"unsafe"
)

func puoiAprire(string) bool             { return false }
func creaCanale(string) error            { return errors.ErrUnsupported }
func toccaCanale(string) (func(), error) { return nil, errors.ErrUnsupported }

func testoC(b []byte) string { t, _, _ := strings.Cut(string(b), "\x00"); return t }

func schedeWin() (out []*syscall.IpAdapterInfo) {
	n := uint32(16 << 10)
	for range 3 {
		b := make([]syscall.IpAdapterInfo, n/uint32(unsafe.Sizeof(syscall.IpAdapterInfo{}))+1)
		n = uint32(len(b)) * uint32(unsafe.Sizeof(b[0]))
		err := syscall.GetAdaptersInfo(&b[0], &n)
		if err == syscall.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil
		}
		for a := &b[0]; a != nil; a = a.Next {
			out = append(out, a)
		}
		return
	}
	return
}

func schedaWin(p string) *syscall.IpAdapterInfo {
	i, err := net.InterfaceByName(p)
	if err != nil {
		return nil
	}
	for _, a := range schedeWin() {
		if int(a.Index) == i.Index {
			return a
		}
	}
	return nil
}

func dispositivoWin(p string) (string, error) {
	a := schedaWin(p)
	if a == nil {
		return "", errors.New("unknown interface")
	}
	return `\Device\NPF_` + testoC(a.AdapterName[:]), nil
}

func gatewayWin(p string) string {
	if a := schedaWin(p); a != nil {
		if g := testoC(a.GatewayList.IpAddress.String[:]); g != "0.0.0.0" {
			return g
		}
	}
	return ""
}

func porteWin() []porta {
	out := []porta{}
	for _, a := range schedeWin() {
		i, err := net.InterfaceByIndex(int(a.Index))
		if err != nil || len(i.HardwareAddr) != 6 || i.Flags&net.FlagLoopback != 0 || strings.Contains(i.Name, "Loopback") {
			continue
		}
		out = append(out, porta{i.Name, testoC(a.Description[:]), i.Flags&net.FlagRunning != 0, primoIP(i.Name)})
	}
	return out
}

// guidWindows: MachineGuid dal registro di sistema, nato con l'installazione di Windows.
func guidWindows() string {
	via, _ := syscall.UTF16PtrFromString(`SOFTWARE\Microsoft\Cryptography`)
	nome, _ := syscall.UTF16PtrFromString("MachineGuid")
	var k syscall.Handle
	if syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, via, 0, syscall.KEY_READ|syscall.KEY_WOW64_64KEY, &k) != nil {
		return ""
	}
	defer syscall.RegCloseKey(k)
	var b [128]uint16
	n := uint32(len(b) * 2)
	if syscall.RegQueryValueEx(k, nome, nil, nil, (*byte)(unsafe.Pointer(&b[0])), &n) != nil {
		return ""
	}
	return syscall.UTF16ToString(b[:])
}
