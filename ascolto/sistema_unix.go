//go:build !windows

package main

import "syscall"

func puoiAprire(f string) bool  { return syscall.Access(f, 6) == nil }
func creaCanale(f string) error { return syscall.Mkfifo(f, 0o600) }

func toccaCanale(f string) (chiudi func(), err error) {
	fd, err := syscall.Open(f, syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
	return func() { syscall.Close(fd) }, err
}

// Questi servono solo su Windows.
func porteWin() []porta                     { return nil }
func gatewayWin(string) string              { return "" }
func dispositivoWin(string) (string, error) { return "", nil }

func guidWindows() string { return "" }
