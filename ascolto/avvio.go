package main

import (
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
)

// allaFine: ciò che la copia col marchio ha da ripulire uscendo.
var allaFine = func() {}

func main() {
	log.SetFlags(0)
	if os.Getenv(variabileAskpass) != "" {
		rispondiPassword()
		return
	}
	casa, _ := os.UserHomeDir()
	cart := filepath.Join(casa, "sonar")
	if suWin {
		cart = filepath.Join(casa, "Sonar")
	}
	if suMac {
		cart = filepath.Join(casa, "Documents", "Sonar")
	}
	flag.Usage = func() {
		fmt.Fprintln(flag.CommandLine.Output(), "Sonar: passive network listening with a live map.\n\nUsage: sonar [options] [.json, .pcap or .pcapng file]")
		flag.PrintDefaults()
	}
	portaWeb := flag.Int("port", 0, "port of the local page (default: a free one)")
	base := flag.String("folder", cart, "where sessions are saved")
	zitto := flag.Bool("no-open", false, "do not open the browser: only print the address")
	flag.Parse()

	s := nuovaSessione(*base)
	if *base == cart {
		s.vecchia = filepath.Join(casa, "ascolti-di-rete")
		if suMac {
			s.vecchia = filepath.Join(casa, "Documents", "Ascolti di rete")
		}
	}
	if f := flag.Arg(0); f != "" {
		b, err := os.ReadFile(f)
		if err == nil {
			err = s.apri(b, f)
		}
		if err != nil {
			log.Fatalf("Cannot open %s: %v", f, err)
		}
	}
	c := make([]byte, 18)
	rand.Read(c)
	g := base64.RawURLEncoding.EncodeToString(c)
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", *portaWeb))
	if err != nil {
		log.Fatalf("The local page does not start: %v", err)
	}
	u := fmt.Sprintf("http://%s/?g=%s", l.Addr(), g)
	fmt.Println(u)
	if suWin {
		fmt.Println("Sonar is open in your browser. Keep this window open: closing it closes Sonar.")
	}
	basta := make(chan os.Signal, 1)
	signal.Notify(basta, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() { log.Fatal(http.Serve(l, gestore(s, g))) }()
	if !*zitto {
		apriFuori(u)
	}
	<-basta
	s.fermaControllo()
	s.ferma()
	allaFine()
}
