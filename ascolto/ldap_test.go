package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"os"
	"strings"
	"testing"
)

func TestMD4(t *testing.T) {
	// vettori di RFC 1320
	for m, v := range map[string]string{"": "31d6cfe0d16ae931b73c59d7e0c089c0", "abc": "a448017aaf21d8525fc10ae87aa6729d",
		strings.Repeat("1234567890", 8): "e33b4ddc9c38f2199c3e7b164fcc0536"} {
		if x := hex.EncodeToString(md4([]byte(m))); x != v {
			t.Errorf("%q: %s", m, x)
		}
	}
}

func TestSigilloNTLM(t *testing.T) {
	// valori d'esempio di MS-NLMP 4.2.4: chiave esportata tutta a 0x55, «Plaintext»
	s := nuovoSigillo(bytes.Repeat([]byte{0x55}, 16))
	if x := hex.EncodeToString(s.chiudi(utf16le("Plaintext"))); x != "010000007fb38ec5c55d497600000000"+"54e50165bf1936dc996020c1811b0f06fb5f" {
		t.Error(x)
	}
	// andata e ritorno, con la firma guastata
	a, b := nuovoSigillo(make([]byte, 16)), nuovoSigillo(make([]byte, 16))
	b.firmaViene = a.firmaVa
	k := a.chiudi([]byte("ciao"))
	b.viene = nuovoSigillo(make([]byte, 16)).va
	if x, err := b.apri(k); err != nil || string(x) != "ciao" {
		t.Error(x, err)
	}
	k = a.chiudi([]byte("ancora"))
	k[18] ^= 1
	if _, err := b.apri(k); err == nil {
		t.Error("messaggio alterato accettato")
	}
}

func TestBerNonMinimo(t *testing.T) {
	// Active Directory scrive le lunghezze sempre in quattro byte
	tag, c, r, err := leggiBer([]byte{0x30, 0x84, 0, 0, 0, 2, 5, 0, 9})
	if tag != 0x30 || len(c) != 2 || len(r) != 1 || err != nil {
		t.Error(tag, c, r, err)
	}
	for _, b := range [][]byte{{}, {0x30}, {0x30, 5, 1}, {0x30, 0x84, 0xff, 0xff, 0xff, 0xff}, {0x30, 0x80}} {
		if _, _, _, err := leggiBer(b); err == nil {
			t.Errorf("accettato % x", b)
		}
	}
	if interoBer(berInt(2, -5)[2:]) != -5 || interoBer(berInt(2, 300)[2:]) != 300 {
		t.Error("interi")
	}
}

// TestLDAPVero si accende con SONAR_AD_PROVA=indirizzo, utente e password in SONAR_AD_UTENTE e SONAR_AD_PW.
func TestLDAPVero(t *testing.T) {
	dove := os.Getenv("SONAR_AD_PROVA")
	if dove == "" {
		t.Skip("solo con un controller di prova")
	}
	ut, pw := os.Getenv("SONAR_AD_UTENTE"), os.Getenv("SONAR_AD_PW")
	for _, p := range []string{"1389", "1636"} {
		imp := ""
		if p == "1636" {
			i, err := improntaPx(context.Background(), dove, p, false)
			if err != nil {
				t.Fatal(err)
			}
			imp = i.Tls
		}
		for _, parola := range []string{"sbagliata", pw} {
			c, err := apriLDAPda(context.Background(), net.JoinHostPort(dove, p), imp)
			if err != nil {
				t.Fatal(err)
			}
			err = c.entra(ut, parola, "example.test")
			if (err == nil) != (parola == pw) {
				t.Fatal(p, err)
			}
			t.Log(p, err)
			if err != nil {
				continue
			}
			n, sd := 0, 0
			if err := c.cerca(context.Background(), "DC=example,DC=test", tutto2, nil, []string{"cn", "nTSecurityDescriptor"}, func(dn string, v vociLDAP) error {
				n++
				if v.ha("nTSecurityDescriptor") {
					sd++
				}
				return nil
			}); err != nil || n < 100 || sd < 100 {
				t.Fatal(p, n, sd, err)
			}
			t.Log(p, n, sd)
			c.chiudi()
		}
	}
}
