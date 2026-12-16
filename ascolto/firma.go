package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
)

// La firma di ogni richiesta d'invio, uguale per chi manda (Sonar) e chi riceve (il sito). La chiave privata nasce sul computer e non ne esce:
// il sito conosce solo quella pubblica, e lega il codice alla prima che lo usa.

const (
	testaChiave = "X-Sonar-Key"
	testaFirma  = "X-Sonar-Signature"
	testaOra    = "X-Sonar-Time"
	testaUnico  = "X-Sonar-Nonce"
	testaCorpo  = "X-Sonar-Body"
	testaNome   = "X-Sonar-Computer"
)

func daFirmare(metodo, via, ora, unico, corpo string) []byte {
	return []byte(strings.Join([]string{"SONAR1", metodo, via, ora, unico, corpo}, "\n"))
}

func impCorpo(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// firmaRichiesta dà le intestazioni di una richiesta firmata.
func firmaRichiesta(k ed25519.PrivateKey, metodo, via string, corpo []byte, quando time.Time) map[string]string {
	u := make([]byte, 16)
	rand.Read(u)
	ora, unico, c := strconv.FormatInt(quando.Unix(), 10), hex.EncodeToString(u), impCorpo(corpo)
	return map[string]string{testaChiave: hex.EncodeToString(k.Public().(ed25519.PublicKey)), testaOra: ora, testaUnico: unico, testaCorpo: c,
		testaFirma: hex.EncodeToString(ed25519.Sign(k, daFirmare(metodo, via, ora, unico, c)))}
}

func firmaBuona(chiave, firma string, testo []byte) bool {
	k, e1 := hex.DecodeString(chiave)
	f, e2 := hex.DecodeString(firma)
	return e1 == nil && e2 == nil && len(k) == ed25519.PublicKeySize && ed25519.Verify(k, testo, f)
}
