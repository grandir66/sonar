package main

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// Le chiavi d'esempio scritte nella RFC 3414 (A.3.1 e A.3.2): se queste tornano, la strada dalla password alla chiave è giusta.
func TestChiaveV3(t *testing.T) {
	motore, _ := hex.DecodeString("000000000000000000000002")
	if g := hex.EncodeToString(chiaveV3(md5.New, "maplesyrup", motore)); g != "526f5eed9fcce26f8964c2930787d82b" {
		t.Errorf("MD5: %s", g)
	}
	if g := hex.EncodeToString(chiaveV3(sha1.New, "maplesyrup", motore)); g != "6695febc9288e36282235fc7151f128497b38f3f" {
		t.Errorf("SHA-1: %s", g)
	}
}

// Cifrare e decifrare devono tornare al punto di partenza, e una firma cambiata di un bit non deve passare.
func TestBustaV3(t *testing.T) {
	for _, pm := range []string{"aes", "des"} {
		u := &usm{utente: "u", liv: 2, am: "sha256", pa: "password-firma", pm: pm, pp: "password-cifra"}
		u.conosce([]byte{0x80, 0, 0x1f, 0x88, 1, 2, 3, 4}, 7, 1000)
		pdu := ber(0xa2, berNumero(42), berNumero(0), berNumero(0), ber(0x30, ber(0x30, berOID("1.3.6.1.2.1.1.1.0"), ber(4, []byte("ciao")))))
		m := u.messaggio(42, pdu)
		r, rap, err := u.leggi(m, 42)
		if err != nil || rap != "" || len(r.voci) != 1 || string(r.voci[0].b) != "ciao" {
			t.Fatalf("%s: %v %q %+v", pm, err, rap, r)
		}
		m[len(m)-1] ^= 1
		if _, _, err := u.leggi(m, 42); err == nil {
			t.Errorf("%s: un messaggio cambiato è passato", pm)
		}
	}
	if _, v3, err := credV3(segnoV3 + "u\x01cifra\x01sha1\x01\x01aes\x01x"); !v3 || !errors.Is(err, errRifiuta) {
		t.Errorf("credenziali senza password accettate: %v", err)
	}
	if _, v3, _ := credV3("public"); v3 {
		t.Error("una community presa per versione 3")
	}
}

// Prova contro un servizio SNMPv3 vero: gira solo se SONAR_SNMP3 dice dove sta (indirizzo|utente|password), altrimenti si salta.
func TestSNMPv3Vero(t *testing.T) {
	dove := os.Getenv("SONAR_SNMP3")
	if dove == "" {
		t.Skip("SONAR_SNMP3 non dato")
	}
	p := strings.Split(dove, "|")
	ctx, basta := context.WithTimeout(context.Background(), 20*time.Second)
	defer basta()
	// utenti del servizio di prova: <utente> (SHA-1, AES), <utente>des (SHA-1, DES), <utente>md5 (MD5, DES)
	for _, c := range [][4]string{{"cifra", "sha1", "aes", ""}, {"cifra", "sha1", "des", "des"}, {"firma", "sha1", "", ""}, {"cifra", "md5", "des", "md5"}} {
		utente := p[1] + c[3]
		s, err := trovaStrada(ctx, p[0], segnoV3+strings.Join([]string{utente, c[0], c[1], p[2], c[2], p[2]}, "\x01"))
		if err != nil {
			t.Errorf("%v: %v", c, err)
			continue
		}
		v, _ := s.uno(ctx, "1.3.6.1.2.1.1.1.0")
		l, err := s.colonna(ctx, "1.3.6.1.2.1.2.2.1.2")
		t.Logf("%v %s: %q, %d porte, %v", c, s.come(), v.testo(), len(l), err)
		if v.testo() == "" || len(l) == 0 {
			t.Errorf("%v: letto niente", c)
		}
		s.c.Close()
	}
	for nome, c := range map[string][2]string{"utente": {"nessuno", p[2]}, "password": {p[1], "sbagliata-di-sicuro"}} {
		_, err := trovaStrada(ctx, p[0], segnoV3+strings.Join([]string{c[0], "cifra", "sha1", c[1], "aes", c[1]}, "\x01"))
		t.Logf("%s sbagliato: %v", nome, err)
		if !errors.As(err, new(errV3)) {
			t.Errorf("%s sbagliato: atteso un rifiuto con il perché, avuto %v", nome, err)
		}
	}
}
