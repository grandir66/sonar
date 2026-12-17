package main

// Il minimo di LDAP per leggere Active Directory, senza librerie: accesso, ricerca a pagine, niente che scriva.
// Con un certificato si entra in TLS (porta 636). Senza, si usa NTLMv2 con firma e cifratura sulla 389: la password non esce dal computer, esce solo una prova.

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"
)

// ---- BER ----

func berTesto(t string) []byte { return ber(4, []byte(t)) }

func berInt(tag byte, n int) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(int64(n)))
	i := 0
	for i < 7 && (b[i] == 0 && b[i+1] < 128 || b[i] == 255 && b[i+1] >= 128) {
		i++
	}
	return ber(tag, b[i:])
}

var errBer = errors.New("the server sent an answer that cannot be read")

func leggiBer(b []byte) (tag byte, corpo, resto []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, errBer
	}
	n, i := int(b[1]), 2
	if n >= 128 {
		k := n & 127
		if k == 0 || k > 4 || len(b) < 2+k {
			return 0, nil, nil, errBer
		}
		for n = 0; i < 2+k; i++ {
			n = n<<8 | int(b[i])
		}
	}
	if n < 0 || len(b)-i < n {
		return 0, nil, nil, errBer
	}
	return b[0], b[i : i+n], b[i+n:], nil
}

type pezzoBer struct {
	tag   byte
	corpo []byte
}

func pezzi(b []byte) (l []pezzoBer, err error) {
	for len(b) > 0 {
		var p pezzoBer
		if p.tag, p.corpo, b, err = leggiBer(b); err != nil {
			return nil, err
		}
		l = append(l, p)
	}
	return
}

func interoBer(b []byte) (n int) {
	if len(b) > 0 && b[0] >= 128 {
		n = -1
	}
	for _, x := range b {
		n = n<<8 | int(x)
	}
	return
}

// ---- filtri ----

func fE(l ...[]byte) []byte      { return ber(0xA0, l...) }
func fO(l ...[]byte) []byte      { return ber(0xA1, l...) }
func fNon(f []byte) []byte       { return ber(0xA2, f) }
func fUguale(a, v string) []byte { return ber(0xA3, berTesto(a), berTesto(v)) }
func fHa(a string) []byte        { return ber(0x87, []byte(a)) }
func controllo1(oid string, v []byte) []byte {
	return ber(0x30, berTesto(oid), ber(1, []byte{255}), ber(4, v))
}

// ---- cliente ----

var portaLDAP, portaLDAPS = "389", "636" // le cambiano solo le prove

type vociLDAP map[string][][]byte

func (v vociLDAP) t(k string) string {
	if l := v[strings.ToLower(k)]; len(l) > 0 {
		return string(l[0])
	}
	return ""
}
func (v vociLDAP) b(k string) []byte {
	if l := v[strings.ToLower(k)]; len(l) > 0 {
		return l[0]
	}
	return nil
}
func (v vociLDAP) l(k string) (out []string) {
	for _, x := range v[strings.ToLower(k)] {
		out = append(out, string(x))
	}
	return
}
func (v vociLDAP) ha(k string) bool { return len(v[strings.ToLower(k)]) > 0 }

// n legge un intero; -1 se manca.
func (v vociLDAP) n(k string) int {
	t := v.t(k)
	n := 0
	if _, err := fmt.Sscan(t, &n); t == "" || err != nil {
		return -1
	}
	return n
}

type erroreLDAP struct {
	codice int
	testo  string
}

func (e erroreLDAP) Error() string {
	switch e.codice {
	case 8:
		return "the controller asks for a stronger sign-in"
	case 32:
		return "not present in this domain"
	case 50:
		return "this user is not allowed"
	case 3, 4, 11:
		return "the controller stopped the search: too many results"
	}
	return fmt.Sprintf("the controller answered with error %d", e.codice)
}

func nonCe(err error) bool {
	var e erroreLDAP
	return errors.As(err, &e) && (e.codice == 32 || e.codice == 16)
}

type clienteLDAP struct {
	conn      net.Conn
	r         *bufio.Reader
	sigillo   *sigilloNTLM
	id        int
	sigillato bool // senza TLS, cifrato con NTLM
	avanzo    []byte
}

// apriLDAP entra in TLS se c'è un'impronta da rispettare, altrimenti sulla 389 in attesa di NTLM.
func apriLDAP(ctx context.Context, host, impronta string) (*clienteLDAP, error) {
	porta := portaLDAP
	if impronta != "" {
		porta = portaLDAPS
	}
	return apriLDAPda(ctx, net.JoinHostPort(host, porta), impronta)
}

func apriLDAPda(ctx context.Context, dove, impronta string) (*clienteLDAP, error) {
	c, err := allaccia(ctx, "tcp4", dove, 8*time.Second)
	if err != nil {
		h, p, _ := net.SplitHostPort(dove)
		return nil, fmt.Errorf("%s does not answer on port %s", h, p)
	}
	if impronta != "" {
		t := tls.Client(c, &tls.Config{InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 || improntaDi(s.PeerCertificates[0]) != impronta {
				return errors.New("the server changed its fingerprint")
			}
			return nil
		}})
		c.SetDeadline(time.Now().Add(15 * time.Second))
		if err := t.HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, err
		}
		c = t
	}
	return &clienteLDAP{conn: c, r: bufio.NewReaderSize(c, 1<<16)}, nil
}

func (c *clienteLDAP) chiudi() {
	c.id++
	c.scrivi(ber(0x30, berInt(2, c.id), []byte{0x42, 0}))
	c.conn.Close()
}

func (c *clienteLDAP) scrivi(b []byte) error {
	c.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if c.sigillo != nil {
		x := c.sigillo.chiudi(b)
		b = append(binary.BigEndian.AppendUint32(nil, uint32(len(x))), x...)
	}
	_, err := c.conn.Write(b)
	return err
}

const massimoLDAP = 128 << 20

// riceve restituisce un messaggio intero.
func (c *clienteLDAP) riceve() ([]byte, error) {
	c.conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	if c.sigillo == nil {
		t, err := c.r.Peek(2)
		if err != nil {
			return nil, errors.New("the controller closed the connection")
		}
		n, k := int(t[1]), 2
		if n >= 128 {
			k = 2 + n&127
			if k > 6 {
				return nil, errBer
			}
			if t, err = c.r.Peek(k); err != nil {
				return nil, errBer
			}
			n = 0
			for _, x := range t[2:] {
				n = n<<8 | int(x)
			}
		}
		if n > massimoLDAP {
			return nil, errBer
		}
		b := make([]byte, k+n)
		_, err = io.ReadFull(c.r, b)
		return b, err
	}
	for {
		if _, _, resto, err := leggiBer(c.avanzo); err == nil {
			m := c.avanzo[:len(c.avanzo)-len(resto)]
			c.avanzo = resto
			return m, nil
		}
		var l [4]byte
		if _, err := io.ReadFull(c.r, l[:]); err != nil {
			return nil, errors.New("the controller closed the connection")
		}
		n := binary.BigEndian.Uint32(l[:])
		if n < 16 || n > massimoLDAP || len(c.avanzo) > massimoLDAP {
			return nil, errBer
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(c.r, b); err != nil {
			return nil, err
		}
		x, err := c.sigillo.apri(b)
		if err != nil {
			return nil, err
		}
		c.avanzo = append(append([]byte{}, c.avanzo...), x...)
	}
}

func (c *clienteLDAP) manda(op []byte, controlli ...[]byte) error {
	c.id++
	p := [][]byte{berInt(2, c.id), op}
	if len(controlli) > 0 {
		p = append(p, ber(0xA0, controlli...))
	}
	return c.scrivi(ber(0x30, p...))
}

// risposta legge il prossimo messaggio di questa richiesta.
func (c *clienteLDAP) risposta() (op pezzoBer, controlli []byte, err error) {
	for {
		b, err := c.riceve()
		if err != nil {
			return op, nil, err
		}
		_, corpo, _, err := leggiBer(b)
		if err != nil {
			return op, nil, err
		}
		l, err := pezzi(corpo)
		if err != nil || len(l) < 2 {
			return op, nil, errBer
		}
		if interoBer(l[0].corpo) != c.id {
			continue
		}
		if len(l) > 2 && l[2].tag == 0xA0 {
			controlli = l[2].corpo
		}
		return l[1], controlli, nil
	}
}

func esitoLDAP(op pezzoBer) ([]pezzoBer, error) {
	l, err := pezzi(op.corpo)
	if err != nil || len(l) < 3 {
		return nil, errBer
	}
	if n := interoBer(l[0].corpo); n != 0 {
		return l, erroreLDAP{n, string(l[2].corpo)}
	}
	return l, nil
}

var reDatoAD = regexp.MustCompile(`data ([0-9a-f]+),`)

func erroreAccesso(err error) error {
	var e erroreLDAP
	if !errors.As(err, &e) {
		return err
	}
	if e.codice == 8 {
		return errors.New("the controller refuses this kind of sign-in: it asks for a certificate or for Kerberos")
	}
	if e.codice != 49 {
		return err
	}
	return errors.New(cmp.Or(map[string]string{
		"525": "this user does not exist in the domain", "530": "this user cannot sign in at this time", "531": "this user cannot sign in from this computer",
		"532": "the password of this user has expired", "533": "this user is disabled", "701": "this user has expired", "773": "this user must change the password first",
		"775": "this user is locked out"}[gruppo(reDatoAD.String(), e.testo)], "the controller rejected the user or the password"))
}

// entra accetta nome@dominio, DOMINIO\nome o solo il nome.
func (c *clienteLDAP) entra(utente, parola, dominio string) error {
	if _, tls := c.conn.(*tls.Conn); !tls {
		return c.entraNTLM(utente, parola)
	}
	if !strings.ContainsAny(utente, `@\=`) {
		utente += "@" + dominio
	}
	if err := c.manda(ber(0x60, berInt(2, 3), berTesto(utente), ber(0x80, []byte(parola)))); err != nil {
		return err
	}
	op, _, err := c.risposta()
	if err != nil {
		return err
	}
	_, err = esitoLDAP(op)
	return erroreAccesso(err)
}

var oidNTLM = []byte{0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10}

func (c *clienteLDAP) entraNTLM(utente, parola string) error {
	passo := func(token []byte) ([]pezzoBer, error) {
		if err := c.manda(ber(0x60, berInt(2, 3), berTesto(""), ber(0xA3, berTesto("GSS-SPNEGO"), ber(4, token)))); err != nil {
			return nil, err
		}
		op, _, err := c.risposta()
		if err != nil {
			return nil, err
		}
		return esitoLDAP(op)
	}
	uno, modi := ntlmUno(), ber(0x30, ber(6, oidNTLM))
	l, err := passo(ber(0x60, ber(6, []byte{0x2b, 6, 1, 5, 5, 2}), ber(0xA0, ber(0x30, ber(0xA0, modi), ber(0xA2, ber(4, uno))))))
	var e erroreLDAP
	if !errors.As(err, &e) || e.codice != 14 { // 14: serve un altro passo
		if err == nil {
			err = errBer
		}
		return erroreAccesso(err)
	}
	sasl := func() []byte {
		for _, p := range l {
			if p.tag == 0x87 {
				return p.corpo
			}
		}
		return nil
	}
	due := sasl()
	if i := bytes.Index(due, []byte(ntlmFirma)); i >= 0 {
		due = due[i:]
	}
	tre, s, err := ntlmTre(uno, due, utente, parola)
	if err != nil {
		return err
	}
	// la firma sui metodi proposti impedisce a chi sta in mezzo di toglierne; dopo, la cifratura riparte da capo ma i numeri no (MS-SPNG)
	firma := firmaNTLM(s.firmaVa, s.va, 0, modi)
	s.nVa++
	if l, err = passo(ber(0xA1, ber(0x30, ber(0xA2, ber(4, tre)), ber(0xA3, ber(4, firma))))); err != nil {
		return erroreAccesso(err)
	}
	if _, corpo, _, err := leggiBer(sasl()); err == nil {
		_, corpo, _, _ = leggiBer(corpo)
		q, _ := pezzi(corpo)
		for _, x := range q {
			if x.tag != 0xA3 {
				continue
			}
			if _, f, _, err := leggiBer(x.corpo); err != nil || !hmac.Equal(f, firmaNTLM(s.firmaViene, s.viene, 0, modi)) {
				return errors.New("the controller could not prove who it is")
			}
			s.nViene++
		}
	}
	s.riparti()
	c.sigillo, c.sigillato = s, true
	return nil
}

const (
	basta0 = 0 // solo l'oggetto
	figli1 = 1
	tutto2 = 2

	oidPagine = "1.2.840.113556.1.4.319"
	oidSd     = "1.2.840.113556.1.4.801"
)

// cerca chiama f per ogni oggetto trovato, una pagina alla volta.
func (c *clienteLDAP) cerca(ctx context.Context, base string, ampiezza int, filtro []byte, voci []string, f func(dn string, v vociLDAP) error) error {
	var lv [][]byte
	sd := false
	for _, v := range voci {
		lv = append(lv, berTesto(v))
		sd = sd || v == "nTSecurityDescriptor"
	}
	if filtro == nil {
		filtro = fHa("objectClass")
	}
	var segno []byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var k [][]byte
		if ampiezza != basta0 {
			k = append(k, controllo1(oidPagine, ber(0x30, berInt(2, 500), ber(4, segno))))
		}
		if sd { // proprietario, gruppo e permessi; il registro dei controlli lo vede solo un amministratore
			k = append(k, controllo1(oidSd, ber(0x30, berInt(2, 7))))
		}
		if err := c.manda(ber(0x63, berTesto(base), berInt(10, ampiezza), berInt(10, 0), berInt(2, 0), berInt(2, 60), ber(1, []byte{0}), filtro, ber(0x30, lv...)), k...); err != nil {
			return err
		}
		segno = nil
		for fine := false; !fine; {
			op, ctl, err := c.risposta()
			if err != nil {
				return err
			}
			switch op.tag {
			case 0x64:
				dn, v, err := leggiOggettoLDAP(op.corpo)
				if err == nil {
					err = f(dn, v)
				}
				if err != nil {
					return err
				}
			case 0x65:
				if _, err := esitoLDAP(op); err != nil {
					return err
				}
				l, _ := pezzi(ctl)
				for _, x := range l {
					p, _ := pezzi(x.corpo)
					if len(p) > 1 && string(p[0].corpo) == oidPagine {
						if _, corpo, _, err := leggiBer(p[len(p)-1].corpo); err == nil {
							if q, _ := pezzi(corpo); len(q) > 1 {
								segno = q[1].corpo
							}
						}
					}
				}
				fine = true
			}
		}
		if len(segno) == 0 {
			break
		}
	}
	return nil
}

func leggiOggettoLDAP(b []byte) (string, vociLDAP, error) {
	l, err := pezzi(b)
	if err != nil || len(l) < 2 {
		return "", nil, errBer
	}
	v := vociLDAP{}
	voci, err := pezzi(l[1].corpo)
	if err != nil {
		return "", nil, err
	}
	for _, x := range voci {
		p, err := pezzi(x.corpo)
		if err != nil || len(p) < 2 {
			return "", nil, errBer
		}
		val, err := pezzi(p[1].corpo)
		if err != nil {
			return "", nil, err
		}
		k := strings.ToLower(string(p[0].corpo))
		for _, y := range val {
			v[k] = append(v[k], y.corpo)
		}
		if len(val) == 0 {
			v[k] = nil
		}
	}
	return string(l[0].corpo), v, nil
}

var rePezzo = regexp.MustCompile(`^(.+);range=(\d+)-(\d+|\*)$`)

// interi completa gli elenchi lunghi, che il controller manda a pezzi («member;range=0-1499»). Da chiamare fuori da una ricerca.
func (c *clienteLDAP) interi(ctx context.Context, dn string, v vociLDAP) error {
	for k := range v {
		m := rePezzo.FindStringSubmatch(k)
		if m == nil {
			continue
		}
		tutti := v[k]
		delete(v, k)
		for fine := m[3]; fine != "*"; {
			n := 0
			fmt.Sscan(fine, &n)
			fine = "*"
			err := c.cerca(ctx, dn, basta0, nil, []string{fmt.Sprintf("%s;range=%d-*", m[1], n+1)}, func(_ string, w vociLDAP) error {
				for j, x := range w {
					if q := rePezzo.FindStringSubmatch(j); q != nil {
						tutti = append(tutti, x...)
						if len(x) > 0 {
							fine = q[3]
						}
					}
				}
				return nil
			})
			if err != nil {
				return err
			}
		}
		v[m[1]] = tutti
	}
	return nil
}

// uno legge un solo oggetto.
func (c *clienteLDAP) uno(ctx context.Context, dn string, voci ...string) (vociLDAP, error) {
	out := vociLDAP{}
	err := c.cerca(ctx, dn, basta0, nil, voci, func(_ string, v vociLDAP) error { out = v; return nil })
	return out, err
}

// ---- NTLMv2 ----

func utf16le(t string) (b []byte) {
	for _, x := range utf16.Encode([]rune(t)) {
		b = append(b, byte(x), byte(x>>8))
	}
	return
}

// md4 serve solo a ricavare la chiave dalla password come fa Windows: la libreria standard non ce l'ha più.
func md4(m []byte) []byte {
	n := len(m)
	m = append(append([]byte{}, m...), 0x80)
	for len(m)%64 != 56 {
		m = append(m, 0)
	}
	m = binary.LittleEndian.AppendUint64(m, uint64(n)*8)
	h := [4]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476}
	for ; len(m) > 0; m = m[64:] {
		var x [16]uint32
		for i := range x {
			x[i] = binary.LittleEndian.Uint32(m[i*4:])
		}
		a, b, c, d := h[0], h[1], h[2], h[3]
		for i := range 48 {
			var f uint32
			var k, r int
			switch i / 16 {
			case 0:
				f, k, r = b&c|^b&d, i, [4]int{3, 7, 11, 19}[i%4]
			case 1:
				f, k, r = (b&c|b&d|c&d)+0x5a827999, i%4*4+i%16/4, [4]int{3, 5, 9, 13}[i%4]
			default:
				f, k, r = (b^c^d)+0x6ed9eba1, [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}[i%16], [4]int{3, 9, 11, 15}[i%4]
			}
			a, b, c, d = d, bits.RotateLeft32(a+f+x[k], r), b, c
		}
		h[0], h[1], h[2], h[3] = h[0]+a, h[1]+b, h[2]+c, h[3]+d
	}
	var out []byte
	for _, x := range h {
		out = binary.LittleEndian.AppendUint32(out, x)
	}
	return out
}

func hmacMd5(k []byte, parti ...[]byte) []byte {
	h := hmac.New(md5.New, k)
	for _, p := range parti {
		h.Write(p)
	}
	return h.Sum(nil)
}

const (
	ntlmSegni = 0xE2888235 // unicode, firma, cifratura, 128 bit, scambio di chiave
	ntlmFirma = "NTLMSSP\x00"
)

func ntlmUno() []byte {
	b := append([]byte(ntlmFirma), 1, 0, 0, 0)
	b = binary.LittleEndian.AppendUint32(b, ntlmSegni)
	return append(b, append(make([]byte, 16), 10, 0, 0, 0, 0, 0, 0, 15)...)
}

func ntlmTre(uno, due []byte, utente, parola string) ([]byte, *sigilloNTLM, error) {
	if len(due) < 48 || binary.LittleEndian.Uint32(due[8:]) != 2 {
		return nil, nil, errors.New("the controller does not accept NTLM: this version of Sonar needs a certificate on it")
	}
	segni := binary.LittleEndian.Uint32(due[20:]) & ntlmSegni
	if segni&0x40080030 != 0x40080030 {
		return nil, nil, errors.New("the controller does not offer an encrypted sign-in")
	}
	sfida := due[24:32]
	n, o := int(binary.LittleEndian.Uint16(due[40:])), int(binary.LittleEndian.Uint32(due[44:]))
	if o < 0 || o+n > len(due) {
		return nil, nil, errBer
	}
	info, ora, dominio := []byte{}, []byte(nil), ""
	for b := due[o : o+n]; len(b) >= 4; {
		k, l := binary.LittleEndian.Uint16(b), int(binary.LittleEndian.Uint16(b[2:]))
		if k == 0 || len(b) < 4+l {
			break
		}
		switch k {
		case 2:
			var u []uint16
			for i := 0; i+1 < l; i += 2 {
				u = append(u, binary.LittleEndian.Uint16(b[4+i:]))
			}
			dominio = string(utf16.Decode(u))
		case 7:
			ora = b[4 : 4+l]
		}
		if k != 6 {
			info = append(info, b[:4+l]...)
		}
		b = b[4+l:]
	}
	if d, u, si := strings.Cut(utente, "\\"); si {
		dominio, utente = d, u
	} else if strings.Contains(utente, "@") {
		dominio = ""
	}
	conMic := len(ora) == 8
	if conMic {
		info = append(info, 6, 0, 4, 0, 2, 0, 0, 0)
	} else {
		ora = binary.LittleEndian.AppendUint64(nil, uint64(time.Now().UnixNano()/100)+116444736000000000)
	}
	info = append(info, 0, 0, 0, 0)
	caso := make([]byte, 24)
	rand.Read(caso)
	mio, esportata := caso[:8], caso[8:]
	chiave := hmacMd5(md4(utf16le(parola)), utf16le(strings.ToUpper(utente)+dominio))
	temp := append([]byte{1, 1, 0, 0, 0, 0, 0, 0}, ora...)
	temp = append(append(append(append(temp, mio...), 0, 0, 0, 0), info...), 0, 0, 0, 0)
	prova := hmacMd5(chiave, sfida, temp)
	nt := append(prova, temp...)
	lm := make([]byte, 24)
	if !conMic {
		lm = append(hmacMd5(chiave, sfida, mio), mio...)
	}
	cifra := make([]byte, 16)
	r, _ := rc4.NewCipher(hmacMd5(chiave, nt[:16]))
	r.XORKeyStream(cifra, esportata)

	testa := append([]byte(ntlmFirma), 3, 0, 0, 0)
	var corpo []byte
	for _, x := range [][]byte{lm, nt, utf16le(dominio), utf16le(utente), utf16le("SONAR"), cifra} {
		testa = binary.LittleEndian.AppendUint16(testa, uint16(len(x)))
		testa = binary.LittleEndian.AppendUint16(testa, uint16(len(x)))
		testa = binary.LittleEndian.AppendUint32(testa, uint32(88+len(corpo)))
		corpo = append(corpo, x...)
	}
	testa = binary.LittleEndian.AppendUint32(testa, segni)
	testa = append(testa, 10, 0, 0, 0, 0, 0, 0, 15)
	tre := append(append(testa, make([]byte, 16)...), corpo...)
	if conMic {
		copy(tre[72:88], hmacMd5(esportata, uno, due, tre))
	}
	return tre, nuovoSigillo(esportata), nil
}

// sigilloNTLM cifra e firma ogni messaggio nei due versi.
type sigilloNTLM struct {
	firmaVa, firmaViene []byte
	cVa, cViene         []byte
	va, viene           *rc4.Cipher
	nVa, nViene         uint32
}

func nuovoSigillo(chiave []byte) *sigilloNTLM {
	k := func(t string) []byte {
		h := md5.Sum(append(append([]byte{}, chiave...), "session key to "+t+" key magic constant\x00"...))
		return h[:]
	}
	s := &sigilloNTLM{firmaVa: k("client-to-server signing"), firmaViene: k("server-to-client signing"), cVa: k("client-to-server sealing"), cViene: k("server-to-client sealing")}
	s.riparti()
	return s
}

func (s *sigilloNTLM) riparti() {
	s.va, _ = rc4.NewCipher(s.cVa)
	s.viene, _ = rc4.NewCipher(s.cViene)
}

func firmaNTLM(chiave []byte, c *rc4.Cipher, n uint32, m []byte) []byte {
	num := binary.LittleEndian.AppendUint32(nil, n)
	f := hmacMd5(chiave, num, m)[:8]
	c.XORKeyStream(f, f)
	return append(append([]byte{1, 0, 0, 0}, f...), num...)
}

func (s *sigilloNTLM) chiudi(m []byte) []byte {
	x := make([]byte, len(m))
	s.va.XORKeyStream(x, m)
	f := firmaNTLM(s.firmaVa, s.va, s.nVa, m)
	s.nVa++
	return append(f, x...)
}

func (s *sigilloNTLM) apri(b []byte) ([]byte, error) {
	m := make([]byte, len(b)-16)
	s.viene.XORKeyStream(m, b[16:])
	f := firmaNTLM(s.firmaViene, s.viene, s.nViene, m)
	s.nViene++
	if !hmac.Equal(f, b[:16]) {
		return nil, errors.New("a message from the controller was altered on the way")
	}
	return m, nil
}
