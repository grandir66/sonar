package main

// SNMP v2c, sola lettura, con la sola libreria standard: quel poco di BER che serve per un GETBULK.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const vociMax = 60000

var (
	errMuto  = errors.New("no reply")
	errForma = errors.New("unreadable SNMP reply")
)

// voce: un valore letto. idx è ciò che segue la colonna chiesta.
type voce struct {
	idx  string
	tipo byte
	b    []byte
}

func (v voce) numero() uint64 {
	var n uint64
	for _, x := range v.b[:min(len(v.b), 9)] {
		n = n<<8 | uint64(x)
	}
	return n
}

func (v voce) testo() string { return pulisci([]byte(strings.TrimRight(string(v.b), "\x00"))) }

// mac: sei byte veri, altrimenti niente.
func (v voce) mac() string {
	if len(v.b) != 6 || string(v.b) == "\x00\x00\x00\x00\x00\x00" || v.b[0]&1 != 0 {
		return ""
	}
	return testoMac(v.b)
}

func ber(tipo byte, pezzi ...[]byte) []byte {
	n := 0
	for _, p := range pezzi {
		n += len(p)
	}
	out := []byte{tipo}
	switch {
	case n < 128:
		out = append(out, byte(n))
	case n < 256:
		out = append(out, 0x81, byte(n))
	default:
		out = append(out, 0x82, byte(n>>8), byte(n))
	}
	for _, p := range pezzi {
		out = append(out, p...)
	}
	return out
}

// berNumero: coi soli byte che servono. I MikroTik scartano in silenzio un numero scritto con zeri in più davanti.
func berNumero(n uint32) []byte {
	b := binary.BigEndian.AppendUint32([]byte{0}, n)
	for len(b) > 1 && b[0] == 0 && b[1] < 128 {
		b = b[1:]
	}
	return ber(2, b)
}

func berOID(oid string) []byte {
	var n []uint64
	for _, x := range strings.Split(oid, ".") {
		q, _ := strconv.ParseUint(x, 10, 32)
		n = append(n, q)
	}
	b := []byte{}
	metti := func(x uint64) {
		p := []byte{byte(x & 127)}
		for x >>= 7; x > 0; x >>= 7 {
			p = append([]byte{byte(x&127) | 128}, p...)
		}
		b = append(b, p...)
	}
	metti(n[0]*40 + n[1])
	for _, x := range n[2:] {
		metti(x)
	}
	return ber(6, b)
}

// lettoreBER scorre i byte: chi va oltre la fine va in panico, e la risposta si butta.
type lettoreBER []byte

func (l *lettoreBER) prossimo() (byte, []byte) {
	d := *l
	t, n, o := d[0], int(d[1]), 2
	if n&128 != 0 {
		q := n & 127
		if q > 3 {
			panic(errForma)
		}
		n = 0
		for range q {
			n = n<<8 | int(d[o])
			o++
		}
	}
	v := d[o : o+n : o+n]
	*l = d[o+n:]
	return t, v
}

func testoOID(b []byte) string {
	var s strings.Builder
	var n uint64
	primo := true
	for _, x := range b {
		n = n<<7 | uint64(x&127)
		if x&128 != 0 {
			continue
		}
		if primo {
			a := min(n/40, 2)
			fmt.Fprintf(&s, "%d.%d", a, n-a*40)
			primo = false
		} else {
			s.WriteByte('.')
			s.WriteString(strconv.FormatUint(n, 10))
		}
		n = 0
	}
	return s.String()
}

type risposta struct {
	stato int
	voci  []voce // qui idx è l'OID intero
}

func leggiRisposta(b []byte, id uint32) (r *risposta, err error) {
	defer func() {
		if recover() != nil {
			r, err = nil, errForma
		}
	}()
	l := lettoreBER(b)
	_, c := l.prossimo()
	m := lettoreBER(c)
	m.prossimo() // versione
	m.prossimo() // comunità
	t, p := m.prossimo()
	q := lettoreBER(p)
	_, x := q.prossimo()
	if t != 0xa2 || uint32(voce{b: x}.numero()) != id {
		return nil, errForma
	}
	_, st := q.prossimo()
	q.prossimo()
	_, vv := q.prossimo()
	r = &risposta{stato: int(voce{b: st}.numero())}
	for w := lettoreBER(vv); len(w) > 0; {
		_, u := w.prossimo()
		z := lettoreBER(u)
		_, o := z.prossimo()
		ty, v := z.prossimo()
		r.voci = append(r.voci, voce{testoOID(o), ty, append([]byte{}, v...)})
	}
	return r, nil
}

// secchi: dove arrivano le risposte. Uno per domanda sarebbero 64 kB ogni volta, e per uno switch le domande sono migliaia.
var secchi = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// pulisciCom toglie gli spazi copiati per sbaglio attorno a una community. Nella versione 3 no: l'ultimo pezzo è una password, e può finire con uno spazio.
func pulisciCom(com string) string {
	if strings.HasPrefix(com, segnoV3) {
		return com
	}
	return strings.TrimSpace(com)
}

type snmp struct {
	c      net.Conn
	com    string
	attesa time.Duration
	quante uint32 // valori per volta: si abbassa se l'apparato non ci sta
	v1     bool   // l'apparato risponde alla community solo in versione 1: niente domande a blocchi
	v3     *usm   // versione 3: utente, firma e cifratura al posto della community
}

func randID() uint32 { return rand.Uint32() >> 1 }

// come: con quale versione si è letto, da dire accanto allo switch.
func (s *snmp) come() string {
	switch {
	case s.v3 != nil:
		return s.v3.dico()
	case s.v1:
		return "v1"
	}
	return "v2c"
}

func (s *snmp) chiedi(ctx context.Context, oid string, bulk bool) (*risposta, error) {
	if s.v3 != nil {
		return s.chiedi3(ctx, oid, bulk)
	}
	tipo, a, b := byte(0xa0), uint32(0), uint32(0)
	ver := 1
	if s.v1 {
		ver = 0
		if bulk {
			tipo = 0xa1 // la versione 1 non ha le domande a blocchi: un valore per volta
		}
	} else if bulk {
		tipo, b = 0xa5, s.quante
	}
	buf := *secchi.Get().(*[]byte)
	defer secchi.Put(&buf)
	for range 3 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		id := rand.Uint32() >> 1
		m := ber(0x30, berNumero(uint32(ver)), ber(4, []byte(s.com)), ber(tipo, berNumero(id), berNumero(a), berNumero(b), ber(0x30, ber(0x30, berOID(oid), ber(5)))))
		if _, err := s.c.Write(m); err != nil {
			return nil, errMuto
		}
		fine := time.Now().Add(s.attesa)
		s.c.SetReadDeadline(fine)
		for time.Now().Before(fine) {
			n, err := s.c.Read(buf)
			if err != nil {
				break
			}
			if r, err := leggiRisposta(buf[:n:n], id); err == nil { // le altre sono risposte in ritardo a domande vecchie
				return r, nil
			}
		}
		if bulk && s.quante > 10 {
			s.quante = 10 // può essere una risposta spezzata che si perde per strada
		}
	}
	return nil, errMuto
}

// uno legge un valore solo.
func (s *snmp) uno(ctx context.Context, oid string) (voce, error) {
	r, err := s.chiedi(ctx, oid, false)
	if err != nil {
		return voce{}, err
	}
	if r.stato != 0 || len(r.voci) == 0 || r.voci[0].tipo >= 0x80 || r.voci[0].tipo == 5 {
		return voce{}, nil
	}
	return r.voci[0], nil
}

// colonna legge una colonna intera. Vuota non è un errore: l'apparato non ha quella tabella.
func (s *snmp) colonna(ctx context.Context, base string) ([]voce, error) {
	var out []voce
	qui, visti := base, map[string]bool{}
	for len(out) < vociMax {
		r, err := s.chiedi(ctx, qui, true)
		if err != nil {
			return out, err
		}
		if r.stato == 1 && s.quante > 5 { // «troppo grande»
			s.quante = 5
			continue
		}
		if r.stato != 0 || len(r.voci) == 0 {
			return out, nil
		}
		for _, v := range r.voci {
			i, ok := strings.CutPrefix(v.idx, base+".")
			if !ok || v.tipo >= 0x80 || visti[v.idx] { // fuori dalla colonna, finita, o apparato che gira in tondo
				return out, nil
			}
			visti[v.idx], qui = true, v.idx
			v.idx = i
			out = append(out, v)
		}
	}
	return out, nil
}
