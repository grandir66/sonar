package main

// SNMP versione 3 (utente, firma, cifratura), sola lettura, con la sola libreria standard.
// Le regole sono quelle pubbliche: RFC 3414 (firma MD5 e SHA-1, cifratura DES), RFC 3826 (AES-128), RFC 7860 (SHA-256 e SHA-512).
// Utente e password arrivano dalla finestra dentro il campo della community, con un segno davanti: così passano per le
// stesse strade, restano solo in memoria e non si salvano mai, come la community.

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
	"strings"
	"time"
)

const segnoV3 = "\x01v3\x01"

// errV3: lo switch ha risposto, e ha detto perché non legge. Per chi conta i rifiuti vale come un rifiuto.
type errV3 struct{ s string }

func (e errV3) Error() string        { return e.s }
func (e errV3) Is(target error) bool { return target == errRifiuta }

var (
	errUtente3  = errV3{"SNMP v3: user not known to this device"}
	errFirma3   = errV3{"SNMP v3: wrong password, or wrong signing method (try SHA-256 on a recent device, MD5 on an old one)"}
	errLivello3 = errV3{"SNMP v3: this device does not accept this security level for this user"}
	errCifra3   = errV3{"SNMP v3: wrong encryption password, or wrong encryption method"}
	errVista3   = errV3{"SNMP v3: it answers, but this user may not read the port tables (ask for a wider view)"}
	errDati3    = errV3{"SNMP v3: user name or password missing"}
)

var firme = map[string]struct {
	h    func() hash.Hash
	n    int // byte della firma nel messaggio
	nome string
}{
	"md5":    {md5.New, 12, "MD5"},
	"sha1":   {sha1.New, 12, "SHA-1"},
	"sha256": {sha256.New, 24, "SHA-256"},
	"sha512": {sha512.New, 48, "SHA-512"},
}

type usm struct {
	utente   string
	liv      int // 0 senza password, 1 firma, 2 firma e cifratura
	am, pm   string
	pa, pp   string // password: servono finché non si conosce il motore dell'apparato
	ka, kp   []byte
	motore   []byte
	boots    uint32
	tempo    uint32
	quando   time.Time
	sale     uint64
	contesto string // Cisco: la tabella di una VLAN si chiede col contesto «vlan-N»
}

// credV3 riconosce le credenziali della versione 3 dentro il campo della community.
func credV3(com string) (*usm, bool, error) {
	r, ok := strings.CutPrefix(com, segnoV3)
	if !ok {
		return nil, false, nil
	}
	p := strings.Split(r, "\x01")
	if len(p) != 6 || p[0] == "" {
		return nil, true, errDati3
	}
	u := &usm{utente: p[0], am: p[2], pa: p[3], pm: p[4], pp: p[5]}
	switch p[1] {
	case "firma":
		u.liv = 1
	case "cifra":
		u.liv = 2
	}
	if u.liv >= 1 {
		if _, c := firme[u.am]; !c || u.pa == "" {
			return nil, true, errDati3
		}
	}
	if u.liv == 2 && (u.pp == "" || u.pm != "des" && u.pm != "aes") {
		return nil, true, errDati3
	}
	return u, true, nil
}

func (u *usm) dico() string {
	switch u.liv {
	case 1:
		return "v3 (" + firme[u.am].nome + ", not encrypted)"
	case 2:
		return "v3 (" + firme[u.am].nome + ", " + map[string]string{"des": "DES", "aes": "AES-128"}[u.pm] + ")"
	}
	return "v3 (no password)"
}

// chiaveV3: dalla password alla chiave che vale per quell'apparato solo (RFC 3414, A.2).
func chiaveV3(h func() hash.Hash, password string, motore []byte) []byte {
	p, hh, buf := []byte(password), h(), make([]byte, 64)
	for i := 0; i < 1048576; i += 64 {
		for j := range buf {
			buf[j] = p[(i+j)%len(p)]
		}
		hh.Write(buf)
	}
	ku, h2 := hh.Sum(nil), h()
	h2.Write(ku)
	h2.Write(motore)
	h2.Write(ku)
	return h2.Sum(nil)
}

// conosce: l'apparato ha detto chi è (motore, avvii, orologio): le chiavi si calcolano adesso.
func (u *usm) conosce(motore []byte, boots, tempo uint32) {
	nuovo := !bytes.Equal(u.motore, motore)
	u.motore, u.boots, u.tempo, u.quando = bytes.Clone(motore), boots, tempo, time.Now()
	if !nuovo || u.liv == 0 {
		return
	}
	u.ka = chiaveV3(firme[u.am].h, u.pa, u.motore)
	if u.liv == 2 {
		u.kp = chiaveV3(firme[u.am].h, u.pp, u.motore)
		var b [8]byte
		rand.Read(b[:])
		u.sale = binary.BigEndian.Uint64(b[:])
	}
}

func cfb(k, iv, dati []byte, cifra bool) []byte {
	bl, _ := aes.NewCipher(k)
	out, prima, s := make([]byte, len(dati)), bytes.Clone(iv), make([]byte, 16)
	for i := 0; i < len(dati); i += 16 {
		bl.Encrypt(s, prima)
		n := min(16, len(dati)-i)
		for j := range n {
			out[i+j] = dati[i+j] ^ s[j]
		}
		if cifra {
			copy(prima, out[i:i+n])
		} else {
			copy(prima, dati[i:i+n])
		}
	}
	return out
}

func (u *usm) cifra(dati []byte, boots, tempo uint32) (out, sale []byte) {
	u.sale++
	if u.pm == "aes" {
		sale = binary.BigEndian.AppendUint64(nil, u.sale)
		iv := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, boots), tempo)
		return cfb(u.kp[:16], append(iv, sale...), dati, true), sale
	}
	sale = binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, boots), uint32(u.sale))
	iv := make([]byte, 8)
	for i := range iv {
		iv[i] = u.kp[8+i] ^ sale[i]
	}
	dati = append(bytes.Clone(dati), make([]byte, (8-len(dati)%8)%8)...)
	bl, _ := des.NewCipher(u.kp[:8])
	out = make([]byte, len(dati))
	cipher.NewCBCEncrypter(bl, iv).CryptBlocks(out, dati)
	return out, sale
}

func (u *usm) decifra(dati, sale []byte, boots, tempo uint32) []byte {
	if len(sale) != 8 {
		panic(errForma)
	}
	if u.pm == "aes" {
		iv := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, boots), tempo)
		return cfb(u.kp[:16], append(iv, sale...), dati, false)
	}
	if len(dati) == 0 || len(dati)%8 != 0 {
		panic(errForma)
	}
	iv := make([]byte, 8)
	for i := range iv {
		iv[i] = u.kp[8+i] ^ sale[i]
	}
	bl, _ := des.NewCipher(u.kp[:8])
	out := make([]byte, len(dati))
	cipher.NewCBCDecrypter(bl, iv).CryptBlocks(out, dati)
	return out
}

// messaggio mette la domanda nella busta della versione 3: firmata e cifrata secondo il livello.
func (u *usm) messaggio(id uint32, pdu []byte) []byte {
	boots, tempo := u.boots, u.tempo
	if !u.quando.IsZero() {
		tempo += uint32(time.Since(u.quando).Seconds())
	}
	dati, flags := ber(0x30, ber(4, u.motore), ber(4, []byte(u.contesto)), pdu), byte(4)
	var sale, firma []byte
	if u.liv >= 1 && len(u.motore) > 0 {
		flags |= 1
		firma = make([]byte, firme[u.am].n)
		rand.Read(firma) // segnaposto: lo si ritrova nel messaggio finito, lo si azzera e ci si scrive la firma
		if u.liv == 2 {
			flags |= 2
			var c []byte
			c, sale = u.cifra(dati, boots, tempo)
			dati = ber(4, c)
		}
	}
	sic := ber(0x30, ber(4, u.motore), berNumero(boots), berNumero(tempo), ber(4, []byte(u.utente)), ber(4, firma), ber(4, sale))
	m := ber(0x30, berNumero(3), ber(0x30, berNumero(id), berNumero(65507), ber(4, []byte{flags}), berNumero(3)), ber(4, sic), dati)
	if firma != nil {
		i := bytes.Index(m, firma)
		clear(m[i : i+len(firma)])
		h := hmac.New(firme[u.am].h, u.ka)
		h.Write(m)
		copy(m[i:], h.Sum(nil)[:len(firma)])
	}
	return m
}

const oStatUSM = "1.3.6.1.6.3.15.1.1."

// leggi apre una risposta della versione 3. rapporto è l'ultimo numero del contatore con cui l'apparato dice perché rifiuta.
func (u *usm) leggi(b []byte, id uint32) (r *risposta, rapporto string, err error) {
	defer func() {
		if recover() != nil {
			r, rapporto, err = nil, "", errForma
		}
	}()
	l := lettoreBER(b)
	_, c := l.prossimo()
	q := lettoreBER(c)
	if _, v := q.prossimo(); (voce{b: v}).numero() != 3 {
		return nil, "", errForma
	}
	_, t := q.prossimo()
	tt := lettoreBER(t)
	_, mid := tt.prossimo()
	tt.prossimo()
	_, fl := tt.prossimo()
	if uint32(voce{b: mid}.numero()) != id {
		return nil, "", errForma
	}
	_, sp := q.prossimo()
	s := lettoreBER(sp)
	_, ss := s.prossimo()
	w := lettoreBER(ss)
	_, motore := w.prossimo()
	_, bo := w.prossimo()
	_, te := w.prossimo()
	w.prossimo()
	_, firma := w.prossimo()
	_, sale := w.prossimo()
	boots, tempo := uint32(voce{b: bo}.numero()), uint32(voce{b: te}.numero())
	ty, d := q.prossimo()
	if fl[0]&1 != 0 { // firmata: la firma deve tornare, altrimenti non viene dall'apparato
		if u.ka == nil || len(firma) != firme[u.am].n {
			return nil, "", errForma
		}
		i, copia := bytes.Index(b, firma), bytes.Clone(b)
		clear(copia[i : i+len(firma)])
		h := hmac.New(firme[u.am].h, u.ka)
		h.Write(copia)
		if !hmac.Equal(h.Sum(nil)[:len(firma)], firma) {
			return nil, "", errForma
		}
	}
	firmata, cifrata := fl[0]&1 != 0, ty == 4
	if ty == 4 {
		if u.kp == nil {
			return nil, "", errForma
		}
		z := lettoreBER(u.decifra(d, sale, boots, tempo))
		_, d = z.prossimo()
	}
	z := lettoreBER(d)
	z.prossimo()
	z.prossimo()
	tp, p := z.prossimo()
	k := lettoreBER(p)
	k.prossimo()
	_, st := k.prossimo()
	k.prossimo()
	_, vv := k.prossimo()
	if tp != 0xa8 && (u.liv >= 1 && !firmata || u.liv == 2 && !cifrata) { // solo un rapporto può arrivare meno protetto della domanda
		return nil, "", errForma
	}
	r = &risposta{stato: int(voce{b: st}.numero())}
	for y := lettoreBER(vv); len(y) > 0; {
		_, e := y.prossimo()
		x := lettoreBER(e)
		_, o := x.prossimo()
		tv, v := x.prossimo()
		r.voci = append(r.voci, voce{testoOID(o), tv, append([]byte{}, v...)})
	}
	if tp == 0xa8 { // rapporto: l'apparato dice chi è, o perché non risponde
		if len(motore) > 0 {
			u.conosce(motore, boots, tempo)
		}
		if len(r.voci) > 0 {
			if x, ok := strings.CutPrefix(r.voci[0].idx, oStatUSM); ok {
				rapporto = strings.TrimSuffix(x, ".0")
			}
		}
		if rapporto == "" {
			rapporto = "?"
		}
		return nil, rapporto, nil
	}
	if tp != 0xa2 {
		return nil, "", errForma
	}
	return r, "", nil
}

func (s *snmp) chiedi3(ctx context.Context, oid string, bulk bool) (*risposta, error) {
	tipo, b := byte(0xa0), uint32(0)
	if bulk {
		tipo, b = 0xa5, s.quante
	}
	buf := *secchi.Get().(*[]byte)
	defer secchi.Put(&buf)
	for range 4 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		id := randID()
		pdu := ber(tipo, berNumero(id), berNumero(0), berNumero(b), ber(0x30, ber(0x30, berOID(oid), ber(5))))
		if _, err := s.c.Write(s.v3.messaggio(id, pdu)); err != nil {
			return nil, errMuto
		}
		fine := time.Now().Add(s.attesa)
		s.c.SetReadDeadline(fine)
		riprova := false
		for !riprova && time.Now().Before(fine) {
			n, err := s.c.Read(buf)
			if err != nil {
				break
			}
			r, rapporto, err := s.v3.leggi(buf[:n:n], id)
			if err != nil {
				continue
			}
			switch rapporto {
			case "":
				return r, nil
			case "1":
				return nil, errLivello3
			case "3":
				return nil, errUtente3
			case "5":
				return nil, errFirma3
			case "6":
				return nil, errCifra3
			case "?": // rifiuto che non riguarda l'utente (per esempio un contesto che l'apparato non ha): inutile insistere
				return nil, errMuto
			default: // orologio o motore non allineati: leggi li ha già presi dal rapporto, si rifà la domanda
				riprova = true
			}
		}
		if !riprova && bulk && s.quante > 10 {
			s.quante = 10
		}
	}
	return nil, errMuto
}
