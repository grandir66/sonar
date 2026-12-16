package main

// Ciò che gli switch dicono dei loro vicini vale anche per gli apparati già in mappa: nome, modello, e se sono switch anche loro.
// Tutto si ricava mentre si disegna: un ascolto già salvato ne beneficia senza rileggere niente.

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Molti switch (gli UniFi, per esempio) non compilano il campo «sono un ponte»: lo dice il modello, o il nome che gli è stato dato.
var (
	reModelloSwitch = regexp.MustCompile(`(?i)\bswitch\b|routeros|mikrotik|\bUSW|\bUSM\d|\bUCG|-ui-|UBNT-US|\bUS-\d|\bUSG\b|\bUXG|\bUDM|\b(CRS|CSS|CCR)\d|\bS[GF]\d{3}|\bSRW\d|catalyst|\bnexus\b|procurve|comware|edgerouter|edgeswitch|powerconnect|\bjunos\b|\bexos\b|fortigate|fortiswitch|\bXGS\d|\bGS\d{3}`)
	reNomeSwitch    = regexp.MustCompile(`(?i)^sw(itch)?[-_ ]|\b(UDM|UCG|UXG|USW)\b`)
	reComputer      = regexp.MustCompile(`(?i)debian|ubuntu|proxmox|esxi|windows|-pve\b`)
)

func (v vicinoSwitch) eSwitch() bool {
	if reNomeSwitch.MatchString(v.Nome) || reModelloSwitch.MatchString(v.Modello) {
		return true
	}
	return v.Ponte && !reComputer.MatchString(v.Modello)
}

// macDetti: l'indirizzo dell'apparato e, se la porta è annunciata col suo indirizzo, anche quello.
func (v vicinoSwitch) macDetti() (l []string) {
	for _, t := range []string{v.Mac, v.LoroP} {
		if m, err := net.ParseMAC(t); err == nil && len(m) == 6 && !slices.Contains(l, strings.ToLower(t)) {
			l = append(l, strings.ToLower(t))
		}
	}
	return
}

func (v vicinoSwitch) ipUtile() string {
	if a, err := netip.ParseAddr(v.IP); err != nil || !a.Is4() || a.IsLoopback() || !interno(v.IP) {
		return ""
	}
	return v.IP
}

// stessoDi: due letture dello stesso apparato. Le porte virtuali vanno e vengono, quindi basta un indirizzo fisico in comune, col nome uguale.
func (x *switchLetto) stessoDi(y *switchLetto) bool {
	if !strings.EqualFold(x.Nome, y.Nome) {
		return false
	}
	if x.Mac != "" && x.Mac == y.Mac {
		return true
	}
	for _, p := range x.Porte {
		if p.Mac != "" && slices.ContainsFunc(y.Porte, func(q portaSwitch) bool { return q.Mac == p.Mac }) {
			return true
		}
	}
	return false
}

// senzaDoppi tiene una volta sola chi è stato letto da più indirizzi o in più volte: vale la lettura più recente.
func senzaDoppi(l []*switchLetto) (out []*switchLetto) {
	l = slices.Clone(l)
	slices.SortStableFunc(l, func(a, b *switchLetto) int {
		if a.Ora != b.Ora {
			return int(b.Ora - a.Ora)
		}
		return strings.Compare(a.IP, b.IP)
	})
	for _, x := range l {
		i := slices.IndexFunc(out, x.stessoDi)
		if i < 0 {
			c := *x
			c.Altri = slices.Clone(x.Altri)
			c.Porte = conFasci(&c)
			out = append(out, &c)
			continue
		}
		y := out[i]
		for _, ip := range append([]string{x.IP}, x.Altri...) {
			if ip != y.IP && !slices.Contains(y.Altri, ip) {
				y.Altri = append(y.Altri, ip)
			}
		}
	}
	return
}

// conFasci: un fascio (bond) che lo switch non dichiara, come fa MikroTik. Il fascio prende l'indirizzo fisico di una delle sue porte: la porta
// che ha un vicino ma nessun apparato, e lo stesso indirizzo di un'altra che gli apparati li ha, ne fa parte. E con lei quelle verso lo stesso vicino.
func conFasci(x *switchLetto) []portaSwitch {
	out, visti, vicino := slices.Clone(x.Porte), map[int]bool{}, map[int]string{}
	for _, v := range x.Visti {
		visti[v.Porta] = true
	}
	for _, v := range x.Vicini {
		if v.Porta != 0 {
			vicino[v.Porta] = strings.ToLower(cmp.Or(v.Nome, v.Mac))
		}
	}
	for _, q := range x.Porte {
		if q.Fascio != 0 || q.Mac == "" || visti[q.I] || vicino[q.I] == "" {
			continue
		}
		n := slices.IndexFunc(x.Porte, func(p portaSwitch) bool { return p.I != q.I && p.Mac == q.Mac && visti[p.I] })
		if n < 0 {
			continue
		}
		for i := range out {
			if p := &out[i]; p.Fascio == 0 && !visti[p.I] && vicino[p.I] == vicino[q.I] {
				p.Fascio = x.Porte[n].I
			}
		}
	}
	return out
}

// ipDelMac: l'IP di un indirizzo fisico. Gli UniFi si annunciano con quello accanto (uno in più) a quello che ha l'IP: in quel caso è una deduzione.
func ipDelMac(ipDi map[string]string, m string) (ip string, accanto bool) {
	if ip := ipDi[m]; ip != "" || len(m) != 17 {
		return ip, false
	}
	n, err := strconv.ParseUint(strings.ReplaceAll(m, ":", ""), 16, 64)
	if err != nil {
		return "", false
	}
	for _, q := range []uint64{n - 1, n + 1} {
		h := fmt.Sprintf("%012x", q&0xffffffffffff)
		if ip := ipDi[h[:2]+":"+h[2:4]+":"+h[4:6]+":"+h[6:8]+":"+h[8:10]+":"+h[10:]]; ip != "" {
			return ip, true
		}
	}
	return "", false
}

// preparaSwitch: gli switch letti, senza doppioni, e chi è solo annunciato da loro; poi cosa si dice di ogni apparato.
func (a *analisi) preparaSwitch() {
	var l []*switchLetto
	for _, k := range a.S.Switch.tutte() {
		l = append(l, a.S.Switch.m[k])
	}
	a.letti = senzaDoppi(l)
	a.dettoMac, a.dettoIP = map[string]vicinoSwitch{}, map[string]vicinoSwitch{}
	nostri := map[string]bool{}
	for _, x := range a.letti {
		nostri["n"+strings.ToLower(x.Nome)], nostri[x.Mac], nostri[x.IP] = true, true, true
		for _, p := range x.Porte {
			nostri[p.Mac] = true
		}
		for _, r := range x.Reti {
			nostri[r.IP] = true
		}
	}
	delete(nostri, "")
	delete(nostri, "n")
	ipDi := map[string]string{}
	for _, k := range a.mm.chiavi {
		_, m := divisa(k)
		for _, ip := range a.mm.m[k].IP.chiavi {
			if interno(ip) && ipDi[m] == "" {
				ipDi[m] = ip
			}
		}
	}
	// gli annunci diretti (LLDP, CDP) prima: sanno di più
	for _, diretti := range []bool{true, false} {
		for _, x := range a.letti {
			lista := x.Annunciati
			if diretti {
				lista = x.Vicini
			}
			a.daVicini(lista, x.Ora, nostri, ipDi)
		}
		if diretti {
			a.daVicini(a.sentiti(), fine(a.S), nostri, ipDi)
		}
	}
	for _, v := range a.sentiti() {
		for _, x := range slices.Concat(a.letti, a.annunciati) {
			if v.qui != "" && (x.Mac != "" && x.Mac == v.Mac || x.IP != "" && x.IP == v.IP || x.Nome != "" && strings.EqualFold(x.Nome, v.Nome)) {
				x.qui = v.qui
			}
		}
	}
}

// sentiti: gli switch che si annunciano sul nostro stesso cavo. Valgono anche se non si è ancora letto nessuno.
func (a *analisi) sentiti() (l []vicinoSwitch) {
	conLLDP := slices.ContainsFunc(a.S.Vicini.tutte(), func(k string) bool { r := a.mm.m[k]; return r != nil && r.Proto.ha("LLDP") })
	for _, k := range a.S.Vicini.tutte() {
		x, r := a.S.Vicini.m[k], a.mm.m[k]
		_, m := divisa(k)
		v := vicinoSwitch{Nome: x.di("nome"), Modello: x.di("modello"), Mac: m, Da: "heard here"}
		if r != nil {
			v.Ponte = r.Info.ha("ponte")
			// LLDP non attraversa gli switch: chi lo manda è all'altro capo del nostro cavo. CDP attraversa quelli che non sono Cisco:
			// vale solo se nessuno parla LLDP
			if r.Proto.ha("LLDP") || !conLLDP && r.Proto.ha("CDP") {
				v.qui = cmp.Or(x.di("porta"), "?")
			}
			for _, ip := range ipDi(r) {
				if interno(ip) && v.IP == "" {
					v.IP = ip
				}
			}
		}
		l = append(l, v)
	}
	return
}

// daVicini: ogni vicino annunciato dice qualcosa di un apparato, e se è uno switch che nessuno ha letto entra nell'albero lo stesso.
func (a *analisi) daVicini(lista []vicinoSwitch, ora float64, nostri map[string]bool, ipDi map[string]string) {
	for _, v := range lista {
		for _, m := range v.macDetti() {
			if _, ok := a.dettoMac[m]; !ok {
				a.dettoMac[m] = v
			}
		}
		if ip := v.ipUtile(); ip != "" {
			if _, ok := a.dettoIP[ip]; !ok {
				a.dettoIP[ip] = v
			}
		}
		if !v.eSwitch() || nostri["n"+strings.ToLower(v.Nome)] || v.Mac != "" && nostri[v.Mac] || v.IP != "" && nostri[v.IP] {
			continue
		}
		if l := v.macDetti(); v.Mac == "" && len(l) > 0 {
			v.Mac = l[0]
		}
		ip := v.ipUtile()
		accanto := false
		if ip == "" {
			if ip, accanto = ipDelMac(ipDi, v.Mac); nostri[ip] && ip != "" {
				continue
			}
			if accanto {
				if _, ok := a.dettoIP[ip]; !ok {
					a.dettoIP[ip] = v
				}
			}
		}
		i := slices.IndexFunc(a.annunciati, func(y *switchLetto) bool {
			return v.Mac != "" && y.Mac == v.Mac || ip != "" && y.IP == ip || v.Nome != "" && strings.EqualFold(y.Nome, v.Nome) && (v.Mac == "" || y.Mac == "" || v.Mac[:14] == y.Mac[:14])
		})
		if i < 0 {
			a.annunciati = append(a.annunciati, &switchLetto{Annunciato: true, Ora: ora, Nome: v.Nome, Modello: v.Modello, Mac: v.Mac, IP: ip, ipVicino: accanto, Porte: []portaSwitch{}})
			continue
		}
		y := a.annunciati[i]
		if y.IP == "" {
			y.ipVicino = accanto
		} else if ip == y.IP && !accanto {
			y.ipVicino = false
		}
		for _, q := range []struct {
			a *string
			b string
		}{{&y.Mac, v.Mac}, {&y.IP, ip}, {&y.Modello, v.Modello}} {
			if *q.a == "" {
				*q.a = q.b
			}
		}
	}
}

// detto: ciò che un vicino ha annunciato di questo apparato.
func (a *analisi) detto(mac string, ip []string) (vicinoSwitch, bool) {
	if v, ok := a.dettoMac[mac]; ok {
		return v, true
	}
	for _, q := range ip {
		if v, ok := a.dettoIP[q]; ok {
			return v, true
		}
	}
	return vicinoSwitch{}, false
}

func fine(d *dati) float64 {
	if d.Fine == nil {
		return 0
	}
	return *d.Fine
}
