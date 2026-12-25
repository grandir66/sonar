package main

// L'hardware di un nodo Proxmox: uno script di sole letture eseguito con il client ssh del sistema.
// La password passa a ssh attraverso Sonar stesso (SSH_ASKPASS) e una porta locale usa e getta: mai sulla riga di comando, nell'ambiente o su disco.
// Agli altri nodi del cluster si arriva dal primo, con le chiavi che il cluster ha già: la password va a un solo server.

import (
	"bufio"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed nodo.sh
var scriptNodo string

const variabileAskpass = "SONAR_ASKPASS"

// rispondiPassword: ssh ha avviato Sonar per avere la password. Va a prenderla dal Sonar che ha avviato ssh.
func rispondiPassword() {
	dove, gettone, _ := strings.Cut(os.Getenv(variabileAskpass), "/")
	c, err := net.DialTimeout("tcp", dove, 5*time.Second)
	if err != nil {
		os.Exit(1)
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintln(c, gettone)
	b, err := io.ReadAll(io.LimitReader(c, 4096))
	if err != nil || len(b) == 0 {
		os.Exit(1)
	}
	os.Stdout.Write(append(b, '\n'))
}

// offriPassword la dà una volta sola, a chi ha il gettone.
func offriPassword(ctx context.Context, parola string) (string, func(), error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	c := make([]byte, 24)
	rand.Read(c)
	g := hex.EncodeToString(c)
	go func() {
		for {
			x, err := l.Accept()
			if err != nil {
				return
			}
			x.SetDeadline(time.Now().Add(5 * time.Second))
			r, _ := bufio.NewReader(io.LimitReader(x, 200)).ReadString('\n')
			if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(r)), []byte(g)) == 1 {
				io.WriteString(x, parola)
				x.Close()
				l.Close()
				return
			}
			x.Close()
		}
	}()
	return l.Addr().String() + "/" + g, func() { l.Close() }, nil
}

// ponteLocale porta ssh sulla scheda giusta, come fa allaccia per tutto il resto: ssh da solo finirebbe dentro una VPN accesa.
func ponteLocale(ctx context.Context, dove string) (string, func(), error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	ctx, basta := context.WithCancel(ctx)
	go func() {
		for {
			q, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer q.Close()
				la, err := allaccia(ctx, "tcp4", dove, 8*time.Second)
				if err != nil {
					return
				}
				defer la.Close()
				ferma := context.AfterFunc(ctx, func() { q.Close(); la.Close() })
				defer ferma()
				go func() {
					io.Copy(la, q)
					if t, si := la.(*net.TCPConn); si {
						t.CloseWrite()
					} else {
						la.Close()
					}
				}()
				io.Copy(q, la)
			}()
		}
	}()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p, func() { basta(); l.Close() }, nil
}

const nomeSSH = "sonar-node" // il nome con cui la chiave sta nel nostro elenco usa e getta

// chiaviSSH chiede al server le sue chiavi: le righe per ssh e l'impronta da mostrare. Vuote se ssh non c'è o non risponde.
func chiaviSSH(ctx context.Context, host string) (righe, impronta string) {
	k := trova("ssh-keyscan")
	if k == "" {
		return
	}
	p, chiudi, err := ponteLocale(ctx, net.JoinHostPort(host, "22"))
	if err != nil {
		return
	}
	defer chiudi()
	ctx, basta := context.WithTimeout(ctx, 12*time.Second)
	defer basta()
	b, _ := exec.CommandContext(ctx, k, "-T", "6", "-p", p, "127.0.0.1").Output()
	return leggiChiavi(string(b))
}

func leggiChiavi(t string) (righe, impronta string) {
	var l []string
	per := map[string]string{}
	for _, r := range strings.Split(t, "\n") {
		c := strings.Fields(r)
		if len(c) != 3 || strings.HasPrefix(r, "#") {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(c[2])
		if err != nil {
			continue
		}
		h := sha256.Sum256(b)
		per[c[1]] = "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
		l = append(l, nomeSSH+" "+c[1]+" "+c[2]+"\n")
	}
	slices.Sort(l)
	for _, k := range []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ssh-rsa"} {
		if impronta = cmp.Or(impronta, per[k]); impronta != "" {
			// si accetta solo la chiave di cui si è vista l'impronta
			for _, r := range l {
				if strings.HasPrefix(r, nomeSSH+" "+k+" ") {
					return r, impronta
				}
			}
		}
	}
	return "", ""
}

type accessoSSH struct {
	host, porta, utente, parola, chiavi string
}

// esegui manda uno script alla shell del server e ne restituisce l'uscita.
func (a accessoSSH) esegui(ctx context.Context, script string) (string, error) {
	return a.eseguiPer(ctx, script, 4*time.Minute)
}

func (a accessoSSH) eseguiPer(ctx context.Context, script string, tempo time.Duration) (string, error) {
	prog := trova("ssh")
	if prog == "" {
		return "", errors.New("the ssh program is not on this computer")
	}
	questo, err := os.Executable()
	if err != nil {
		return "", err
	}
	d, err := os.MkdirTemp("", "sonar-ssh")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(d)
	noti := filepath.Join(d, "known_hosts")
	if err := os.WriteFile(noti, []byte(a.chiavi), 0o600); err != nil {
		return "", err
	}
	porta, chiudi, err := ponteLocale(ctx, net.JoinHostPort(a.host, a.porta))
	if err != nil {
		return "", err
	}
	defer chiudi()
	offerta, ritira, err := offriPassword(ctx, a.parola)
	if err != nil {
		return "", err
	}
	defer ritira()
	ctx, basta := context.WithTimeout(ctx, tempo)
	defer basta()
	tipo, _, _ := strings.Cut(strings.TrimPrefix(a.chiavi, nomeSSH+" "), " ")
	alg := map[string]string{"ssh-rsa": "rsa-sha2-512,rsa-sha2-256"}[tipo]
	// -F none: le impostazioni di ssh di chi usa il computer non devono cambiare dove si va o con quale chiave
	c := exec.CommandContext(ctx, prog, "-F", "none", "-T", "-p", porta, "-l", a.utente, "-o", "HostKeyAlias="+nomeSSH, "-o", "UserKnownHostsFile=\""+filepath.ToSlash(noti)+"\"",
		"-o", "GlobalKnownHostsFile=none", "-o", "StrictHostKeyChecking=yes", "-o", "HostKeyAlgorithms="+cmp.Or(alg, tipo), "-o", "CheckHostIP=no",
		"-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "NumberOfPasswordPrompts=1",
		"-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "127.0.0.1", "bash -s")
	for _, v := range os.Environ() {
		if k, _, _ := strings.Cut(v, "="); k != "SSH_AUTH_SOCK" && !strings.HasPrefix(k, "SSH_ASKPASS") {
			c.Env = append(c.Env, v)
		}
	}
	c.Env = append(c.Env, "SSH_ASKPASS="+questo, "SSH_ASKPASS_REQUIRE=force", variabileAskpass+"="+offerta)
	if os.Getenv("DISPLAY") == "" {
		c.Env = append(c.Env, "DISPLAY=:0") // le versioni vecchie di ssh lo pretendono
	}
	c.Stdin = strings.NewReader(script)
	c.WaitDelay = 3 * time.Second
	var errori coda
	c.Stderr = &errori
	b, err := c.Output()
	if strings.Contains(string(b), "@fine") {
		return string(b), nil
	}
	t := errori.String()
	switch {
	case ctx.Err() != nil:
		return "", errors.New("it took too long")
	case strings.Contains(t, "Permission denied"):
		return "", errors.New("ssh does not accept this user with a password")
	case strings.Contains(t, "Host key verification"), strings.Contains(t, "host key"):
		return "", errors.New("the server changed its ssh fingerprint")
	case err != nil:
		l := strings.Split(strings.TrimSpace(t), "\n")
		return "", errors.New("ssh: " + cmp.Or(testoPx(l[len(l)-1]), err.Error()))
	}
	return "", errors.New("the answer was cut short")
}

// perNodo: lo stesso script, eseguito qui o su un altro nodo passando da questo.
func perNodo(n *nodoPx, qui bool, ip string) string {
	if qui {
		return "set -- " + n.Nome + "\n" + scriptNodo
	}
	k := "/etc/pve/nodes/" + n.Nome + "/ssh_known_hosts"
	return fmt.Sprintf(`K=%s; [ -r "$K" ] || K=/etc/ssh/ssh_known_hosts
ssh -T -o BatchMode=yes -o ConnectTimeout=10 -o HostKeyAlias=%s -o UserKnownHostsFile="$K" -o GlobalKnownHostsFile=none root@%s bash -s -- %s <<'SONAR_FINE_SCRIPT'
%s
SONAR_FINE_SCRIPT
`, k, n.Nome, ip, n.Nome, scriptNodo)
}

// hardwarePx completa i nodi. Un nodo che non si legge lascia una nota: il resto vale lo stesso.
func hardwarePx(ctx context.Context, out *proxmoxLetto, host string, esegui func(context.Context, string) (string, error), avanza func()) {
	primo := slices.IndexFunc(out.Nodi, func(n *nodoPx) bool { return slices.Contains(n.IP, host) })
	if primo < 0 && len(out.Nodi) == 1 {
		primo = 0
	}
	var g squadra
	var m sync.Mutex
	posti := make(chan struct{}, 3)
	for i, n := range out.Nodi {
		if !n.Acceso {
			avanza()
			continue
		}
		g.Go(func() {
			posti <- struct{}{}
			defer func() { <-posti; avanza() }()
			if ctx.Err() != nil {
				return
			}
			ip := ""
			if len(n.IP) > 0 {
				ip = n.IP[0]
				if n.ipCluster != "" {
					ip = n.ipCluster
				}
			}
			if _, err := netip.ParseAddr(ip); err != nil && i != primo {
				m.Lock()
				out.Note = append(out.Note, n.Nome+", hardware not read: its address is not known")
				m.Unlock()
				return
			}
			t, err := esegui(ctx, perNodo(n, i == primo, ip))
			if err != nil {
				m.Lock()
				out.Note = append(out.Note, n.Nome+", hardware not read: "+err.Error())
				m.Unlock()
				return
			}
			n.hardware(t)
		})
	}
	g.Wait()
	for i := range out.Dischi {
		d := &out.Dischi[i]
		for _, n := range out.Nodi {
			if x, si := n.smart[d.Nome]; si && n.Nome == d.Nodo {
				d.Gradi, d.Ore, d.Guai, d.Male = x.gradi, x.ore, x.guai, x.male
				if x.usura != nil {
					d.Usura = x.usura
				}
			}
		}
		d.Male = d.Male || saluteMale(d.Salute)
	}
	for _, n := range out.Nodi {
		out.Pool = append(out.Pool, n.md...)
	}
	for i := range out.Reti {
		r := &out.Reti[i]
		for _, n := range out.Nodi {
			if n.Nome == r.Nodo {
				r.Velocita = n.velocita(r.Schede)
			}
		}
	}
}

// saluteMale: Proxmox lo dice anche a chi non può entrare con ssh.
func saluteMale(s string) bool {
	return !slices.Contains([]string{"", "PASSED", "OK", "UNKNOWN"}, strings.ToUpper(s))
}

// velocita somma le schede fisiche sotto un ponte, per esempio «2 × 10 Gbit/s».
func (n *nodoPx) velocita(schede string) string {
	per := map[int]int{}
	for _, p := range strings.Split(schede, "; ") {
		if _, dopo, si := strings.Cut(p, ": "); si {
			p, _, _ = strings.Cut(dopo, ",")
		}
		for _, s := range strings.Split(p, " + ") {
			if v, _ := strconv.Atoi(n.schede[s][1]); v > 0 {
				per[v]++
			}
		}
	}
	var v []int
	for k := range per {
		v = append(v, k)
	}
	slices.Sort(v)
	slices.Reverse(v)
	var l []string
	for _, k := range v {
		t := strconv.Itoa(k) + " Mbit/s"
		if k >= 1000 {
			t = strconv.FormatFloat(float64(k)/1000, 'f', -1, 64) + " Gbit/s"
		}
		if per[k] > 1 {
			t = strconv.Itoa(per[k]) + " × " + t
		}
		l = append(l, t)
	}
	return strings.Join(l, ", ")
}

type smartPx struct {
	usura      *int
	gradi, ore int
	guai       []string
	male       bool
}

var reStatoMd = regexp.MustCompile(`\[(\d+)/(\d+)\] \[([U_]+)\]`)

// hardware legge l'uscita di nodo.sh, divisa in parti che cominciano con «@».
func (n *nodoPx) hardware(t string) {
	if !strings.Contains(t, "@@nodo "+n.Nome) {
		return
	}
	parti, nome := map[string][]string{}, ""
	for _, r := range strings.Split(t, "\n") {
		if strings.HasPrefix(r, "@") && !strings.HasPrefix(r, "@@") {
			nome = strings.TrimSpace(r[1:])
		} else if strings.TrimSpace(r) != "" {
			parti[nome] = append(parti[nome], r)
		}
	}
	n.Hardware = true
	uno := func(k string) string {
		if l := parti[k]; len(l) > 0 {
			x := testoPx(l[0])
			if s := strings.ToLower(x); strings.Contains(s, "to be filled") || s == "default string" || s == "not specified" || s == "system serial number" || s == "none" {
				return ""
			}
			return x
		}
		return ""
	}
	casa, mod := uno("system-manufacturer"), uno("system-product-name")
	if n.Modello = mod; casa != "" && !strings.HasPrefix(strings.ToLower(mod), strings.ToLower(casa)) {
		n.Modello = strings.TrimSpace(casa + " " + mod)
	}
	n.Seriale = uno("system-serial-number")
	if n.Bios = uno("bios-version"); n.Bios != "" && uno("bios-release-date") != "" {
		n.Bios += ", " + uno("bios-release-date")
	}
	// memoria: i banchi uguali si contano
	banchi, vuoti, taglio, ordine := map[string]int{}, 0, "", []string{}
	chiudi := func(tipo string) {
		if taglio != "" {
			k := strings.TrimSpace(taglio + " " + tipo)
			if banchi[k]++; banchi[k] == 1 {
				ordine = append(ordine, k)
			}
			taglio = ""
		}
	}
	for _, r := range parti["memoria"] {
		k, v, _ := strings.Cut(strings.TrimSpace(r), ":")
		v = testoPx(v)
		switch {
		case k == "Size" && strings.HasPrefix(v, "No Module"):
			chiudi("")
			vuoti++
		case k == "Size":
			chiudi("")
			taglio = v
		case k == "Type":
			chiudi(v)
		}
	}
	chiudi("")
	var mem []string
	for _, k := range ordine {
		mem = append(mem, fmt.Sprintf("%d × %s", banchi[k], k))
	}
	if n.Memoria = strings.Join(mem, ", "); n.Memoria != "" && vuoti > 0 {
		n.Memoria += ", " + plurale(vuoti, "free slot")
	}
	for _, r := range parti["temperature"] {
		c := strings.Split(r, "|")
		if len(c) != 4 {
			continue
		}
		g, err := strconv.ParseFloat(c[2], 64)
		if g /= 1000; err != nil || g <= 0 || g > 150 {
			continue
		}
		l, _ := strconv.ParseFloat(c[3], 64)
		if l /= 1000; l < 40 || l > 130 {
			l = 0 // certi sensori dichiarano limiti senza senso
		}
		if len(n.Temperature) < 60 {
			n.Temperature = append(n.Temperature, temperaturaPx{testoPx(strings.TrimSpace(c[0] + " " + c[1])), g, l})
		}
	}
	for _, r := range parti["ecc"] {
		var ce, ue int
		fmt.Sscan(r, &ce, &ue)
		n.ecc[0] += ce
		n.ecc[1] += ue
	}
	md := parti["mdstat"]
	for i, r := range md {
		nome, resto, si := strings.Cut(r, " : ")
		if !si || !strings.HasPrefix(nome, "md") {
			continue
		}
		p := poolPx{Nome: nome, Tipo: "Linux RAID", Nodo: n.Nome, Stato: "ONLINE"}
		for _, c := range strings.Fields(resto) {
			if strings.HasPrefix(c, "raid") || c == "linear" {
				p.Componenti = c
			}
		}
		if i+1 < len(md) {
			b, _ := strconv.ParseFloat(gruppo(`^\s*(\d+) blocks`, md[i+1]), 64)
			p.Totale = b * 1024
			if m := reStatoMd.FindStringSubmatch(md[i+1]); m != nil && strings.Contains(m[3], "_") {
				p.Male, p.Stato = true, fmt.Sprintf("DEGRADED, %s of %s disks", m[2], m[1])
			}
		}
		if !strings.HasPrefix(strings.TrimSpace(resto), "active") {
			p.Male, p.Stato = true, "not active"
		}
		n.md = append(n.md, p)
	}
	n.schede = map[string][3]string{}
	for _, r := range parti["schede"] {
		if c := strings.Split(r, "|"); len(c) == 4 {
			n.schede[c[0]] = [3]string{strings.ToLower(c[1]), c[2], c[3]}
			if m := reMacPx.FindString(strings.ToLower(c[1])); m != "" && m != "00:00:00:00:00:00" && !slices.Contains(n.Mac, m) && len(n.Mac) < 60 {
				n.Mac = append(n.Mac, m)
			}
		}
	}
	for _, r := range parti["controller"] {
		if len(n.Controller) < 10 {
			n.Controller = append(n.Controller, testoPx(r))
		}
	}
	for _, r := range parti["kernel"] {
		n.kernelMale = append(n.kernelMale, testoPx(r))
	}
	n.smart = map[string]smartPx{}
	for k, r := range parti {
		if d, si := strings.CutPrefix(k, "smart "); si {
			if x, ok := leggiSmart([]byte(strings.Join(r, "\n"))); ok {
				n.smart[d] = x
			}
		}
	}
}

func leggiSmart(b []byte) (x smartPx, ok bool) {
	var j struct {
		Smart_status *struct{ Passed *bool }
		Temperature  struct{ Current int }
		Ore          struct{ Hours int }            `json:"power_on_time"`
		Usura        *struct{ Current_percent int } `json:"endurance_used"`
		Nvme         *struct {
			Critical_warning, Percentage_used, Available_spare, Available_spare_threshold int
			Media_errors                                                                  float64
		} `json:"nvme_smart_health_information_log"`
		Ata struct {
			Table []struct {
				ID  int
				Raw struct{ Value float64 }
			}
		} `json:"ata_smart_attributes"`
	}
	if json.Unmarshal(b, &j) != nil || j.Smart_status == nil && j.Nvme == nil {
		return x, false // disco fermo, virtuale o dietro un controller RAID
	}
	x.gradi, x.ore = j.Temperature.Current, j.Ore.Hours
	if x.gradi < 0 || x.gradi > 120 {
		x.gradi = 0
	}
	guaio := func(grave bool, f string, a ...any) {
		x.guai, x.male = append(x.guai, fmt.Sprintf(f, a...)), x.male || grave
	}
	if j.Smart_status != nil && j.Smart_status.Passed != nil && !*j.Smart_status.Passed {
		guaio(true, "the disk itself says it is failing")
	}
	if j.Usura != nil {
		x.usura = &j.Usura.Current_percent
	}
	if v := j.Nvme; v != nil {
		x.usura = &v.Percentage_used
		if v.Critical_warning != 0 {
			guaio(true, "critical warning from the disk")
		}
		if v.Available_spare_threshold > 0 && v.Available_spare < v.Available_spare_threshold {
			guaio(true, "spare space used up")
		}
		if v.Media_errors > 0 {
			guaio(false, "%.0f media errors", v.Media_errors)
		}
	}
	for _, a := range j.Ata.Table {
		if v := a.Raw.Value; v > 0 && v < 1e9 { // oltre, è un valore composto del produttore
			switch a.ID {
			case 5:
				guaio(false, "%.0f reallocated sectors", v)
			case 197:
				guaio(true, "%.0f unstable sectors", v)
			case 198:
				guaio(true, "%.0f unreadable sectors", v)
			}
		}
	}
	return x, true
}

// ---- problemi ----

func (p *proxmoxLetto) trovaProblemi() {
	adesso := time.Unix(int64(p.Ora), 0)
	dice := func(grave bool, vm int, f string, a ...any) {
		p.Problemi = append(p.Problemi, problemaPx{fmt.Sprintf(f, a...), grave, vm})
	}
	giorno := func(t float64) string { return time.Unix(int64(t), 0).Format("02/01/2006") }
	if !p.Quorum {
		dice(true, 0, "Proxmox cluster %s has no quorum", p.Nome)
	}
	vmware := p.Prodotto == prodVMware
	if vmware {
		p.problemiVMware(dice)
	}
	versioni := []string{}
	for _, n := range p.Nodi {
		if !n.Acceso {
			dice(true, 0, "%s is offline", n.Nome)
			continue
		}
		if !n.Letto {
			continue
		}
		if !slices.Contains(versioni, n.Versione) {
			versioni = append(versioni, n.Versione)
		}
		if g, _ := strconv.Atoi(strings.Split(n.Versione, ".")[0]); !vmware && g > 0 && g < 9 {
			dice(false, 0, "%s: Proxmox %s no longer gets updates", n.Nome, n.Versione)
		}
		if n.Ram > 0 && n.RamUsata/n.Ram >= .95 {
			dice(false, 0, "%s: memory %.0f%% used", n.Nome, n.RamUsata/n.Ram*100)
		}
		for _, t := range n.Temperature {
			if t.Limite > 0 && t.Gradi >= t.Limite {
				dice(true, 0, "%s: %s at %.0f °C, its limit is %.0f", n.Nome, t.Nome, t.Gradi, t.Limite)
			}
		}
		if n.ecc[1] > 0 {
			dice(true, 0, "%s: %s not corrected", n.Nome, plurale(n.ecc[1], "memory error"))
		} else if n.ecc[0] > 0 {
			dice(false, 0, "%s: %s corrected, a memory module may be failing", n.Nome, plurale(n.ecc[0], "memory error"))
		}
		var guasti, finita []string // la memoria finita non è un guasto dell'hardware
		for _, r := range n.kernelMale {
			if strings.Contains(strings.ToLower(r), "out of memory") {
				finita = append(finita, r)
			} else {
				guasti = append(guasti, r)
			}
		}
		if l := guasti; len(l) > 0 {
			dice(false, 0, "%s: %s in the system log in the last 7 days, the latest: %s", n.Nome, plurale(len(l), "hardware error"), taglia(l[len(l)-1], 110))
		}
		if l := finita; len(l) > 0 {
			dice(false, 0, "%s: ran out of memory and stopped a program %s in the last 7 days, the latest: %s", n.Nome, plurale(len(l), "time"), taglia(l[len(l)-1], 110))
		}
	}
	if len(versioni) > 1 {
		dice(false, 0, "%s %s: the nodes have different versions (%s)", p.chi(), p.Nome, strings.Join(versioni, ", "))
	}
	for _, d := range p.Dischi {
		if d.Male {
			dice(true, 0, "%s: disk %s is failing (%s)", d.Nodo, d.Nome, cmp.Or(strings.Join(d.Guai, ", "), d.Salute))
		} else if len(d.Guai) > 0 {
			dice(false, 0, "%s: disk %s, %s", d.Nodo, d.Nome, strings.Join(d.Guai, ", "))
		}
		if d.Usura != nil && *d.Usura >= 85 {
			dice(*d.Usura >= 95, 0, "%s: disk %s is %d%% worn out", d.Nodo, d.Nome, *d.Usura)
		}
	}
	for _, z := range p.Pool {
		if z.Male {
			dice(true, 0, "%s: %s %s is %s", z.Nodo, z.Tipo, z.Nome, z.Stato)
		}
	}
	for _, a := range p.Archivi {
		dove := a.Nome
		if a.Nodo != "all" {
			dove = a.Nodo + ", " + a.Nome
		}
		if !a.Attivo {
			dice(true, 0, "Storage %s is not reachable", dove)
		} else if a.Totale > 0 && a.Usato/a.Totale >= .85 {
			dice(a.Usato/a.Totale >= .95, 0, "Storage %s is %.0f%% full", dove, a.Usato/a.Totale*100)
		}
	}
	giorni := time.Duration(30)
	if vmware {
		giorni = 7 // su VMware rallentano la macchina e crescono in fretta
	}
	var mai, vecchie, foto []string
	for _, v := range p.Macchine {
		if v.Modello {
			continue
		}
		switch {
		case v.BackupKo > 0:
			t := "no good backup found"
			if v.Backup > 0 {
				t = "the last good one is from " + giorno(v.Backup)
			}
			dice(true, v.ID, "%s: backup failed on %s, %s", v.Nome, giorno(v.BackupKo), t)
		case p.Backup && v.Backup == 0:
			mai = append(mai, v.Nome)
		case p.Backup && v.Accesa && adesso.Sub(time.Unix(int64(v.Backup), 0)) > 8*24*time.Hour:
			vecchie = append(vecchie, v.Nome)
		}
		if v.FotoVecchia > 0 && adesso.Sub(time.Unix(int64(v.FotoVecchia), 0)) > giorni*24*time.Hour {
			foto = append(foto, v.Nome)
		}
	}
	if len(mai) > 0 {
		dice(false, 0, "No backup found for %s: %s", plurale(len(mai), "machine"), elencoCorto(mai))
	}
	if len(vecchie) > 0 {
		dice(false, 0, "Last backup older than 8 days for %s: %s", plurale(len(vecchie), "machine"), elencoCorto(vecchie))
	}
	if len(foto) > 0 {
		dice(false, 0, "Snapshots older than %d days on %s: %s", giorni, plurale(len(foto), "machine"), elencoCorto(foto))
	}
	slices.SortStableFunc(p.Problemi, func(a, b problemaPx) int {
		if a.Grave == b.Grave {
			return 0
		} else if a.Grave {
			return -1
		}
		return 1
	})
	p.Problemi = p.Problemi[:min(len(p.Problemi), 80)] // dopo averli ordinati: a restare fuori sono i meno gravi
}

// ---- dalla pagina alla sessione ----

type domandaPx struct {
	Indirizzo, Utente, Password string
	Dentro                      bool // solo Active Directory: anche dentro i controller
	impronte
}

func (s *sessione) leggiProxmox(q domandaPx) error {
	h, p, err := indirizzoPx(q.Indirizzo, "8006")
	if err != nil {
		return err
	}
	ut := strings.TrimSpace(q.Utente)
	if ut == "" || q.Password == "" {
		return errors.New("enter user and password")
	}
	if !strings.Contains(ut, "@") {
		ut += "@pam"
	}
	if q.Tls == "" {
		return errors.New("check the server fingerprint first")
	}
	s.Lock()
	defer s.Unlock()
	if err := s.prontoPerPx(); err != nil {
		return err
	}
	s.comincia(controllo{Cosa: "Read Proxmox", Dove: h, Con: "its API and ssh", Quanti: 1}, func(ctx context.Context, a *attivita, st *stato) error {
		c := nuovoClientePx(h, p, q.Tls)
		defer c.h.CloseIdleConnections()
		if err := c.entra(ctx, ut, q.Password); err != nil {
			return err
		}
		ricordaImpronta(net.JoinHostPort(h, p), q.impronte)
		var m sync.Mutex
		fatti, quanti := 0, 1
		out, err := leggiPx(ctx, c, func(f, t int) {
			m.Lock()
			fatti, quanti = f, t
			m.Unlock()
			s.Lock()
			a.Fatti, a.Quanti = f, t
			s.Unlock()
		})
		if err != nil {
			return err
		}
		out.Ora, out.Indirizzo = float64(time.Now().Unix()), h
		nome, pam := strings.CutSuffix(ut, "@pam")
		chiavi, imp := "", ""
		if pam && nome == "root" {
			chiavi, imp = chiaviSSH(ctx, h)
		}
		switch {
		case !pam || nome != "root":
			out.Note = append(out.Note, "hardware not read: it needs the root user")
		case imp == "":
			out.Note = append(out.Note, "hardware not read: ssh does not answer, or is not on this computer")
		case imp != q.Ssh:
			out.Note = append(out.Note, "hardware not read: the ssh fingerprint is not the one shown before signing in")
		default:
			hardwarePx(ctx, out, h, accessoSSH{h, "22", "root", q.Password, chiavi}.esegui, func() {
				m.Lock()
				fatti++
				f, t := fatti, quanti+len(out.Nodi)
				m.Unlock()
				s.Lock()
				a.Fatti, a.Quanti = f, t
				s.Unlock()
			})
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		s.tieniPx(a, st, out.Nodi[0].Nome+"|"+out.Nome, out)
		return nil
	})
	return nil
}

func (s *sessione) prontoPerPx() error {
	if err := s.stessoPosto(""); err != nil {
		return err
	}
	s.stato.Lock()
	vuoto := s.stato.S.Mac.n() == 0
	s.stato.Unlock()
	if vuoto {
		return errors.New("run Find devices or listen first: what is read goes on top of that map")
	}
	return nil
}

func (s *sessione) tieniPx(a *attivita, st *stato, chiave string, out *proxmoxLetto) {
	out.trovaProblemi()
	st.Lock()
	st.segna(out.Ora)
	st.S.Proxmox.metti(chiave, out)
	st.Unlock()
	s.Lock()
	a.Trovati = len(out.Macchine)
	a.nota = strings.Join(out.Note, "; ")
	s.Unlock()
}

// ---- sulla mappa ----

// postoPx dice che cos'è un apparato dentro un Proxmox letto: una macchina o un nodo.
type postoPx struct {
	Px      int    `json:"px"`
	Vm      int    `json:"vm,omitempty"`
	Nodo    string `json:"nodo,omitempty"`
	Gestore bool   `json:"gestore,omitempty"` // un vCenter: non è né un nodo né una macchina di quelle lette
	Sistema string `json:"sistema,omitempty"`
}

// indirizziPx dà un indirizzo agli apparati di cui si conosce solo la scheda di rete, se l'hypervisor lo sa. Vale per il disegno: non si salva.
func (a *analisi) indirizziPx() {
	per := map[string][]string{}
	for _, k := range a.S.Proxmox.chiavi {
		if p := a.S.Proxmox.m[k]; p != nil {
			for _, v := range p.Macchine {
				if v == nil {
					continue
				}
				for _, s := range v.Schede {
					if s.Mac != "" && len(s.IP) > 0 {
						per[s.Mac] = s.IP
					}
				}
			}
		}
	}
	for _, k := range a.mm.chiavi {
		r := a.mm.m[k]
		_, m := divisa(k)
		if l := per[strings.ToLower(m)]; r.IP.n() == 0 && len(l) > 0 {
			c := *r
			c.IP = nuova[*vistoIP]()
			for _, ip := range l[:min(len(l), 8)] {
				c.IP.metti(ip, &vistoIP{Primo: r.Primo, Ultimo: r.Ultimo, Via: "hypervisor"})
			}
			a.mm.m[k] = &c
		}
	}
}

func (a *analisi) cambiaTipo(d *dispositivo, t, da string) {
	if d.Rete != nil {
		if x := a.reti.m[*d.Rete]; x != nil {
			x.Tipi.metti(d.Tipo, x.Tipi.di(d.Tipo)-1)
			x.Tipi.metti(t, x.Tipi.di(t)+1)
		}
	}
	d.Tipo, d.TipoDa = t, da
}

// proxmox lega macchine e nodi agli apparati visti: prima per scheda di rete, poi per indirizzo se la scheda non si conosce.
func (a *analisi) proxmox() []*proxmoxLetto {
	l := []*proxmoxLetto{}
	for _, k := range a.S.Proxmox.chiavi {
		p := a.S.Proxmox.m[k]
		if p == nil {
			continue
		}
		c := *p // i legami si ricavano a ogni disegno: non entrano in ciò che si salva

		c.Nodi, c.Macchine = []*nodoPx{}, []*macchinaPx{} // mai nulle: la pagina le scorre
		for _, n := range p.Nodi {
			if n != nil {
				x := *n
				x.Apparato = ""
				c.Nodi = append(c.Nodi, &x)
			}
		}
		for _, v := range p.Macchine {
			if v != nil {
				x := *v
				x.Apparato = ""
				c.Macchine = append(c.Macchine, &x)
			}
		}
		l = append(l, &c)
	}
	type posto struct {
		i int
		v *macchinaPx
		n *nodoPx
	}
	perMac, perIP := map[string]posto{}, map[string]posto{}
	for i, p := range l {
		for _, v := range p.Macchine {
			for _, s := range v.Schede {
				if s.Mac != "" {
					perMac[s.Mac] = posto{i: i, v: v}
				}
				for _, ip := range s.IP {
					perIP[ip] = posto{i: i, v: v}
				}
			}
		}
		for _, n := range p.Nodi {
			for _, m := range n.Mac {
				if _, si := perMac[m]; !si {
					perMac[m] = posto{i: i, n: n}
				}
			}
			for _, ip := range n.IP {
				perIP[ip] = posto{i: i, n: n}
			}
		}
	}
	if len(l) == 0 {
		return l
	}
	for _, d := range a.disp {
		x, si := perMac[strings.ToLower(d.Mac)]
		if d.Mac == "" {
			for _, ip := range d.IP {
				if x, si = perIP[ip]; si {
					break
				}
			}
		}
		if !si {
			continue
		}
		d.Px = &postoPx{Px: x.i}
		if x.v != nil {
			d.Px.Sistema = x.v.Sistema
		} else {
			d.Px.Sistema = strings.TrimSpace(map[bool]string{true: "VMware ESXi", false: "Proxmox VE"}[l[x.i].Prodotto == prodVMware] + " " + x.n.Versione)
			if x.n.Modello != "" && len(d.Info.di("modello")) == 0 {
				d.Info.metti("modello", []string{x.n.Modello})
			}
		}
		nome, tipo, dove := "", "", &d.Px.Nodo
		if x.v != nil {
			d.Px.Vm, nome, tipo, dove = x.v.ID, x.v.Nome, "Virtual machines", &x.v.Apparato
		} else {
			d.Px.Nodo, nome, tipo, dove = x.n.Nome, x.n.Nome, "Physical servers", &x.n.Apparato
		}
		if *dove == "" || len(d.IP) > 0 && len(a.tutti[*dove].IP) == 0 {
			*dove = d.ID
		}
		if d.Nome == "" {
			d.Nome = nome
		}
		if d.TipoDa != correttoDaT && slices.Contains([]string{tipoIgnoto, "Virtual machines", "Physical servers", "Server", "PCs and laptops"}, d.Tipo) {
			a.cambiaTipo(d, tipo, "certain, from "+l[x.i].chi())
		}
	}
	// l'indirizzo da cui si è letto è di certo l'hypervisor, anche se le sue schede non combaciano
	for i, p := range l {
		for _, d := range a.disp {
			if d.Px != nil || !slices.Contains(d.IP, p.Indirizzo) || slices.Contains(d.Ruoli, "router") {
				continue
			}
			d.Px = &postoPx{Px: i}
			tipo := "Physical servers"
			if len(p.Nodi) == 1 {
				n := p.Nodi[0]
				d.Px.Nodo, n.Apparato = n.Nome, cmp.Or(n.Apparato, d.ID)
				d.Nome = cmp.Or(d.Nome, n.Nome)
			} else {
				d.Px.Gestore, tipo = true, "Server"
				d.Px.Sistema = p.Versione
				d.Nome = cmp.Or(d.Nome, map[bool]string{true: "vCenter"}[p.Prodotto == prodVMware])
			}
			if d.TipoDa != correttoDaT && d.Tipo != "Switches and routers" {
				a.cambiaTipo(d, tipo, "certain, from "+p.chi())
			}
			break
		}
	}
	return l
}

func (p *proxmoxLetto) chi() string { return cmp.Or(p.Prodotto, "Proxmox") }

func (a *analisi) avvisiProxmox(l []*proxmoxLetto) (out []avviso) {
	for _, p := range l {
		for _, x := range p.Problemi {
			v := avviso{Testo: x.Testo, Grave: x.Grave}
			for _, m := range p.Macchine {
				if x.Vm != 0 && m.ID == x.Vm && m.Apparato != "" {
					v.Chiave = &m.Apparato
				}
			}
			for _, n := range p.Nodi {
				if x.Vm == 0 && n.Apparato != "" && (strings.HasPrefix(x.Testo, n.Nome+":") || strings.HasPrefix(x.Testo, n.Nome+" ")) {
					v.Chiave = &n.Apparato
				}
			}
			out = append(out, v)
		}
	}
	return
}

// ---- tabelle per il report e i CSV ----

type tabellaPx struct {
	nome, file string
	titoli     []string
	righe      [][]string
}

func misuraPx(b float64) string {
	switch {
	case b <= 0:
		return ""
	case b >= 1e12:
		return strconv.FormatFloat(b/1e12, 'f', 1, 64) + " TB"
	}
	return strconv.FormatFloat(b/1e9, 'f', 0, 64) + " GB"
}

func giornoPx(t float64) string {
	if t <= 0 {
		return ""
	}
	return time.Unix(int64(t), 0).Format("02/01/2006")
}

func (v *macchinaPx) ip() (l []string) {
	for _, s := range v.Schede {
		l = append(l, s.IP...)
	}
	return
}

func (v *macchinaPx) esitoBackup(letti bool) string {
	switch {
	case v.BackupKo > 0:
		return giornoPx(v.BackupKo) + ", failed: " + v.BackupErr
	case v.Backup > 0:
		return giornoPx(v.Backup) + " on " + v.BackupDove
	case letti:
		return "none found"
	}
	return "not known"
}

func tabellePx(v *vistaRete) []tabellaPx {
	t := []tabellaPx{
		{"nodes", "hypervisor-nodes.csv", []string{"Cluster", "Node", "Product", "Addresses", "Model", "Serial", "BIOS", "CPU", "Cores", "Memory", "Modules", "Version", "Kernel", "Subscription", "Updates waiting"}, nil},
		{"virtual machines and containers", "hypervisor-machines.csv", []string{"Cluster", "ID", "Name", "Kind", "State", "Node", "System", "CPU", "Memory", "Disks", "Networks", "IP", "Starts by itself", "Snapshots", "Oldest snapshot", "Last backup", "VMware Tools", "Virtual hardware", "Firmware", "Disks seen from inside"}, nil},
		{"storage", "hypervisor-storage.csv", []string{"Cluster", "Name", "Type", "Node", "Total", "Used", "State"}, nil},
		{"physical disks", "hypervisor-disks.csv", []string{"Cluster", "Node", "Disk", "Model", "Serial", "Type", "Size", "Wear %", "Temperature", "Hours on", "Health"}, nil},
		{"backup jobs", "hypervisor-backup-jobs.csv", []string{"Cluster", "When", "What", "Except", "Where", "Keeps", "On"}, nil},
	}
	num := func(n int) string {
		if n <= 0 {
			return ""
		}
		return strconv.Itoa(n)
	}
	for _, p := range v.Proxmox {
		riga := func(i int, c ...string) { t[i].righe = append(t[i].righe, append([]string{p.Nome}, c...)) }
		for _, n := range p.Nodi {
			ag := ""
			if n.Letto && n.Aggiornamenti >= 0 {
				ag = strconv.Itoa(n.Aggiornamenti)
			}
			riga(0, n.Nome, p.chi(), strings.Join(n.IP, ", "), n.Modello, n.Seriale, n.Bios, n.Cpu, num(n.Core), misuraPx(n.Ram), n.Memoria, n.Versione, n.Kernel, cmp.Or(n.Abbonamento, strings.Join(p.Licenze, ", ")), ag)
		}
		for _, m := range p.Macchine {
			tipo, stato, avvio := "virtual machine", "off", se(m.Avvio)
			if p.Prodotto == prodVMware {
				avvio = "not known"
			}
			if m.Contenitore {
				tipo = "container"
			}
			if m.Modello {
				tipo = "template"
			}
			if m.Accesa {
				stato = "on"
			}
			var d, r, den []string
			for _, x := range m.Volumi {
				den = append(den, fmt.Sprintf("%s %.0f%% of %s", x.Nome, 100*(1-x.Libero/x.Totale), misuraPx(x.Totale)))
			}
			for _, x := range m.Dischi {
				d = append(d, strings.TrimSpace(x.Nome+" "+misuraPx(x.Byte))+" on "+x.Dove)
			}
			for _, x := range m.Schede {
				k := x.Ponte
				if x.Vlan > 0 {
					k += " VLAN " + strconv.Itoa(x.Vlan)
				}
				r = append(r, k+" "+x.Mac)
			}
			riga(1, strconv.Itoa(m.ID), m.Nome, tipo, stato, m.Nodo, m.Sistema, num(m.Cpu), misuraPx(m.Ram), strings.Join(d, "; "), strings.Join(r, "; "), strings.Join(m.ip(), ", "),
				avvio, num(m.Foto), giornoPx(m.FotoVecchia), m.esitoBackup(p.Backup), m.Strumenti, m.Hardware, m.Firmware, strings.Join(den, "; "))
		}
		for _, a := range p.Archivi {
			s := "reachable"
			if !a.Attivo {
				s = "not reachable"
			}
			riga(2, a.Nome, a.Tipo, a.Nodo, misuraPx(a.Totale), misuraPx(a.Usato), s)
		}
		for _, z := range p.Pool {
			riga(2, z.Nome, strings.TrimSuffix(z.Tipo+", "+z.Componenti, ", "), z.Nodo, misuraPx(z.Totale), misuraPx(z.Usato), z.Stato)
		}
		for _, d := range p.Dischi {
			u, g := "", ""
			if d.Usura != nil {
				u = strconv.Itoa(*d.Usura)
			}
			if d.Gradi > 0 {
				g = strconv.Itoa(d.Gradi) + " °C"
			}
			s := strings.Join(append([]string{d.Salute}, d.Guai...), ", ")
			riga(3, d.Nodo, d.Nome, d.Modello, d.Seriale, d.Tipo, misuraPx(d.Byte), u, g, num(d.Ore), strings.Trim(s, ", "))
		}
		for _, l := range p.Lavori {
			riga(4, l.Quando, l.Cosa, l.Esclusioni, l.Dove, l.Conserva, se(l.Acceso))
		}
	}
	if len(v.Proxmox) == 0 {
		return nil
	}
	return slices.DeleteFunc(t, func(x tabellaPx) bool { return len(x.righe) == 0 })
}

func (d *dispositivo) sistemaPx() string {
	if d.Px == nil {
		return ""
	}
	return d.Px.Sistema
}
