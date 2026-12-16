package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// ssh avvia questo stesso programma per avere la password, come farà Sonar.
func TestMain(m *testing.M) {
	if os.Getenv(variabileAskpass) != "" {
		rispondiPassword()
		return
	}
	os.Exit(m.Run())
}

const parolaFinta = "prova & 'prova' $x"

var rispostePx = map[string]string{
	"/cluster/status":    `[{"type":"cluster","name":"EXAMPLE","quorate":1},{"type":"node","name":"pve-01","ip":"10.10.10.5","online":1},{"type":"node","name":"pve-02","ip":"10.10.10.6","online":0}]`,
	"/cluster/resources": `[{"type":"qemu","vmid":103,"name":"ERP-01","node":"pve-01","status":"running","maxcpu":8,"maxmem":68719476736},{"type":"lxc","vmid":"201","name":"monitor","node":"pve-01","status":"stopped","maxcpu":1,"maxmem":2147483648,"template":0},{"type":"node","node":"pve-01","cpu":0.5}]`,
	"/nodes/pve-01/status": `{"cpu":0.25,"uptime":86400,"cpuinfo":{"model":"Example CPU","sockets":1,"cores":16,"cpus":32},"memory":{"total":100,"used":40},"pveversion":"pve-manager/9.3.1/abc",
		"current-kernel":{"release":"7.0.2-6-pve"}}`,
	"/nodes/pve-01/subscription":                          `{"status":"active"}`,
	"/nodes/pve-01/apt/update":                            `[{"Package":"a"},{"Package":"b"}]`,
	"/nodes/pve-01/disks/list":                            `[{"devpath":"/dev/nvme0n1","model":"Example","serial":"EX1","type":"nvme","size":1920000000000,"wearout":90,"health":"PASSED","used":"ZFS"},{"devpath":"/dev/sda","model":"Example 2","serial":"EX2","type":"hdd","size":"4000000000000","wearout":"N/A","health":"PASSED"}]`,
	"/nodes/pve-01/disks/zfs":                             `[{"name":"tank","health":"DEGRADED","size":100,"alloc":50,"frag":10}]`,
	"/nodes/pve-01/disks/zfs/tank":                        `{"scan":"scrub ok","errors":"No known data errors","children":[{"name":"tank","state":"DEGRADED","children":[{"name":"mirror-0","state":"DEGRADED","children":[{"name":"a","state":"ONLINE"},{"name":"b","state":"UNAVAIL"}]}]}]}`,
	"/nodes/pve-01/network":                               `[{"iface":"nic0","type":"eth"},{"iface":"bond0","type":"bond","slaves":"nic0 nic1","bond_mode":"802.3ad"},{"iface":"vmbr0","type":"bridge","bridge_ports":"bond0","cidr":"10.10.10.5/24","address":"10.10.10.5","gateway":"10.10.10.1"}]`,
	"/nodes/pve-01/storage":                               `[{"storage":"san-01","type":"lvm","content":"images","active":1,"enabled":1,"shared":1,"total":100,"used":96},{"storage":"pbs","type":"pbs","content":"backup","active":1,"enabled":1,"shared":1,"total":100,"used":10}]`,
	"/nodes/pve-01/storage/pbs/content":                   `[{"vmid":103,"ctime":1790000000},{"vmid":103,"ctime":1790500000}]`,
	"/nodes/pve-01/tasks":                                 `[{"upid":"UPID:x:vzdump::root@pam:","id":"","status":"job errors","endtime":1791000000},{"upid":"UPID:y","status":"OK","endtime":1790500000}]`,
	"/nodes/pve-01/tasks/UPID:x:vzdump::root@pam:/log":    `[{"n":1,"t":"INFO: start"},{"n":2,"t":"ERROR: Backup of VM 103 failed - no space left"}]`,
	"/nodes/pve-01/qemu/103/config":                       `{"agent":"1,fstrim_cloned_disks=1","onboot":1,"ostype":"win10","cipassword":"nonsivede","description":"nonsivede","ide2":"none,media=cdrom","scsi0":"san-01:vm-103-disk-0,size=100G","net0":"virtio=AA:BB:CC:00:00:13,bridge=vmbr0,tag=10"}`,
	"/nodes/pve-01/qemu/103/snapshot":                     `[{"name":"before","snaptime":1780000000},{"name":"current"}]`,
	"/nodes/pve-01/qemu/103/agent/network-get-interfaces": `{"result":[{"hardware-address":"aa:bb:cc:00:00:13","ip-addresses":[{"ip-address":"10.10.10.13"},{"ip-address":"fe80::1"}]}]}`,
	"/nodes/pve-01/qemu/103/agent/get-osinfo":             `{"result":{"pretty-name":"Windows Server 2019 Standard"}}`,
	"/nodes/pve-01/lxc/201/config":                        `{"ostype":"debian","rootfs":"local-zfs:subvol-201-disk-0,size=16G","net0":"name=eth0,bridge=vmbr0,hwaddr=AA:BB:CC:00:00:20,type=veth"}`,
	"/cluster/backup":                                     `[{"all":1,"enabled":1,"schedule":"19:00","storage":"pbs","prune-backups":{"keep-daily":"7"}}]`,
}

const hardwareFinto = `@@nodo pve-01
@system-manufacturer
Example Inc.
@system-product-name
R650
@system-serial-number
Default string
@memoria
	Size: 32 GB
	Type: DDR5
	Size: 32 GB
	Type: DDR5
	Size: No Module Installed
	Type: Unknown
@temperature
nvme|Composite|91000|85000
k10temp||60000|
@ecc
3 0
@mdstat
md0 : active raid1 sda1[0] sdb1[1]
      1000 blocks super 1.2 [2/1] [U_]
@schede
nic0|aa:bb:cc:00:00:01|10000|up
nic1|aa:bb:cc:00:00:01|10000|up
vmbr0|aa:bb:cc:00:00:01|10000|up
@kernel
blk_update_request: I/O error, dev sda
@smart nvme0n1
{"smart_status":{"passed":true},"temperature":{"current":41},"nvme_smart_health_information_log":{"critical_warning":0,"percentage_used":12,"available_spare":100,"available_spare_threshold":10}}
@smart sda
{"smart_status":{"passed":true},"ata_smart_attributes":{"table":[{"id":197,"raw":{"value":8}}]}}
@fine
`

func servitorePx(t *testing.T) (host, porta, impronta string) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/api2/json")
		if p == "/access/ticket" {
			if r.FormValue("username") != "root@pam" || r.FormValue("password") != parolaFinta {
				w.WriteHeader(401)
				return
			}
			fmt.Fprint(w, `{"data":{"ticket":"PVE:root@pam:finto"}}`)
			return
		}
		if c, _ := r.Cookie("PVEAuthCookie"); r.Method != "GET" || c == nil || c.Value != "PVE:root@pam:finto" {
			w.WriteHeader(401)
			return
		}
		x, si := rispostePx[p]
		if !si {
			w.WriteHeader(501)
			return
		}
		fmt.Fprintf(w, `{"data":%s}`, x)
	}))
	t.Cleanup(s.Close)
	u, _ := url.Parse(s.URL)
	return u.Hostname(), u.Port(), improntaDi(s.Certificate())
}

func TestProxmoxLettura(t *testing.T) {
	h, p, i := servitorePx(t)
	c := nuovoClientePx(h, p, i)
	if err := c.entra(t.Context(), "root@pam", "sbagliata"); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatal(err)
	}
	if err := nuovoClientePx(h, p, "00:11").entra(t.Context(), "root@pam", parolaFinta); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatal("un altro server non deve ricevere la password:", err)
	}
	if err := c.entra(t.Context(), "root@pam", parolaFinta); err != nil {
		t.Fatal(err)
	}
	o, err := leggiPx(t.Context(), c, func(int, int) {})
	if err != nil {
		t.Fatal(err)
	}
	o.Ora = 1791100000
	hardwarePx(t.Context(), o, "10.10.10.5", func(_ context.Context, s string) (string, error) {
		if !strings.Contains(s, "set -- pve-01") {
			t.Error("il nodo a cui si entra si legge direttamente")
		}
		return hardwareFinto, nil
	}, func() {})
	o.trovaProblemi()
	n, v := o.Nodi[0], o.Macchine[0]
	if n.Modello != "Example Inc. R650" || n.Seriale != "" || n.Memoria != "2 × 32 GB DDR5, 1 free slot" || n.Versione != "9.3.1" || n.Aggiornamenti != 2 || n.Uso != 50 || o.Nodi[1].Acceso {
		t.Errorf("nodo: %+v", n)
	}
	if v.Sistema != "Windows Server 2019 Standard" || len(v.Dischi) != 1 || v.Dischi[0].Byte != 100<<30 || v.Schede[0].Vlan != 10 || !slices.Equal(v.Schede[0].IP, []string{"10.10.10.13"}) ||
		v.Foto != 1 || v.Backup != 1790500000 || v.BackupKo != 1791000000 {
		t.Errorf("macchina: %+v", v)
	}
	if o.Reti[0].Velocita != "2 × 10 Gbit/s" || !slices.Equal(o.Reti[0].Vlan, []int{0, 10}) {
		t.Errorf("rete: %+v", o.Reti[0])
	}
	if *o.Dischi[0].Usura != 12 || o.Dischi[1].Usura != nil || !o.Dischi[1].Male {
		t.Errorf("dischi: %+v", o.Dischi)
	}
	var tutti []string
	for _, x := range o.Problemi {
		tutti = append(tutti, x.Testo)
	}
	testo := strings.Join(tutti, "\n")
	for _, x := range []string{"pve-02 is offline", "disk sda is failing (8 unstable sectors)", "ZFS tank is DEGRADED, 1 disk missing", "Linux RAID md0 is DEGRADED, 1 of 2", "san-01 is 96% full",
		"ERP-01: backup failed on", "No backup found for 1 machine: monitor", "Snapshots older than 30 days on 1 machine: ERP-01", "nvme Composite at 91 °C", "3 memory errors corrected", "I/O error, dev sda"} {
		if !strings.Contains(testo, x) {
			t.Errorf("manca «%s» in:\n%s", x, testo)
		}
	}
	b, _ := json.Marshal(o)
	if strings.Contains(string(b), "nonsivede") || strings.Contains(string(b), parolaFinta) {
		t.Error("nella sessione è finito un segreto")
	}

	// sulla mappa: la macchina si riconosce dalla scheda di rete
	d := &dati{}
	d.completa()
	d.Mac.metti("10|aa:bb:cc:00:00:13", &record{IP: nuova[*vistoIP](), Info: nuova[[]string](), Proto: nuova[int](), Primo: 1, Ultimo: 2})
	d.Proxmox.metti("x", o)
	w := vista(d)
	if q := w.Dispositivi[0]; q.Px == nil || q.Px.Vm != 103 || q.Nome != "ERP-01" || q.Tipo != "Virtual machines" || w.Proxmox[0].Macchine[0].Apparato != q.ID {
		t.Errorf("mappa: %+v", q)
	}
	// senza indirizzi sentiti in rete, l'indirizzo lo dà l'hypervisor
	for _, k := range d.Mac.chiavi {
		d.Mac.m[k].IP = nuova[*vistoIP]()
	}
	if q := vista(d).Dispositivi[0]; len(v.Schede[0].IP) == 0 || !slices.Equal(q.IP, v.Schede[0].IP) {
		t.Errorf("indirizzo dall'hypervisor: %v, atteso %v", q.IP, v.Schede[0].IP)
	}
	if v.Apparato != "" {
		t.Error("il disegno non deve cambiare ciò che si salva")
	}
	if l := tabellePx(w); len(l) != 5 || len(l[1].righe) != 2 {
		t.Errorf("tabelle: %+v", l)
	}
}

// Contro un server ssh vero, con password: SONAR_SSH_PROVA=porta, chiave già letta dal server.
func TestProxmoxSSH(t *testing.T) {
	porta := os.Getenv("SONAR_SSH_PROVA")
	if porta == "" {
		t.Skip("serve un server ssh di prova")
	}
	b, _ := exec.Command(trova("ssh-keyscan"), "-p", porta, "127.0.0.1").Output()
	k, i := leggiChiavi(string(b))
	if i == "" {
		t.Fatal("nessuna chiave")
	}
	a := accessoSSH{"127.0.0.1", porta, "root", parolaFinta, k}
	if o, err := a.esegui(t.Context(), perNodo(&nodoPx{Nome: "pve-01"}, true, "")); err != nil || !strings.HasPrefix(o, "@@nodo pve-01") {
		t.Fatal(o, err)
	}
	a.parola = "sbagliata"
	if _, err := a.esegui(t.Context(), "echo @fine"); err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatal(err)
	}
	a.parola, a.chiavi = parolaFinta, nomeSSH+" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
	if _, err := a.esegui(t.Context(), "echo @fine"); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatal("chiave diversa:", err)
	}
}

// pvesh legge le stesse cose dell'API, entrando con la chiave ssh di chi prova.
type pvesh struct{ dove string }

func (p pvesh) leggi(ctx context.Context, q string, v any) error {
	u, d, _ := strings.Cut(q, "?")
	x := "pvesh get '" + u + "' --output-format json"
	for _, k := range strings.Split(d, "&") {
		if a, b, si := strings.Cut(k, "="); si {
			x += " --" + a + " " + b
		}
	}
	b, err := exec.CommandContext(ctx, "ssh", "-n", "-o", "BatchMode=yes", "-o", "ControlMaster=auto", "-o", "ControlPath=/tmp/sonar-%C", "-o", "ControlPersist=60", p.dove, x).Output()
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// Su un Proxmox vero, in sola lettura: SONAR_PX_PROVA=root@indirizzo, SONAR_PX_FILE=dove salvare il risultato.
func TestProxmoxVero(t *testing.T) {
	dove := os.Getenv("SONAR_PX_PROVA")
	if dove == "" {
		t.Skip("serve un Proxmox di prova")
	}
	via := time.Now()
	o, err := leggiPx(t.Context(), pvesh{dove}, func(int, int) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Log("API", time.Since(via))
	_, h, _ := strings.Cut(dove, "@")
	o.Ora, o.Indirizzo = float64(time.Now().Unix()), h
	hardwarePx(t.Context(), o, h, func(ctx context.Context, s string) (string, error) {
		c := exec.CommandContext(ctx, "ssh", "-o", "BatchMode=yes", dove, "bash -s")
		c.Stdin = strings.NewReader(s)
		b, err := c.Output()
		return string(b), err
	}, func() {})
	o.trovaProblemi()
	t.Log("tutto", time.Since(via))
	b, _ := json.MarshalIndent(o, "", " ")
	os.WriteFile(os.Getenv("SONAR_PX_FILE"), b, 0o600)
	for _, x := range o.Problemi {
		t.Log(x.Grave, x.Testo)
	}
	t.Log(o.Note)
}
