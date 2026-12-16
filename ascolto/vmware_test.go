package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func ogg(id string, voci ...string) string {
	b := "<objects><obj type=\"X\">" + id + "</obj>"
	for i := 0; i < len(voci); i += 2 {
		n, t, si := strings.Cut(voci[i], "@")
		if si {
			t = ` xsi:type="` + t + `"`
		}
		b += "<propSet><name>" + n + "</name><val" + t + ">" + voci[i+1] + "</val></propSet>"
	}
	return b + "</objects>"
}

// Un vCenter finto: la forma delle risposte è quella vera, i nomi sono inventati.
var risposteVM = map[string]string{
	"HostSystem": ogg("host-1", "name", "esx-01", "runtime.connectionState", "connected",
		"summary.hardware", "<vendor>Example</vendor><model>R650</model><otherIdentifyingInfo><identifierValue>SN123</identifierValue><identifierType><key>ServiceTag</key></identifierType></otherIdentifyingInfo><memorySize>1000</memorySize><cpuModel>Example  CPU</cpuModel><cpuMhz>1000</cpuMhz><numCpuPkgs>1</numCpuPkgs><numCpuCores>10</numCpuCores>",
		"summary.quickStats", "<overallCpuUsage>2500</overallCpuUsage><uptime>86400</uptime>", "config.product", "<version>7.0.3</version><build>1</build>",
		"runtime.healthSystemRuntime", "<systemHealthInfo><numericSensorInfo><name>Fan 3</name><healthState><key>Red</key></healthState><sensorType>fan</sensorType></numericSensorInfo><numericSensorInfo><name>CPU 1 Temp</name><healthState><key>green</key></healthState><currentReading>4500</currentReading><unitModifier>-2</unitModifier><sensorType>temperature</sensorType></numericSensorInfo></systemHealthInfo>",
		"config.network", "<vswitch><name>vSwitch0</name><pnic>k0</pnic><pnic>k1</pnic></vswitch><portgroup><spec><name>Servers</name><vlanId>10</vlanId><vswitchName>vSwitch0</vswitchName></spec></portgroup><pnic><key>k0</key><device>vmnic0</device><mac>AA:BB:CC:00:00:01</mac><linkSpeed><speedMb>10000</speedMb></linkSpeed></pnic><pnic><key>k1</key><device>vmnic1</device><mac>AA:BB:CC:00:00:02</mac><linkSpeed><speedMb>10000</speedMb></linkSpeed></pnic><vnic><portgroup>Servers</portgroup><spec><ip><ipAddress>10.10.10.5</ipAddress></ip><mac>AA:BB:CC:00:00:03</mac></spec></vnic>",
		"config.storageDevice.multipathInfo", "<lun><path><state>dead</state></path><path><state>active</state></path></lun>"),
	"VirtualMachine": ogg("vm-103", "name", "ERP%2f01", "config.version", "vmx-11", "runtime.powerState", "poweredOn", "runtime.connectionState", "connected", "runtime.host", "host-1",
		"guest.toolsRunningStatus", "guestToolsNotRunning", "guest.guestFullName", "Microsoft Windows Server 2019 (64-bit)",
		"config.hardware", `<numCPU>8</numCPU><memoryMB>1024</memoryMB><device xsi:type="VirtualDisk"><deviceInfo><label>Hard disk 1</label></deviceInfo><backing xsi:type="VirtualDiskFlatVer2BackingInfo"><fileName>[SAN 01] ERP/ERP-000002.vmdk</fileName></backing><capacityInKB>1024</capacityInKB></device><device xsi:type="VirtualVmxnet3"><deviceInfo><label>Network adapter 1</label></deviceInfo><backing xsi:type="VirtualEthernetCardNetworkBackingInfo"><deviceName>Servers</deviceName></backing><macAddress>00:50:56:00:00:13</macAddress></device>`,
		"guest.net", "<GuestNicInfo><ipAddress>10.10.10.13</ipAddress><ipAddress>fe80::1</ipAddress><macAddress>00:50:56:00:00:13</macAddress></GuestNicInfo>",
		"guest.disk", `<GuestDiskInfo><diskPath>C:\</diskPath><capacity>100</capacity><freeSpace>4</freeSpace></GuestDiskInfo>`,
		"snapshot", "<rootSnapshotList><createTime>2026-06-01T10:00:00Z</createTime><childSnapshotList><createTime>2026-06-02T10:00:00.5Z</createTime></childSnapshotList></rootSnapshotList>") +
		ogg("vm-9", "name", "vCLS-1234"),
	"Datastore":              ogg("ds-1", "summary", "<name>SAN 01</name><type>VMFS</type><capacity>100</capacity><freeSpace>4</freeSpace><accessible>true</accessible>", "host", "<DatastoreHostMount><key>host-1</key></DatastoreHostMount>"),
	"ClusterComputeResource": ogg("cl-1", "name", "EXAMPLE", "configuration", "<dasConfig><enabled>true</enabled></dasConfig>", "host", "<ManagedObjectReference>host-1</ManagedObjectReference>"),
	"Folder":                 ogg("group-d1", "triggeredAlarmState", "<AlarmState><entity>vm-103</entity><alarm>alarm-7</alarm><overallStatus>red</overallStatus></AlarmState>"),
	"Alarm":                  ogg("alarm-7", "info.name", "Virtual machine CPU usage"),
	"LicenseManager":         ogg("LicenseManager", "licenses", "<LicenseManagerLicenseInfo><licenseKey>NONSIVEDE</licenseKey><name>Evaluation Mode</name></LicenseManagerLicenseInfo>"),
}

func TestVMwareLettura(t *testing.T) {
	uscito := false
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		x, err := leggiRami(strings.NewReader(string(b)))
		if err != nil || r.URL.Path != "/sdk" {
			t.Error(err, r.URL.Path)
			return
		}
		m := x.di("Envelope.Body").figli[0]
		manda := func(c string) {
			fmt.Fprintf(w, `<e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><e:Body>%s</e:Body></e:Envelope>`, c)
		}
		ok := func(c string) {
			manda("<" + m.nome + "Response><returnval>" + c + "</returnval></" + m.nome + "Response>")
		}
		switch m.nome {
		case "RetrieveServiceContent":
			ok("<rootFolder>group-d1</rootFolder><propertyCollector>pc</propertyCollector><viewManager>vm</viewManager><about><name>VMware vCenter Server</name><version>8.0.3</version><build>5</build><apiType>VirtualCenter</apiType><apiVersion>8.0.3.0</apiVersion></about><sessionManager>sm</sessionManager><licenseManager>LicenseManager</licenseManager>")
		case "Login":
			if m.di("password").testo != parolaFinta {
				w.WriteHeader(500)
				manda(`<e:Fault><faultstring>Cannot complete login</faultstring><detail><InvalidLoginFault/></detail></e:Fault>`)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "vmware_soap_session", Value: "x"})
			ok("")
		case "CreateContainerView":
			ok("view")
		case "RetrievePropertiesEx":
			if _, err := r.Cookie("vmware_soap_session"); err != nil {
				t.Error("manca il biscotto")
			}
			ok(risposteVM[m.di("specSet.propSet.type").testo])
		case "Logout":
			uscito = true
			ok("")
		default:
			t.Error("chiamata non prevista, deve solo leggere:", m.nome)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL)
	c := nuovoClienteVM(u.Hostname(), u.Port(), improntaDi(s.Certificate()))
	if err := c.entra(t.Context(), "utente", "sbagliata"); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatal(err)
	}
	if err := c.entra(t.Context(), "utente", parolaFinta); err != nil {
		t.Fatal(err)
	}
	o, err := leggiVMware(t.Context(), c, func(int, int) {})
	if err != nil {
		t.Fatal(err)
	}
	c.esci()
	if !uscito {
		t.Error("la sessione va chiusa")
	}
	o.Ora = 1791100000
	o.trovaProblemi()
	n, v := o.Nodi[0], o.Macchine[0]
	if n.Uso != 25 || n.Seriale != "SN123" || n.Cpu != "Example CPU" || n.Temperature[0].Gradi != 45 || n.Gruppo != "EXAMPLE" || len(n.Mac) != 3 {
		t.Errorf("host: %+v", n)
	}
	if len(o.Macchine) != 1 || v.Nome != "ERP/01" || v.Dischi[0].Dove != "SAN 01" || v.Dischi[0].Byte != 1<<20 || v.Foto != 2 || v.Schede[0].Vlan != 10 || !slices.Equal(v.Schede[0].IP, []string{"10.10.10.13"}) {
		t.Errorf("macchina: %+v", v)
	}
	if r := o.Reti[0]; r.Velocita != "2 × 10 Gbit/s" || r.Indirizzo != "10.10.10.5" || !slices.Equal(r.Vlan, []int{10}) {
		t.Errorf("rete: %+v", r)
	}
	b, _ := json.Marshal(o)
	if strings.Contains(string(b), "NONSIVEDE") || strings.Contains(string(b), parolaFinta) {
		t.Error("nella sessione è finito un segreto")
	}
	p, _ := json.Marshal(o.Problemi)
	for _, x := range []string{"ESXi 7.0.3 no longer", "hardware alert, Fan 3", "1 dead path", "evaluation", "VMware alarm on ERP/01: Virtual machine CPU usage", "Tools not running on 1 machine: ERP/01",
		"older than ESXi 6.7", `C:\\ 96%`, "older than 7 days", "Storage esx-01, SAN 01 is 96% full"} {
		if !strings.Contains(string(p), x) {
			t.Errorf("manca «%s» in %s", x, p)
		}
	}
}

// Contro vcsim o un VMware di prova: SONAR_VM_PROVA=utente:password@indirizzo:porta, SONAR_PX_FILE=dove salvare.
func TestVMwareVero(t *testing.T) {
	u, err := url.Parse("https://" + os.Getenv("SONAR_VM_PROVA"))
	if err != nil || u.User == nil {
		t.Skip("serve un VMware di prova")
	}
	via := time.Now()
	i, err := improntaPx(context.Background(), u.Hostname(), u.Port(), false)
	if err != nil {
		t.Fatal(err)
	}
	c := nuovoClienteVM(u.Hostname(), u.Port(), i.Tls)
	pw, _ := u.User.Password()
	if err := c.entra(t.Context(), u.User.Username(), pw); err != nil {
		t.Fatal(err)
	}
	defer c.esci()
	o, err := leggiVMware(t.Context(), c, func(int, int) {})
	if err != nil {
		t.Fatal(err)
	}
	o.Ora, o.Indirizzo = float64(time.Now().Unix()), net.JoinHostPort(u.Hostname(), u.Port())
	o.trovaProblemi()
	t.Log(time.Since(via), o.Nome, len(o.Nodi), len(o.Macchine), o.Note, o.Licenze)
	for _, x := range o.Problemi {
		t.Log(x.Grave, x.Testo)
	}
	b, _ := json.MarshalIndent(o, "", " ")
	os.WriteFile(os.Getenv("SONAR_PX_FILE"), b, 0o600)
}
