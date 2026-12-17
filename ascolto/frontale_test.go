package main

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
)

func conPorte(nomi ...string) *switchLetto {
	x := &switchLetto{}
	for i, n := range nomi {
		x.Porte = append(x.Porte, portaSwitch{I: i + 1, Nome: n})
	}
	return x
}

func TestPreseDaiNomi(t *testing.T) {
	fila := func(f string, n int) (l []string) {
		for i := 1; i <= n; i++ {
			l = append(l, fmt.Sprintf(f, i))
		}
		return
	}
	for nome, c := range map[string]struct {
		porte []string
		vuole map[string]int
	}{
		"UniFi 48":    {append(fila("0/%d", 52), "CPU Interface:  5/1", "3/1", "3/2"), map[string]int{"0/": 48, "0/ uplink": 4}},
		"tutta fibra": {fila("0/%d", 32), map[string]int{"0/": 32}},
		"MikroTik":    {[]string{"lo", "ether1", "ether2", "sfp-sfpplus1", "sfp28-1", "sfp28-2", "qsfp28-1-1", "BR_IN", "VL_2_UFFICI", "bond1", "wireguard1"}, map[string]int{"ether": 2, "sfp-sfpplus": 1, "sfp28-": 2, "qsfp28-1-": 1}},
		"Cisco":       {append(fila("Gi1/0/%d", 24), "Te1/1/1", "Te1/1/2", "Vl10", "Po1", "Nu0"), map[string]int{"Gi1/0/": 24, "Te1/1/": 2}},
		"gateway":     {[]string{"eth0", "eth1", "eth0.11", "switch0", "enP2p1s0v3", "dummy0", "br0"}, map[string]int{"eth": 2}},
		"numeri":      {fila("%d", 8), map[string]int{"": 8}},
		"niente":      {[]string{"lo", "ether1", "tunnel"}, map[string]int{}},
	} {
		ha := map[string]int{}
		for _, p := range conPorte(c.porte...).prese() {
			ha[p.Gruppo]++
		}
		if fmt.Sprint(ha) != fmt.Sprint(c.vuole) {
			t.Errorf("%s: %v, atteso %v", nome, ha, c.vuole)
		}
	}
	x := conPorte("1", "2", "3")
	x.Porte[2].Tipo = 135 // il nome è un numero, ma è una VLAN
	uguale(t, len(x.prese()), 2)
}

func TestExcelSiApre(t *testing.T) {
	b, err := excel([]foglio{{"SW/uno [a]", [][]string{titoliCablaggio, {"0/1", "=1+1 <b>&", "in use", "1000", "10", "\x01x", "", "", "", "", "", "", "", ""}}, largheCablaggio}, {"sw-uno -a-", [][]string{titoliCablaggio}, largheCablaggio}})
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	var nomi []string
	for _, f := range z.File {
		nomi = append(nomi, f.Name)
		r, _ := f.Open()
		q, _ := io.ReadAll(r)
		for d := xml.NewDecoder(bytes.NewReader(q)); ; {
			if _, err := d.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatal(f.Name, err)
			}
		}
		if strings.Contains(string(q), "<f>") {
			t.Error("un nome preso dalla rete non diventa una formula")
		}
		if f.Name == "xl/workbook.xml" && (!strings.Contains(string(q), `"SW-uno -a-"`) || !strings.Contains(string(q), `"sw-uno -a- 2"`)) {
			t.Error("nomi dei fogli", string(q))
		}
	}
	if !slices.Contains(nomi, "[Content_Types].xml") {
		t.Error(nomi)
	}
}
