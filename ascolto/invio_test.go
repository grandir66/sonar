package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func codiceDiProva(u string) string {
	return "SONAR-" + base64.RawURLEncoding.EncodeToString([]byte(`{"u":"`+u+`","k":"`+strings.Repeat("k", 43)+`"}`))
}

func TestCodiceDiInvio(t *testing.T) {
	for c, va := range map[string]bool{
		codiceDiProva("https://site.example/in/"): true, " " + codiceDiProva("https://site.example/in")[:20] + "\n" + codiceDiProva("https://site.example/in")[20:]: true, // incollato su due righe
		codiceDiProva("http://site.example/in"): false, codiceDiProva("https://a:b@site.example"): false, codiceDiProva("file:///etc"): false, "SONAR-": false, "ciao": false,
	} {
		if _, err := leggiCodice(c); (err == nil) != va {
			t.Error(c, err)
		}
	}
}

func TestAutorizza(t *testing.T) {
	f := filepath.Join(t.TempDir(), "Sonar", "upload.json")
	prima := fileInvio
	fileInvio = func() (string, error) { return f, nil }
	defer func() { fileInvio = prima }()
	risposta, altrove := 401, 0
	via := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { altrove++ }))
	defer via.Close()
	sito := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("k", 43) {
			t.Error("codice non mandato")
		}
		w.Header().Set("Location", via.URL)
		w.WriteHeader(risposta)
		w.Write([]byte(`{"tecnico":"Ann","computer":"Laptop"}`))
	}))
	defer sito.Close()
	c := codiceDiProva(sito.URL)
	for _, risposta = range []int{401, 403, 302, 500} { // rifiutato, fuori dalla VPN, rimandato altrove, guasto: non si salva
		if _, err := autorizza(c); err == nil {
			t.Error(risposta)
		}
		if _, err := os.Stat(f); err == nil {
			t.Error("salvato un codice mai accettato")
		}
	}
	if altrove != 0 {
		t.Error("il codice ha seguito un rimando")
	}
	risposta = 200
	if x, err := autorizza(c); err != nil || x.(map[string]any)["tecnico"] != "Ann" {
		t.Fatal(x, err)
	}
	if i, err := os.Stat(f); err != nil || !suWin && i.Mode().Perm() != 0o600 {
		t.Error(i, err)
	}
	if _, err := autorizza(""); err != nil {
		t.Error(err)
	}
	if _, ok, _ := autorizzato(); ok {
		t.Error("codice non tolto")
	}
}
