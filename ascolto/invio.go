package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Invio di una sessione a un sito. Serve un codice di autorizzazione: contiene l'indirizzo del sito e il segreto, quindi qui dentro non c'è nessun sito
// predefinito. Il codice sta solo in un file di questo computer, mai nelle sessioni, nelle esportazioni o nei messaggi.
// Il codice da solo non basta: ogni richiesta è firmata con una chiave nata qui (firma.go), e il file è cifrato con l'identificativo della macchina,
// quindi copiato altrove non si apre. Non difende da chi comanda già questo computer.

// idMacchina: l'identificativo che il sistema dà a questo computer. Non esce mai da qui. Nelle prove si cambia.
var idMacchina = func() string {
	switch runtime.GOOS {
	case "darwin":
		b, _ := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
		_, t, _ := strings.Cut(string(b), `"IOPlatformUUID" = "`)
		t, _, _ = strings.Cut(t, `"`)
		return t
	case "windows":
		return guidWindows()
	}
	for _, f := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(f); err == nil && len(strings.TrimSpace(string(b))) > 16 {
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

type autorizzazione struct {
	Sito     string `json:"sito"`
	Segreto  string `json:"segreto"`
	Tecnico  string `json:"tecnico"`
	Computer string `json:"computer"`
	Seme     []byte `json:"seme"` // della chiave privata
}

// cifra: la chiave che chiude il file, ricavata da questa macchina.
func cifra() (cipher.AEAD, error) {
	m := idMacchina()
	if m == "" {
		return nil, errors.New("this computer has no readable identifier, so it cannot be authorised")
	}
	h := sha256.Sum256([]byte("sonar upload\n" + m))
	b, err := aes.NewCipher(h[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (a autorizzazione) salva(f string) error {
	g, err := cifra()
	if err != nil {
		return err
	}
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	n := make([]byte, g.NonceSize())
	rand.Read(n)
	if b, err = json.Marshal(map[string][]byte{"chiuso": g.Seal(n, n, b, nil)}); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(f+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(f+".tmp", f)
}

func semeNuovo() []byte { b := make([]byte, ed25519.SeedSize); rand.Read(b); return b }

// fileInvio: fra le impostazioni dell'utente. Nelle prove si cambia.
var fileInvio = func() (string, error) {
	d, err := os.UserConfigDir()
	return filepath.Join(d, "Sonar", "upload.json"), err
}

func leggiCodice(t string) (a autorizzazione, err error) {
	male := errors.New("this is not a valid code: copy it whole, from SONAR- to the end")
	p, ok := strings.CutPrefix(strings.Join(strings.Fields(t), ""), "SONAR-")
	if !ok {
		return a, male
	}
	b, err := base64.RawURLEncoding.DecodeString(p)
	var x struct{ U, K string }
	if err != nil || json.Unmarshal(b, &x) != nil || len(x.K) < 32 {
		return a, male
	}
	u, err := url.Parse(x.U)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Scheme != "https" && !(u.Scheme == "http" && u.Hostname() == "127.0.0.1") {
		return a, male
	}
	return autorizzazione{Sito: strings.TrimRight(x.U, "/"), Segreto: x.K}, nil
}

func autorizzato() (a autorizzazione, ok bool, err error) {
	f, err := fileInvio()
	if err != nil {
		return a, false, err
	}
	b, err := os.ReadFile(f)
	if errors.Is(err, fs.ErrNotExist) {
		return a, false, nil
	}
	var x struct{ Chiuso []byte }
	if err != nil || json.Unmarshal(b, &x) != nil {
		return a, false, errors.New("the saved upload code cannot be read: enter it again")
	}
	if x.Chiuso == nil { // salvato in chiaro dalla 0.16.0: si chiude adesso
		if json.Unmarshal(b, &a) != nil || a.Sito == "" {
			return autorizzazione{}, false, errors.New("the saved upload code cannot be read: enter it again")
		}
		a.Seme = semeNuovo()
		if err := a.salva(f); err != nil {
			return autorizzazione{}, false, err
		}
		return a, true, nil
	}
	g, err := cifra()
	if err != nil {
		return a, false, err
	}
	if len(x.Chiuso) > g.NonceSize() {
		b, err = g.Open(nil, x.Chiuso[:g.NonceSize()], x.Chiuso[g.NonceSize():], nil)
	}
	if err != nil || json.Unmarshal(b, &a) != nil || a.Sito == "" || len(a.Seme) != ed25519.SeedSize {
		return autorizzazione{}, false, errors.New("the saved upload code belongs to another computer: ask for a new one")
	}
	return a, true, nil
}

func (a autorizzazione) host() string {
	u, err := url.Parse(a.Sito)
	if err != nil {
		return ""
	}
	return u.Host
}

// domanda fa una richiesta al sito. Niente rimandi altrove: porterebbero via il codice.
func (a autorizzazione) domanda(metodo, via string, corpo []byte, attesa time.Duration, x any) error {
	ctx, basta := context.WithTimeout(context.Background(), attesa)
	defer basta()
	r, err := http.NewRequestWithContext(ctx, metodo, a.Sito+via, bytes.NewReader(corpo))
	if err != nil {
		return err
	}
	r.Header.Set("Authorization", "Bearer "+a.Segreto)
	r.Header.Set("User-Agent", "Sonar")
	for k, v := range firmaRichiesta(ed25519.NewKeyFromSeed(a.Seme), metodo, via, corpo, time.Now()) {
		r.Header.Set(k, v)
	}
	if n, err := os.Hostname(); err == nil {
		r.Header.Set(testaNome, url.QueryEscape(taglia(n, 60)))
	}
	k := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	z, err := k.Do(r)
	if err != nil {
		return fmt.Errorf("%s does not answer: check the VPN and the Internet connection, then try again. The session is safe on this computer", a.host())
	}
	defer z.Body.Close()
	b, err := io.ReadAll(io.LimitReader(z.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("%s stopped answering: try again", a.host())
	}
	if z.StatusCode == 403 { // il sito è chiuso a chi non passa dalla sua VPN
		return fmt.Errorf("%s accepts uploads only through its VPN: connect the VPN and try again. The session is safe on this computer", a.host())
	}
	if z.StatusCode != 200 {
		var e struct{ Errore string }
		if z.StatusCode == 401 && json.Unmarshal(b, &e) != nil {
			return errors.New("this computer is not authorised to upload")
		}
		if json.Unmarshal(b, &e) == nil && e.Errore != "" {
			return fmt.Errorf("%s: %s", a.host(), taglia(e.Errore, 200))
		}
		return fmt.Errorf("%s answered with error %d: try again later", a.host(), z.StatusCode)
	}
	if json.Unmarshal(b, x) != nil {
		return fmt.Errorf("%s gave an unexpected answer", a.host())
	}
	return nil
}

func statoInvio() (any, error) {
	a, ok, err := autorizzato()
	return map[string]any{"attivo": ok, "dove": a.host(), "tecnico": a.Tecnico, "computer": a.Computer}, err
}

// autorizza prova il codice col sito prima di salvarlo. Vuoto: si toglie.
func autorizza(t string) (any, error) {
	f, err := fileInvio()
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(t) == "" {
		if err := os.Remove(f); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		return statoInvio()
	}
	a, err := leggiCodice(t)
	if err != nil {
		return nil, err
	}
	a.Seme = semeNuovo()
	if v, ok, _ := autorizzato(); ok && v.Segreto == a.Segreto {
		a.Seme = v.Seme // lo stesso codice rimesso qui: il sito conosce già questa chiave
	}
	var chi struct{ Tecnico, Computer string }
	if err := a.domanda("GET", "/chi", nil, 15*time.Second, &chi); err != nil {
		return nil, err
	}
	a.Tecnico, a.Computer = taglia(chi.Tecnico, 60), taglia(chi.Computer, 60)
	if err := a.salva(f); err != nil {
		return nil, err
	}
	return statoInvio()
}

func serveCodice() (autorizzazione, error) {
	a, ok, err := autorizzato()
	if err == nil && !ok {
		err = errors.New("this computer is not authorised to upload")
	}
	return a, err
}

func cercaClienti(q string) (any, error) {
	a, err := serveCodice()
	if err != nil {
		return nil, err
	}
	b, _ := json.Marshal(map[string]string{"cerca": taglia(q, 80)})
	var x struct {
		Clienti []struct {
			Codice string   `json:"codice"`
			Nome   string   `json:"nome"`
			Sedi   []string `json:"sedi"`
		} `json:"clienti"`
	}
	err = a.domanda("POST", "/clienti", b, 15*time.Second, &x)
	return x, err
}

// invia manda la sessione aperta, com'è nel suo file.
func (s *sessione) invia(cliente, sede string) (any, error) {
	a, err := serveCodice()
	if err != nil {
		return nil, err
	}
	s.Lock()
	if s.vivo() || s.inControllo() {
		s.Unlock()
		return nil, errors.New("stop listening, and wait for the scans to finish, before uploading")
	}
	s.stato.Lock()
	vuota := s.stato.S.Mac.n() == 0
	s.stato.Unlock()
	if vuota {
		s.Unlock()
		return nil, errors.New("there is nothing to upload yet")
	}
	js, err := s.stato.json()
	s.Unlock()
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(map[string]any{"cliente": cliente, "sede": sede, "sessione": json.RawMessage(js)})
	if err != nil {
		return nil, err
	}
	var z bytes.Buffer
	g := gzip.NewWriter(&z)
	g.Write(b)
	if err := g.Close(); err != nil {
		return nil, err
	}
	var x struct {
		ID     string `json:"id"`
		Doppia bool   `json:"doppia"`
	}
	if err := a.domanda("POST", "/carica", z.Bytes(), 3*time.Minute, &x); err != nil {
		return nil, err
	}
	if x.ID == "" {
		return nil, fmt.Errorf("%s did not confirm the upload: try again", a.host())
	}
	return map[string]any{"doppia": x.Doppia, "dove": a.host()}, nil
}
