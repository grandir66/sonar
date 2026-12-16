package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Invio di una sessione a un sito. Serve un codice di autorizzazione: contiene l'indirizzo del sito e il segreto, quindi qui dentro non c'è nessun sito
// predefinito. Il codice sta solo in un file di questo computer, mai nelle sessioni, nelle esportazioni o nei messaggi.

type autorizzazione struct {
	Sito     string `json:"sito"`
	Segreto  string `json:"segreto"`
	Tecnico  string `json:"tecnico"`
	Computer string `json:"computer"`
}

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
	if err != nil || json.Unmarshal(b, &a) != nil || a.Sito == "" {
		return a, false, errors.New("the saved upload code cannot be read: enter it again")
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
	if z.StatusCode == 401 {
		return errors.New("this computer is not authorised to upload: the code is wrong or was revoked")
	}
	if z.StatusCode == 403 { // il sito è chiuso a chi non passa dalla sua VPN
		return fmt.Errorf("%s accepts uploads only through its VPN: connect the VPN and try again. The session is safe on this computer", a.host())
	}
	if z.StatusCode != 200 {
		var e struct{ Errore string }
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
	var chi struct{ Tecnico, Computer string }
	if err := a.domanda("GET", "/chi", nil, 15*time.Second, &chi); err != nil {
		return nil, err
	}
	a.Tecnico, a.Computer = taglia(chi.Tecnico, 60), taglia(chi.Computer, 60)
	b, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(f+".tmp", b, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(f+".tmp", f); err != nil {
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
