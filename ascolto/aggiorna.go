package main

// Aggiornamento: Sonar chiede qual è l'ultima versione e, se lo si conferma, la scarica, ne controlla l'impronta e si sostituisce.
// Non parte mai da solo: solo dal suo pulsante. La copia col marchio, se la postazione è registrata, chiede al sito delle scansioni
// (con la stessa firma degli invii); le altre a GitHub, dove sta la copia pubblica.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// versioneSonar la scrive chi costruisce (-ldflags -X main.versioneSonar=…).
var versioneSonar = "dev"

const (
	rilasciGitHub = "https://api.github.com/repos/grandir66/sonar/releases/latest"
	scaricoMax    = 200 << 20
)

type novita struct {
	Attuale  string `json:"attuale"`
	Ultima   string `json:"ultima"`
	Fonte    string `json:"fonte"`
	Nuova    bool   `json:"nuova"`
	Nota     string `json:"nota,omitempty"`
	file     string
	indirizz string            // GitHub: da dove si scarica
	somme    map[string]string // file → sha256
	sito     *autorizzazione
}

// piuNuova: a è una versione più alta di b. Ciò che non si legge come numero vale zero.
func piuNuova(a, b string) bool {
	n := func(s string) [3]int {
		var x [3]int
		for i, p := range strings.SplitN(strings.TrimPrefix(strings.TrimSpace(s), "v"), ".", 3) {
			x[i], _ = strconv.Atoi(p)
		}
		return x
	}
	x, y := n(a), n(b)
	for i := range x {
		if x[i] != y[i] {
			return x[i] > y[i]
		}
	}
	return false
}

func fileMio() string {
	switch runtime.GOOS {
	case "darwin":
		return "Sonar-mac.zip"
	case "windows":
		return "sonar-windows-amd64.exe"
	}
	return "sonar-linux-" + runtime.GOARCH
}

func prendi(ctx context.Context, u string, max int64) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("User-Agent", "Sonar")
	z, err := http.DefaultClient.Do(r)
	if err != nil {
		return nil, errors.New("the update server does not answer: check the Internet connection")
	}
	defer z.Body.Close()
	if z.StatusCode != 200 {
		return nil, fmt.Errorf("the update server answered with error %d: try again later", z.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(z.Body, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("the download did not finish: try again")
	}
	return b, nil
}

// dalSito fa una richiesta firmata al sito delle scansioni e restituisce il corpo così com'è.
func (a autorizzazione) dalSito(ctx context.Context, via string, max int64) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, "GET", a.Sito+via, nil)
	if err != nil {
		return nil, err
	}
	r.Header.Set("Authorization", "Bearer "+a.Segreto)
	r.Header.Set("User-Agent", "Sonar")
	for k, v := range firmaRichiesta(ed25519.NewKeyFromSeed(a.Seme), "GET", via, nil, time.Now()) {
		r.Header.Set(k, v)
	}
	k := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	z, err := k.Do(r)
	if err != nil {
		return nil, fmt.Errorf("%s does not answer: connect the VPN, then try again", a.host())
	}
	defer z.Body.Close()
	if z.StatusCode == 403 {
		return nil, fmt.Errorf("%s answers only through its VPN: connect the VPN and try again", a.host())
	}
	if z.StatusCode == 404 {
		return nil, fmt.Errorf("%s does not offer updates yet", a.host())
	}
	if z.StatusCode != 200 {
		return nil, fmt.Errorf("%s answered with error %d", a.host(), z.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(z.Body, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("the download did not finish: try again")
	}
	return b, nil
}

// cercaNovita chiede l'ultima versione. Trasmette: solo quando lo si chiede col pulsante.
func cercaNovita() (*novita, error) {
	ctx, basta := context.WithTimeout(context.Background(), 20*time.Second)
	defer basta()
	n := &novita{Attuale: versioneSonar, file: fileMio()}
	if len(marchio) > 0 {
		if a, ok, _ := autorizzato(); ok {
			b, err := a.dalSito(ctx, "/versione", 1<<20)
			if err != nil {
				return nil, err
			}
			var x struct {
				Versione string
				File     map[string]string
			}
			if json.Unmarshal(b, &x) != nil || x.Versione == "" {
				return nil, fmt.Errorf("%s gave an unexpected answer", a.host())
			}
			n.Ultima, n.Fonte, n.somme, n.sito = x.Versione, a.host(), x.File, &a
			n.Nuova = piuNuova(n.Ultima, n.Attuale)
			return n, nil
		}
		n.Nota = "This computer is not registered, so the answer comes from the public copy on GitHub, without the company logo. Register it to get the company copy."
	}
	b, err := prendi(ctx, rilasciGitHub, 4<<20)
	if err != nil {
		return nil, err
	}
	var x struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if json.Unmarshal(b, &x) != nil || x.Tag == "" {
		return nil, errors.New("GitHub gave an unexpected answer")
	}
	n.Ultima, n.Fonte = strings.TrimPrefix(x.Tag, "v"), "GitHub"
	n.Nuova = piuNuova(n.Ultima, n.Attuale)
	somme := ""
	for _, a := range x.Assets {
		if !strings.HasPrefix(a.URL, "https://github.com/grandir66/sonar/releases/download/") {
			continue
		}
		switch a.Name {
		case n.file:
			n.indirizz = a.URL
		case "SHA256SUMS":
			somme = a.URL
		}
	}
	if n.Nuova && n.indirizz != "" && somme != "" {
		s, err := prendi(ctx, somme, 1<<16)
		if err != nil {
			return nil, err
		}
		n.somme = map[string]string{}
		for _, r := range strings.Split(string(s), "\n") {
			if f := strings.Fields(r); len(f) == 2 {
				n.somme[strings.TrimPrefix(f[1], "*")] = f[0]
			}
		}
	}
	return n, nil
}

// installaNovita scarica l'ultima versione, ne controlla l'impronta e la mette al posto di quella in uso.
func installaNovita() (map[string]string, error) {
	n, err := cercaNovita()
	if err != nil {
		return nil, err
	}
	if !n.Nuova {
		return nil, errors.New("this is already the latest version")
	}
	attesa := strings.ToLower(n.somme[n.file])
	if len(attesa) != 64 {
		return nil, errors.New("the update has no checksum to verify it: download it by hand")
	}
	io2, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if io2, err = filepath.EvalSymlinks(io2); err != nil {
		return nil, err
	}
	ctx, basta := context.WithTimeout(context.Background(), 10*time.Minute)
	defer basta()
	var b []byte
	if n.sito != nil {
		b, err = n.sito.dalSito(ctx, "/programma/"+n.file, scaricoMax)
	} else {
		b, err = prendi(ctx, n.indirizz, scaricoMax)
	}
	if err != nil {
		return nil, err
	}
	if h := sha256.Sum256(b); hex.EncodeToString(h[:]) != attesa {
		return nil, errors.New("the downloaded file does not match its checksum: nothing was installed")
	}
	if runtime.GOOS == "darwin" {
		err = sostituisciApp(io2, b)
	} else {
		err = sostituisciFile(io2, b)
	}
	if err != nil {
		return nil, err
	}
	return map[string]string{"versione": n.Ultima, "fonte": n.Fonte}, nil
}

// sostituisciFile: il programma nuovo prende il posto di quello in uso. Su Windows un file in uso si può rinominare ma non riscrivere.
func sostituisciFile(io2 string, b []byte) error {
	nuovo, vecchio := io2+".new", io2+".old"
	if err := os.WriteFile(nuovo, b, 0o755); err != nil {
		return fmt.Errorf("cannot write next to the program (%s): move Sonar to a folder of yours, or download the update by hand", filepath.Dir(io2))
	}
	os.Remove(vecchio)
	if err := os.Rename(io2, vecchio); err != nil {
		os.Remove(nuovo)
		return err
	}
	if err := os.Rename(nuovo, io2); err != nil {
		os.Rename(vecchio, io2)
		return err
	}
	if runtime.GOOS != "windows" {
		os.Remove(vecchio)
	}
	return nil
}

// sostituisciApp: su Mac il motore sta in Sonar.app/Contents/MacOS; si apre lo zip accanto all'app e si scambiano le due cartelle.
func sostituisciApp(io2 string, b []byte) error {
	app := filepath.Dir(filepath.Dir(filepath.Dir(io2)))
	if !strings.HasSuffix(app, ".app") {
		return errors.New("this copy is not running from Sonar.app: download the update by hand")
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return errors.New("the update is not a readable archive: nothing was installed")
	}
	dir, err := os.MkdirTemp(filepath.Dir(app), ".sonar-update-")
	if err != nil {
		return fmt.Errorf("cannot write in %s: drag the new Sonar there by hand", filepath.Dir(app))
	}
	defer os.RemoveAll(dir)
	for _, f := range z.File {
		p := filepath.Join(dir, filepath.FromSlash(f.Name))
		if !strings.HasPrefix(f.Name, "Sonar.app/") || !strings.HasPrefix(p, dir+string(os.PathSeparator)) || f.Mode()&os.ModeSymlink != 0 {
			return errors.New("the update contains something unexpected: nothing was installed")
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(p, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		r, err := f.Open()
		if err != nil {
			return err
		}
		w, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, f.Mode().Perm()|0o600)
		if err == nil {
			_, err = io.Copy(w, io.LimitReader(r, scaricoMax))
			if e := w.Close(); err == nil {
				err = e
			}
		}
		r.Close()
		if err != nil {
			return err
		}
	}
	nuova := filepath.Join(dir, "Sonar.app")
	if _, err := os.Stat(filepath.Join(nuova, "Contents", "MacOS", "engine")); err != nil {
		return errors.New("the update is incomplete: nothing was installed")
	}
	vecchia := filepath.Join(dir, "old.app")
	if err := os.Rename(app, vecchia); err != nil {
		return fmt.Errorf("cannot replace %s: drag the new Sonar there by hand", app)
	}
	if err := os.Rename(nuova, app); err != nil {
		os.Rename(vecchia, app)
		return err
	}
	return nil
}
