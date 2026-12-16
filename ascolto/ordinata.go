package main

import (
	"bytes"
	"encoding/json"
	"errors"
)

// ordinata è una mappa che ricorda l'ordine d'arrivo: serve per i pari merito e per salvare file sempre uguali.
type ordinata[V any] struct {
	chiavi []string
	m      map[string]V
}

func nuova[V any]() *ordinata[V] { return &ordinata[V]{m: map[string]V{}} }

func (o *ordinata[V]) ha(k string) bool { _, ok := o.prendi(k); return ok }

func (o *ordinata[V]) prendi(k string) (V, bool) {
	if o == nil {
		var z V
		return z, false
	}
	v, ok := o.m[k]
	return v, ok
}

func (o *ordinata[V]) di(k string) V { v, _ := o.prendi(k); return v }

func (o *ordinata[V]) metti(k string, v V) {
	if _, ok := o.m[k]; !ok {
		o.chiavi = append(o.chiavi, k)
	}
	o.m[k] = v
}

func (o *ordinata[V]) n() int {
	if o == nil {
		return 0
	}
	return len(o.chiavi)
}

func (o *ordinata[V]) tutte() []string {
	if o == nil {
		return nil
	}
	return o.chiavi
}

func (o *ordinata[V]) copia() *ordinata[V] {
	c := nuova[V]()
	for _, k := range o.tutte() {
		c.metti(k, o.m[k])
	}
	return c
}

func (o *ordinata[V]) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, k := range o.tutte() {
		if i > 0 {
			b.WriteByte(',')
		}
		x, err := json.Marshal(k)
		if err != nil {
			return nil, err
		}
		b.Write(x)
		b.WriteByte(':')
		if x, err = json.Marshal(o.m[k]); err != nil {
			return nil, err
		}
		b.Write(x)
	}
	b.WriteByte('}')
	return b.Bytes(), nil
}

func (o *ordinata[V]) UnmarshalJSON(d []byte) error {
	o.chiavi, o.m = nil, map[string]V{}
	dec := json.NewDecoder(bytes.NewReader(d))
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t != json.Delim('{') {
		return errors.New("atteso un oggetto")
	}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return err
		}
		var v V
		if err := dec.Decode(&v); err != nil {
			return err
		}
		o.metti(k.(string), v)
	}
	return nil
}
