package main

import (
	"log"
	"runtime/debug"
	"sync"
)

// squadra è un gruppo di lavori in parallelo. In Go un errore imprevisto in uno solo chiude tutto il programma, con la sessione dentro:
// qui lo si raccoglie, gli altri finiscono, e Wait lo ripropone a chi ha lanciato il gruppo.
type squadra struct {
	g      sync.WaitGroup
	mu     sync.Mutex
	caduta any
}

func (q *squadra) Go(f func()) {
	q.g.Go(func() {
		defer func() {
			if x := recover(); x != nil {
				log.Printf("%v\n%s", x, debug.Stack())
				q.mu.Lock()
				q.caduta = x
				q.mu.Unlock()
			}
		}()
		f()
	})
}

func (q *squadra) Wait() {
	q.g.Wait()
	if q.caduta != nil {
		panic(q.caduta)
	}
}
