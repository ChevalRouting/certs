package certs

import (
	"net"
	"net/http"
	"sync"
)

type connection struct {
	generation uint64
	idle       bool
}

type connections struct {
	mu         sync.Mutex
	generation uint64
	open       map[net.Conn]*connection
}

func (c *connections) track(conn net.Conn, state http.ConnState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open == nil {
		c.open = map[net.Conn]*connection{}
	}

	switch state {
	case http.StateNew:
		c.open[conn] = &connection{generation: c.generation}
	case http.StateActive:
		if tracked, found := c.open[conn]; found {
			tracked.idle = false
		}
	case http.StateIdle:
		if tracked, found := c.open[conn]; found {
			tracked.idle = true
			c.closeStale(conn, tracked)
		}
	case http.StateHijacked, http.StateClosed:
		delete(c.open, conn)
	}
}

func (c *connections) rotate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	for conn, tracked := range c.open {
		c.closeStale(conn, tracked)
	}
}

func (c *connections) closeStale(conn net.Conn, tracked *connection) {
	if !tracked.idle || tracked.generation == c.generation {
		return
	}

	delete(c.open, conn)
	_ = conn.Close()
}
