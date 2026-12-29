package embedding

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/go-i2p/go-i2p/lib/embedded"
)

// connectedRouter behaves like a router with connections: it reports the stop
// through Wait, but Stop itself only returns after Close.
type connectedRouter struct {
	embedded.EmbeddedRouter
	stopping, closed chan struct{}
	closeOnce        sync.Once
}

func (r *connectedRouter) Stop() error {
	close(r.stopping)
	<-r.closed
	return nil
}

func (r *connectedRouter) Wait() { <-r.stopping }

func (r *connectedRouter) Close() error {
	r.closeOnce.Do(func() { close(r.closed) })
	return nil
}

func TestStopEmbeddedRouterWithConnections(t *testing.T) {
	router := &connectedRouter{stopping: make(chan struct{}), closed: make(chan struct{})}
	defer router.Close()
	b := &Bridge{embeddedRouter: router}

	stopped := make(chan error, 1)
	go func() { stopped <- b.stopEmbeddedRouter(context.Background()) }()

	select {
	case err := <-stopped:
		if err != nil {
			t.Errorf("stopEmbeddedRouter() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stopEmbeddedRouter() did not return")
	}
}
