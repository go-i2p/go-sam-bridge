package i2cp

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	go_i2cp "github.com/go-i2p/go-i2cp"

	"github.com/go-i2p/go-sam-bridge/lib/handler"
)

const testWait = 20 * time.Second

// testRouter is an I2CP router that can close its connections and not answer.
type testRouter struct {
	net.Listener

	mu     sync.Mutex
	conns  []net.Conn
	status []byte // SessionStatus for CreateSession, or nil for no answer
	silent bool
}

var testCreated = []byte{0, 1, 1}

func newTestRouter(t *testing.T) (*testRouter, *Client) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &testRouter{Listener: l, status: testCreated}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			r.mu.Lock()
			r.conns = append(r.conns, c)
			r.mu.Unlock()
			go r.serve(c)
		}
	}()
	c := NewClient(&ClientConfig{RouterAddr: l.Addr().String(), ConnectTimeout: time.Minute, SessionTimeout: time.Minute})
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Close()
		l.Close()
		r.cut()
	})
	return r, c
}

func (r *testRouter) serve(c net.Conn) {
	defer c.Close()
	send := func(typ byte, body []byte) {
		m := binary.BigEndian.AppendUint32(nil, uint32(len(body)))
		c.Write(append(append(m, typ), body...))
	}
	io.ReadFull(c, make([]byte, 1))
	for h := make([]byte, 5); ; {
		if _, err := io.ReadFull(c, h); err != nil {
			return
		}
		io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint32(h)))
		r.mu.Lock()
		status, silent := r.status, r.silent
		r.mu.Unlock()
		switch {
		case silent:
		case h[4] == 32: // GetDate
			send(33, append(binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixMilli())), "\x060.9.67"...))
		case h[4] == 1: // CreateSession
			if status != nil {
				send(20, status)
			}
		case h[4] == 3: // DestroySession
			send(20, []byte{0, 1, 0})
		}
	}
}

func (r *testRouter) set(status []byte, silent bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status, r.silent = status, silent
}

// cut closes all connections.
func (r *testRouter) cut() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		c.Close()
	}
	r.conns = nil
}

func createReady(t *testing.T, c *Client, id string) *I2CPSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), testWait)
	defer cancel()
	sess, err := c.CreateSessionForSAM(ctx, id, nil)
	if err != nil {
		t.Fatalf("CreateSessionForSAM failed: %v", err)
	}
	if err := sess.WaitForTunnels(ctx); err != nil {
		t.Fatalf("WaitForTunnels failed: %v", err)
	}
	return sess.(*I2CPSession)
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(testWait); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timeout: ", what)
		}
	}
}

func inTime(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	select {
	case <-done:
	case <-time.After(testWait):
		t.Fatal("timeout: ", what)
	}
}

func TestLostRouterConnection(t *testing.T) {
	router, client := newTestRouter(t)
	old := createReady(t, client, "s")
	router.cut()
	waitUntil(t, "the client should notice the cut", func() bool { return !client.IsConnected() && client.GetSession("s") == nil })

	resolver, err := NewClientDestinationResolverAdapter(client, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.waitForSession(context.Background(), "x.i2p"); !errors.Is(err, handler.ErrRouterNotReady) {
		t.Errorf("lookup without a session: %v, want ErrRouterNotReady at once", err)
	}

	sess := createReady(t, client, "s")
	old.Close()
	if got, err := resolver.waitForSession(context.Background(), "x.i2p"); err != nil || got != sess {
		t.Errorf("lookup with a new session: %v, %v", got, err)
	}
}

func TestLookupEndsWithConnection(t *testing.T) {
	router, client := newTestRouter(t)
	sess := createReady(t, client, "s")
	inTime(t, "the lookup should end with the connection", func() {
		time.AfterFunc(50*time.Millisecond, router.cut)
		if _, err := sess.LookupDestinationSync(context.Background(), "x.i2p", time.Minute); !errors.Is(err, handler.ErrRouterNotReady) {
			t.Errorf("got %v, want ErrRouterNotReady", err)
		}
	})
}

func TestRefusedSession(t *testing.T) {
	router, client := newTestRouter(t)
	router.set(nil, false)
	sess, err := client.CreateSessionForSAM(context.Background(), "s", nil)
	if err != nil {
		t.Fatal(err)
	}
	refused := sess.(*I2CPSession)
	go refused.onStatus(refused.Session(), go_i2cp.I2CP_SESSION_STATUS_REFUSED)
	inTime(t, "the refusal should end the wait", func() {
		if err := sess.WaitForTunnels(context.Background()); err == nil {
			t.Error("WaitForTunnels succeeded without a session")
		}
	})

	router.set(testCreated, false)
	next := createReady(t, client, "s")
	sess.Close()
	waitUntil(t, "the refused session should close its connection", func() bool { return !refused.client.IsConnected() })
	if client.GetSession("s") != next {
		t.Error("the end of the refused session removed the new one")
	}
}

func TestCloseWhileCreatingSession(t *testing.T) {
	router, client := newTestRouter(t)
	router.set(nil, true)
	router.cut()
	waitUntil(t, "the client should notice the cut", func() bool { return !client.IsConnected() })

	created := make(chan error, 1)
	go func() {
		_, err := client.CreateSessionForSAM(context.Background(), "s", nil)
		created <- err
	}()
	waitUntil(t, "the session should connect", func() bool {
		router.mu.Lock()
		defer router.mu.Unlock()
		return len(router.conns) == 1
	})
	inTime(t, "Close should end the creation of sessions", func() {
		client.Close()
		if err := <-created; err == nil {
			t.Error("created a session although the client is closed")
		}
	})
	router.set(testCreated, false)
	if _, err := client.CreateSessionForSAM(context.Background(), "s", nil); err == nil {
		t.Error("created a session after Close")
	}
}
