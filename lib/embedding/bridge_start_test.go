package embedding

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/go-i2p/go-sam-bridge/lib/session"
)

// noRouter provides sessions without a router.
type noRouter struct{}

func (noRouter) CreateSessionForSAM(context.Context, string, *session.SessionConfig) (session.I2CPSessionHandle, error) {
	return nil, context.Canceled
}

func (noRouter) IsConnected() bool { return true }

func testListen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// startBridge starts a bridge on addr that doesn't need a router.
func startBridge(t *testing.T, addr string) (*Bridge, error) {
	t.Helper()
	router := testListen(t)
	b, err := New(WithListenAddr(addr), WithDatagramPort(0), WithI2CPAddr(router.Addr().String()), WithI2CPProvider(noRouter{}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Stop(context.Background()) })
	return b, b.Start(context.Background())
}

// The port has to be open when Start returns, and Start must not wait longer
// than for that.
func TestStartOpensPort(t *testing.T) {
	fastest := time.Hour
	for range 20 {
		start := time.Now()
		b, err := startBridge(t, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		fastest = min(fastest, time.Since(start))
		conn, err := net.Dial("tcp", b.Server().Addr())
		if err != nil {
			t.Fatalf("the port is closed after Start: %v", err)
		}
		conn.Close()
	}
	t.Logf("fastest start: %v", fastest)
	if fastest >= 100*time.Millisecond {
		t.Errorf("the fastest of 20 starts took %v, it waits for something", fastest)
	}
}

func TestStartReportsTakenPort(t *testing.T) {
	if _, err := startBridge(t, testListen(t).Addr().String()); err == nil {
		t.Error("started on a port that is in use")
	}
}

// A stop right after the start must close the port, too.
func TestStopRightAfterStart(t *testing.T) {
	for range 50 {
		b, err := startBridge(t, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := b.Server().Addr()
		b.Stop(context.Background())
		if conn, err := net.Dial("tcp", addr); err == nil {
			conn.Close()
			t.Fatal("the port is still open after Stop")
		}
		stopped := make(chan struct{})
		go func() {
			b.Wait()
			close(stopped)
		}()
		select {
		case <-stopped:
		case <-time.After(time.Minute):
			t.Fatal("the bridge still runs after Stop")
		}
	}
}
