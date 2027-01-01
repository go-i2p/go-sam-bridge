package embedding

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/go-i2p/go-i2p/lib/i2cp"
)

// TestBridgeUsesRunningRouter verifies that the bridge connects to the router
// that already uses the I2CP port.
func TestBridgeUsesRunningRouter(t *testing.T) {
	router, err := i2cp.NewServer(&i2cp.ServerConfig{ListenAddr: freeAddr(t), Network: "tcp", MaxSessions: 5})
	if err != nil {
		t.Fatalf("NewServer() error = %v", err)
	}
	if err := router.Start(); err != nil {
		t.Fatalf("Start() of the router error = %v", err)
	}
	defer router.Stop()

	b, err := New(
		WithListenAddr("127.0.0.1:0"),
		WithDatagramPort(0),
		WithI2CPAddr(router.Addr().String()),
		WithEmbeddedRouterTimeout(5*time.Second),
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if b.embeddedRouter != nil {
		t.Fatal("started an embedded router next to the running one")
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatalf("Start() error = %v", err)
	}

	if provider := b.Dependencies().I2CPProvider; provider == nil || !provider.IsConnected() {
		t.Fatal("the bridge is not connected to the running router")
	}

	if err := b.Stop(context.Background()); err != nil {
		t.Errorf("Stop() error = %v", err)
	}
	if b.Dependencies().I2CPClient.IsConnected() {
		t.Error("the connection to the router is still open after Stop()")
	}
}

// TestBridgeReportsBusyI2CPPort verifies that Start fails if the I2CP port is
// used by something else than a router.
func TestBridgeReportsBusyI2CPPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to create test listener: %v", err)
	}
	defer ln.Close()

	b, err := New(
		WithListenAddr("127.0.0.1:0"),
		WithDatagramPort(0),
		WithI2CPAddr(ln.Addr().String()),
		WithEmbeddedRouterTimeout(500*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := b.Start(context.Background()); err == nil {
		b.Stop(context.Background())
		t.Fatal("Start() succeeded without a router")
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to create test listener: %v", err)
	}
	defer ln.Close()
	return ln.Addr().String()
}
