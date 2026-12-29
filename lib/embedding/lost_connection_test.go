package embedding

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	router_i2cp "github.com/go-i2p/go-i2p/lib/i2cp"
	"github.com/go-i2p/go-sam-bridge/lib/handler"
	"github.com/go-i2p/go-sam-bridge/lib/i2cp"
	"github.com/go-i2p/go-sam-bridge/lib/session"
	"github.com/go-i2p/logger"
)

// newCorruptingRelay forwards connections to a router until corrupt is called,
// which sends the header of a message that is too long to all clients.
func newCorruptingRelay(t *testing.T, router string) (address string, corrupt func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	var mu sync.Mutex
	var clients []net.Conn
	go func() {
		for {
			in, err := listener.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", router)
			if err != nil {
				_ = in.Close()
				continue
			}
			mu.Lock()
			clients = append(clients, in)
			mu.Unlock()
			go func() { _, _ = io.Copy(in, out) }()
			go func() { _, _ = io.Copy(out, in) }()
		}
	}()
	return listener.Addr().String(), func() {
		mu.Lock()
		defer mu.Unlock()
		for _, in := range clients {
			_, _ = in.Write([]byte{0xff, 0xff, 0xff, 0xff, 0xff})
		}
	}
}

// TestLostRouterConnectionClosesSession verifies that the control socket of a
// session is closed at once when its router connection is lost, and not before.
func TestLostRouterConnectionClosesSession(t *testing.T) {
	server, err := router_i2cp.NewServer(&router_i2cp.ServerConfig{
		ListenAddr:  "127.0.0.1:0",
		Network:     "tcp",
		MaxSessions: 10,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	if err := server.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = server.Stop() }()

	address, corrupt := newCorruptingRelay(t, server.Addr().String())
	client := i2cp.NewClient(&i2cp.ClientConfig{
		RouterAddr:     address,
		ConnectTimeout: 5 * time.Second,
		SessionTimeout: 5 * time.Second,
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	handle, err := client.CreateSessionForSAM(context.Background(), "test", nil)
	if err != nil {
		t.Fatalf("CreateSessionForSAM failed: %v", err)
	}
	control, conn := net.Pipe()
	defer func() { _ = control.Close() }()
	sess := session.NewPrimarySession("test", nil, conn, nil)
	sess.SetI2CPSession(handle)

	deps := &Dependencies{I2CPClient: client, Logger: logger.GetGoI2PLogger()}
	createStreamManagerCallback(deps, handler.NewStreamingConnector(),
		handler.NewStreamingAcceptor(), handler.NewStreamingForwarder(), nil)(sess, handle)

	_ = control.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := control.Read(make([]byte, 1)); err == io.EOF {
		t.Fatal("the control socket was closed too early")
	}

	corrupt()

	_ = control.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := control.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("read from the control socket: %v, want EOF", err)
	}
}
