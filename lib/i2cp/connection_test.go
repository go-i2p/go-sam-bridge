package i2cp

import (
	"context"
	"testing"
	"time"

	router_i2cp "github.com/go-i2p/go-i2p/lib/i2cp"
)

// TestCreateSessionForSAM_OwnConnection verifies that the end of one session
// leaves the others and the client connected.
func TestCreateSessionForSAM_OwnConnection(t *testing.T) {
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
	defer server.Stop()

	client := NewClient(&ClientConfig{
		RouterAddr:     server.Addr().String(),
		ConnectTimeout: 5 * time.Second,
		SessionTimeout: 5 * time.Second,
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer client.Close()

	for _, id := range []string{"first", "second"} {
		if _, err := client.CreateSessionForSAM(context.Background(), id, nil); err != nil {
			t.Fatalf("CreateSessionForSAM(%s) failed: %v", id, err)
		}
	}
	first, second := client.GetSession("first"), client.GetSession("second")
	if first.I2CPClient() == second.I2CPClient() {
		t.Error("the sessions share a connection")
	}

	if err := second.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	if client.GetSession("second") != nil || second.client.IsConnected() {
		t.Error("the closed session should be gone together with its connection")
	}
	if client.GetSession("first") != first || !first.client.IsConnected() || !client.IsConnected() {
		t.Error("the other session should still be connected")
	}
}
