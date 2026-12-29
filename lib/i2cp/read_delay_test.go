package i2cp

import (
	"context"
	"net"
	"testing"
	"time"

	go_i2cp "github.com/go-i2p/go-i2cp"
)

// TestMessagesAreReadAtOnce verifies that a message of the router doesn't wait
// between two calls of ProcessIO.
func TestMessagesAreReadAtOnce(t *testing.T) {
	const messages = 10
	sent := make(chan time.Time, messages)
	router := newFakeRouter(t)
	router.afterCreated = func(conn net.Conn) {
		for range messages {
			time.Sleep(130 * time.Millisecond)
			sent <- time.Now()
			// SessionStatus(UPDATED)
			if _, err := conn.Write([]byte{0, 0, 0, 3, 20, 0x00, 0x2a, 2}); err != nil {
				return
			}
		}
	}

	client := NewClient(&ClientConfig{
		RouterAddr:     router.addr(),
		ConnectTimeout: 5 * time.Second,
		SessionTimeout: 5 * time.Second,
	})
	if err := client.Connect(context.Background()); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	received := make(chan time.Time, messages)
	session := go_i2cp.NewSession(client.I2CPClient(), go_i2cp.SessionCallbacks{
		OnStatus: func(_ *go_i2cp.Session, status go_i2cp.SessionStatus) {
			if status == go_i2cp.I2CP_SESSION_STATUS_UPDATED {
				received <- time.Now()
			}
		},
	})
	if err := client.I2CPClient().CreateSession(context.Background(), session); err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	var total, longest time.Duration
	for range messages {
		select {
		case at := <-received:
			delay := at.Sub(<-sent)
			total += delay
			longest = max(longest, delay)
		case <-time.After(5 * time.Second):
			t.Fatal("a message did not arrive")
		}
	}
	t.Logf("mean delay %v, longest %v", total/messages, longest)
	if mean := total / messages; mean > 10*time.Millisecond {
		t.Errorf("messages waited %v on average", mean)
	}
}
