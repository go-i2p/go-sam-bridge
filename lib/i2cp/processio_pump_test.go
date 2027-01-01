package i2cp

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	go_i2cp "github.com/go-i2p/go-i2cp"
)

// fakeRouter is a minimal I2CP router that performs the handshake and
// answers CreateSession with SessionStatus(CREATED) after a short delay.
// The delay ensures the response arrives well after a single ProcessIO pass
// would have returned, reproducing bug-002 when the pump is one-shot.
type fakeRouter struct {
	listener net.Listener
	// sessionStatusDelay is how long to wait after receiving CreateSession
	// before sending the SessionStatus response.
	sessionStatusDelay time.Duration
	// afterCreated runs once the session is created, if set.
	afterCreated func(net.Conn)
}

func newFakeRouter(t *testing.T) *fakeRouter {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	r := &fakeRouter{listener: ln, sessionStatusDelay: 500 * time.Millisecond}
	go r.serve()
	t.Cleanup(func() { ln.Close() })
	return r
}

func (r *fakeRouter) addr() string {
	return r.listener.Addr().String()
}

func (r *fakeRouter) serve() {
	for {
		conn, err := r.listener.Accept()
		if err != nil {
			return
		}
		go r.handle(conn)
	}
}

func (r *fakeRouter) handle(conn net.Conn) {
	defer conn.Close()

	// Read protocol init byte (0x2a).
	initByte := make([]byte, 1)
	if _, err := conn.Read(initByte); err != nil {
		return
	}

	// Read GetDate message: len(4) + type(1) + body.
	header := make([]byte, 5)
	if _, err := readFull(conn, header); err != nil {
		return
	}
	length := binary.BigEndian.Uint32(header[:4])
	body := make([]byte, length)
	if _, err := readFull(conn, body); err != nil {
		return
	}

	// Reply SetDate: len(4) + type(1)=33 + date(8) + versionLen(1) + version.
	version := "0.9.67"
	setDate := make([]byte, 0, 32)
	setDate = append(setDate, 0, 0, 0, 15, 33)
	date := make([]byte, 8)
	binary.BigEndian.PutUint64(date, uint64(time.Now().UnixMilli()))
	setDate = append(setDate, date...)
	setDate = append(setDate, byte(len(version)))
	setDate = append(setDate, version...)
	if _, err := conn.Write(setDate); err != nil {
		return
	}

	// Wait for CreateSession (type 1), then reply SessionStatus(CREATED).
	for {
		if _, err := readFull(conn, header); err != nil {
			return
		}
		length := binary.BigEndian.Uint32(header[:4])
		msgType := header[4]
		body := make([]byte, length)
		if _, err := readFull(conn, body); err != nil {
			return
		}
		if msgType != 1 { // I2CP_MSG_CREATE_SESSION
			continue
		}

		// Delay so the response cannot be picked up by a single ProcessIO
		// pass that ran immediately after CreateSession was sent.
		time.Sleep(r.sessionStatusDelay)

		// SessionStatus: len(3) + type(1)=20 + sessionID(2) + status(1)=1.
		status := []byte{0, 0, 0, 3, 20, 0x00, 0x2a, 1}
		if _, err := conn.Write(status); err != nil {
			return
		}
		if r.afterCreated != nil {
			r.afterCreated(conn)
		}
		return
	}
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// TestConnect_ProcessIOPumpProcessesDelayedSessionStatus verifies that the
// background IO pump started by Connect keeps running after the first pass
// and dispatches a SessionStatus response that arrives later (bug-002:
// one-shot ProcessIO left the response unread forever).
func TestConnect_ProcessIOPumpProcessesDelayedSessionStatus(t *testing.T) {
	router := newFakeRouter(t)

	client := NewClient(&ClientConfig{
		RouterAddr:     router.addr(),
		ConnectTimeout: 5 * time.Second,
		SessionTimeout: 5 * time.Second,
	})

	ctx := context.Background()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer client.Close()

	// Create a session through the underlying go-i2cp client. The bridge's
	// CreateSession path uses the same client; here we only need the pump
	// to deliver the SessionStatus frame.
	i2cpClient := client.I2CPClient()
	if i2cpClient == nil {
		t.Fatal("I2CPClient returned nil after Connect")
	}

	created := make(chan struct{}, 1)
	session := go_i2cp.NewSession(i2cpClient, go_i2cp.SessionCallbacks{
		OnStatus: func(_ *go_i2cp.Session, status go_i2cp.SessionStatus) {
			if status == go_i2cp.I2CP_SESSION_STATUS_CREATED {
				select {
				case created <- struct{}{}:
				default:
				}
			}
		},
	})
	if session == nil {
		t.Fatal("failed to create test session")
	}

	if err := i2cpClient.CreateSession(ctx, session); err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}

	select {
	case <-created:
		// Success: the pump delivered SessionStatus after the delay.
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SessionStatus dispatch - ProcessIO pump is not looping (bug-002)")
	}
}
