package handler

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/go-i2p/go-sam-bridge/lib/destination"
	"github.com/go-i2p/go-sam-bridge/lib/protocol"
	"github.com/go-i2p/go-sam-bridge/lib/session"
)

// lostProvider has lost its connection to the router, which is still away.
type lostProvider struct{}

func (lostProvider) IsConnected() bool { return false }

func (lostProvider) CreateSessionForSAM(context.Context, string, *session.SessionConfig) (session.I2CPSessionHandle, error) {
	return nil, errors.New("router is away")
}

// closeRecorder is a control connection that remembers whether it was closed.
type closeRecorder struct {
	net.Conn
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

// Without a router session SESSION CREATE must fail, and the client must be able
// to read why.
func TestSessionCreateWithoutRouter(t *testing.T) {
	for _, style := range []string{"STREAM", "PRIMARY"} {
		conn := &closeRecorder{}
		ctx := NewContext(conn, nil)
		ctx.HandshakeComplete = true
		h := NewSessionHandler(destination.NewManager())
		h.SetI2CPProvider(lostProvider{})
		resp, err := h.Handle(ctx, &protocol.Command{
			Verb: "SESSION", Action: "CREATE",
			Options: map[string]string{"STYLE": style, "ID": "s", "DESTINATION": "TRANSIENT", "SIGNATURE_TYPE": "7"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if s := resp.String(); !strings.Contains(s, "I2P_ERROR") || !strings.Contains(s, "router is away") {
			t.Errorf("%s: got %q, want the error of the router", style, s)
		}
		if ctx.Session != nil {
			t.Errorf("%s: the connection has a session", style)
		}
		if conn.closed {
			t.Errorf("%s: the connection was closed before the answer", style)
		}
	}
}
