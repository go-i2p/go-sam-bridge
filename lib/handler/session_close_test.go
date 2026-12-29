package handler

import (
	"context"
	"testing"

	commondest "github.com/go-i2p/common/destination"
	"github.com/go-i2p/go-sam-bridge/lib/protocol"
	"github.com/go-i2p/go-sam-bridge/lib/session"
)

// countingProvider creates I2CP sessions and counts the ones that are open.
type countingProvider struct{ open int }

func (p *countingProvider) IsConnected() bool { return true }

func (p *countingProvider) CreateSessionForSAM(context.Context, string, *session.SessionConfig) (session.I2CPSessionHandle, error) {
	p.open++
	return &countedHandle{provider: p}, nil
}

type countedHandle struct{ provider *countingProvider }

func (h *countedHandle) WaitForTunnels(context.Context) error { return nil }
func (h *countedHandle) IsTunnelReady() bool                  { return true }
func (h *countedHandle) DestinationBase64() string            { return "" }

func (h *countedHandle) Close() error {
	h.provider.open--
	return nil
}

// TestCloseClosesI2CPSession verifies that the router doesn't keep the session,
// and with it the tunnels, of a SAM session that was closed.
func TestCloseClosesI2CPSession(t *testing.T) {
	for _, style := range []session.Style{
		session.StyleStream, session.StyleDatagram, session.StyleRaw,
		session.StyleDatagram2, session.StyleDatagram3, session.StylePrimary,
	} {
		t.Run(string(style), func(t *testing.T) {
			provider := &countingProvider{}
			handler := NewSessionHandler(&mockManager{
				dest:       &commondest.Destination{},
				privateKey: []byte("test-private-key"),
			})
			handler.SetI2CPProvider(provider)
			registry := newMockRegistry()
			ctx := NewContext(&mockConn{}, registry)
			ctx.HandshakeComplete = true

			resp, err := handler.Handle(ctx, &protocol.Command{
				Verb:   "SESSION",
				Action: "CREATE",
				Options: map[string]string{
					"ID": "test", "STYLE": string(style), "DESTINATION": "TRANSIENT",
				},
			})
			if err != nil || provider.open != 1 {
				t.Fatalf("SESSION CREATE: %v, %v, %d open I2CP sessions", resp, err, provider.open)
			}

			if err := registry.Get("test").Close(); err != nil {
				t.Fatal(err)
			}
			if provider.open != 0 {
				t.Error("the I2CP session is still open")
			}
		})
	}
}
