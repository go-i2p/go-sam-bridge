package i2cp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-i2p/go-sam-bridge/lib/handler"
)

// TestHostsTxtDestinationResolver_BundledNames verifies that names present in
// the bundled hosts.txt resolve with no I2CP session and no tunnels, which is
// the core of the F-06 fix.
func TestHostsTxtDestinationResolver_BundledNames(t *testing.T) {
	r, err := NewHostsTxtDestinationResolver()
	if err != nil {
		t.Fatalf("NewHostsTxtDestinationResolver() error = %v", err)
	}
	if r.Size() == 0 {
		t.Fatal("bundled hosts table is empty")
	}

	// i2p-projekt.i2p is a known bundled entry.
	dest, err := r.Resolve(context.Background(), "i2p-projekt.i2p")
	if err != nil {
		t.Fatalf("Resolve(i2p-projekt.i2p) error = %v", err)
	}
	if len(dest) < 516 {
		t.Errorf("Resolve() returned %d chars, want a full base64 destination (>=516)", len(dest))
	}
}

// TestHostsTxtDestinationResolver_DelegatesB32AndUnknown verifies that b32
// addresses and unknown names report errNotInLocalTable so a chained network
// resolver gets its turn, rather than a hard not-found.
func TestHostsTxtDestinationResolver_DelegatesB32AndUnknown(t *testing.T) {
	r, err := NewHostsTxtDestinationResolver()
	if err != nil {
		t.Fatalf("NewHostsTxtDestinationResolver() error = %v", err)
	}

	for _, name := range []string{
		"abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuv.b32.i2p",
		"definitely-not-a-real-name.i2p",
	} {
		_, err := r.Resolve(context.Background(), name)
		if !errors.Is(err, errNotInLocalTable) {
			t.Errorf("Resolve(%q) err = %v, want errNotInLocalTable", name, err)
		}
	}
}

// TestNewDefaultDestinationResolver_BundledNameWithColdRouter is the F-06
// regression: a name present in the bundled hosts.txt must resolve even when
// the network resolver reports the router is not ready (no active session).
// Before the fix, the session check ran before any name table, so this failed.
func TestNewDefaultDestinationResolver_BundledNameWithColdRouter(t *testing.T) {
	client := NewClient(nil) // not connected -> network resolver reports ErrRouterNotReady
	chain, err := NewDefaultDestinationResolver(client, nil, 0, 0)
	if err != nil {
		t.Fatalf("NewDefaultDestinationResolver() error = %v", err)
	}

	dest, err := chain.Resolve(context.Background(), "i2p-projekt.i2p")
	if err != nil {
		t.Fatalf("Resolve(i2p-projekt.i2p) error = %v, want local-table hit despite cold router", err)
	}
	if len(dest) < 516 {
		t.Errorf("Resolve() returned %d chars, want a full base64 destination", len(dest))
	}

	// A name absent from the table still surfaces the retryable not-ready error.
	_, err = chain.Resolve(context.Background(), "definitely-not-a-real-name.i2p")
	if !errors.Is(err, handler.ErrRouterNotReady) {
		t.Errorf("Resolve(unknown) err = %v, want handler.ErrRouterNotReady", err)
	}
}

// stubResolver is a minimal DestinationResolver for chain tests.
type stubResolver struct {
	dest string
	err  error
}

func (s *stubResolver) Resolve(_ context.Context, _ string) (string, error) {
	return s.dest, s.err
}

// TestChainedDestinationResolver_LocalHitSkipsNetwork verifies a local-table hit
// short-circuits the chain: the network resolver is never consulted.
func TestChainedDestinationResolver_LocalHitSkipsNetwork(t *testing.T) {
	local := &stubResolver{dest: strings.Repeat("A", 516)}
	network := &stubResolver{err: errors.New("network must not be called")}

	c := NewChainedDestinationResolver(local, network)
	dest, err := c.Resolve(context.Background(), "example.i2p")
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if dest != strings.Repeat("A", 516) {
		t.Errorf("Resolve() = %q, want the local destination", dest)
	}
}

// TestChainedDestinationResolver_FallsThroughOnLocalMiss verifies a local miss
// (errNotInLocalTable) falls through to the network resolver.
func TestChainedDestinationResolver_FallsThroughOnLocalMiss(t *testing.T) {
	local := &stubResolver{err: errNotInLocalTable}
	network := &stubResolver{dest: strings.Repeat("B", 516)}

	c := NewChainedDestinationResolver(local, network)
	dest, err := c.Resolve(context.Background(), "example.i2p")
	if err != nil {
		t.Fatalf("Resolve() error = %v", err)
	}
	if dest != strings.Repeat("B", 516) {
		t.Errorf("Resolve() = %q, want the network destination", dest)
	}
}

// TestChainedDestinationResolver_ReportsRouterNotReady verifies that when the
// local table has no opinion and the network resolver reports the router is not
// ready, the chain surfaces an error matching handler.ErrRouterNotReady.
func TestChainedDestinationResolver_ReportsRouterNotReady(t *testing.T) {
	local := &stubResolver{err: errNotInLocalTable}
	network := &stubResolver{err: wrapRouterNotReady()}

	c := NewChainedDestinationResolver(local, network)
	_, err := c.Resolve(context.Background(), "example.i2p")
	if !errors.Is(err, handler.ErrRouterNotReady) {
		t.Errorf("Resolve() err = %v, want handler.ErrRouterNotReady", err)
	}
}

func wrapRouterNotReady() error {
	return fmt.Errorf("no active session available for lookup of example.i2p within 5m0s: %w", handler.ErrRouterNotReady)
}

// TestClientDestinationResolverAdapter_ReportsRouterNotReadyFast verifies the
// adapter reports handler.ErrRouterNotReady (not a bare "no active session")
// when the client is not connected, without waiting out the session budget.
func TestClientDestinationResolverAdapter_ReportsRouterNotReadyFast(t *testing.T) {
	client := NewClient(nil) // not connected
	adapter, err := NewClientDestinationResolverAdapter(client, 0)
	if err != nil {
		t.Fatalf("NewClientDestinationResolverAdapter() error = %v", err)
	}

	start := time.Now()
	_, err = adapter.Resolve(context.Background(), "example.i2p")
	elapsed := time.Since(start)

	if !errors.Is(err, handler.ErrRouterNotReady) {
		t.Errorf("Resolve() err = %v, want handler.ErrRouterNotReady", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("Resolve() took %v, want a fast fail when not connected", elapsed)
	}
}

// TestClientDestinationResolverAdapter_SessionWaitHonorsContext verifies the
// session wait is bounded by the caller's context deadline.
func TestClientDestinationResolverAdapter_SessionWaitHonorsContext(t *testing.T) {
	client := NewClient(nil)
	client.mu.Lock()
	client.connected = true // pretend connected so we enter the wait loop
	client.mu.Unlock()

	adapter, err := NewClientDestinationResolverAdapter(client, 0)
	if err != nil {
		t.Fatalf("NewClientDestinationResolverAdapter() error = %v", err)
	}
	adapter.SetSessionWait(30 * time.Second)
	adapter.SetSessionPollInterval(10 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = adapter.Resolve(ctx, "example.i2p")
	elapsed := time.Since(start)

	if !errors.Is(err, handler.ErrRouterNotReady) {
		t.Errorf("Resolve() err = %v, want handler.ErrRouterNotReady", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("Resolve() took %v, want it to honor the 100ms context deadline", elapsed)
	}
}
