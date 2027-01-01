// Package i2cp provides I2CP integration for the SAM bridge.
// This file implements the leaseset lookup provider for NAMING LOOKUP OPTIONS=true support.
// ISSUE-011: Implements LeasesetLookupProvider interface.
package i2cp

import (
	"context"
	"fmt"
	"time"

	"github.com/go-i2p/go-sam-bridge/lib/handler"
)

// LeasesetAdapter implements handler.LeasesetLookupProvider using go-i2cp.
// This adapter wraps go-i2cp destination lookup functionality and provides
// leaseset options querying as specified in SAM API 0.9.66.
//
// Note: Full leaseset options support requires go-i2cp to be extended
// with leaseset query message support. Currently, only destination lookup
// is fully implemented; leaseset options return an empty list.
//
// ISSUE-011: Resolves NAMING LOOKUP OPTIONS=true integration.
type LeasesetAdapter struct {
	session *I2CPSession
	timeout time.Duration
}

// DefaultLeasesetLookupTimeout is the default timeout for leaseset lookups.
const DefaultLeasesetLookupTimeout = 30 * time.Second

// DefaultLookupTimeout is the default router-side HostLookup query timeout for
// destination resolution.
const DefaultLookupTimeout = 30 * time.Second

// DefaultSessionWait is how long a destination lookup waits for an active I2CP
// session before reporting handler.ErrRouterNotReady.
//
// An embedded router needs minutes before it has tunnels, and a SAM client's
// first NAMING LOOKUP routinely arrives long before that. A 30 s budget was
// shorter than the thing it was waiting for, so every early lookup failed.
const DefaultSessionWait = 5 * time.Minute

// DefaultSessionPollInterval is how often a waiting destination lookup re-checks
// for an active I2CP session.
const DefaultSessionPollInterval = 500 * time.Millisecond

// NewLeasesetAdapter creates a new LeasesetAdapter for the given I2CP session.
// The adapter uses the session's underlying go-i2cp session for destination lookups.
func NewLeasesetAdapter(session *I2CPSession) (*LeasesetAdapter, error) {
	if session == nil {
		return nil, fmt.Errorf("session cannot be nil")
	}
	return &LeasesetAdapter{
		session: session,
		timeout: DefaultLeasesetLookupTimeout,
	}, nil
}

// SetTimeout sets the timeout for leaseset lookups.
func (a *LeasesetAdapter) SetTimeout(timeout time.Duration) {
	a.timeout = timeout
}

// LookupWithOptions performs a leaseset lookup and returns options if available.
// Implements handler.LeasesetLookupProvider interface.
//
// Per SAM API 0.9.66, OPTIONS=true in NAMING LOOKUP should return leaseset options
// with OPTION: prefix. The options include service records and other leaseset metadata.
//
// Current implementation:
//   - Resolves the destination using go-i2cp's LookupDestination
//   - Returns an error for OPTIONS=true since go-i2cp does not yet implement leaseset
//     service-record queries; callers receive NAMING REPLY RESULT=I2P_ERROR
//
// Future implementation (when go-i2cp supports leaseset queries):
//   - Query the router for the destination's leaseset
//   - Parse leaseset options/service records
//   - Return options with their key-value pairs
func (a *LeasesetAdapter) LookupWithOptions(name string) (*handler.LeasesetLookupResult, error) {
	// go-i2cp does not yet support leaseset service-record queries.
	// Return an error so the NamingHandler emits NAMING REPLY RESULT=I2P_ERROR
	// MESSAGE="OPTIONS=true not yet supported", which is more honest than returning
	// an empty options list and silently ignoring the OPTIONS=true request.
	return nil, fmt.Errorf("OPTIONS=true not yet supported: leaseset service-record queries require go-i2cp support")
}

// Compile-time check that LeasesetAdapter implements handler.LeasesetLookupProvider.
var _ handler.LeasesetLookupProvider = (*LeasesetAdapter)(nil)

// LeasesetAdapterFromClient creates a LeasesetAdapter using the first available
// session from the I2CP client. This is useful when you need leaseset lookups
// without a specific session context.
func LeasesetAdapterFromClient(client *Client, sessionID string) (*LeasesetAdapter, error) {
	if client == nil {
		return nil, fmt.Errorf("client cannot be nil")
	}

	session := client.GetSession(sessionID)
	if session == nil {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}

	return NewLeasesetAdapter(session)
}

// DestinationResolverAdapter implements handler.DestinationResolver using go-i2cp.
// This adapter wraps go-i2cp's LookupDestination functionality for NAMING LOOKUP commands.
//
// Per SAMv3.md, NAMING LOOKUP should resolve:
//   - .b32.i2p addresses (base32-encoded destination hashes)
//   - .i2p hostnames (resolved via the I2P router's address book / network database)
type DestinationResolverAdapter struct {
	session *I2CPSession
	timeout time.Duration
}

// NewDestinationResolverAdapter creates a DestinationResolver adapter for the given session.
func NewDestinationResolverAdapter(session *I2CPSession, timeout time.Duration) (*DestinationResolverAdapter, error) {
	if session == nil {
		return nil, fmt.Errorf("session cannot be nil")
	}
	return &DestinationResolverAdapter{
		session: session,
		timeout: timeout,
	}, nil
}

// Resolve looks up an I2P destination by name.
// Implements handler.DestinationResolver interface.
//
// The name can be:
//   - A .b32.i2p address (e.g., "abcd...wxyz.b32.i2p")
//   - A .i2p hostname (e.g., "example.i2p")
//
// Returns the full Base64-encoded destination on success.
func (a *DestinationResolverAdapter) Resolve(ctx context.Context, name string) (string, error) {
	if a.session == nil {
		return "", fmt.Errorf("session not available")
	}

	dest, err := a.session.LookupDestinationSync(ctx, name, a.timeout)
	if err != nil {
		return "", err
	}

	if dest == nil {
		return "", fmt.Errorf("destination not found: %s", name)
	}

	return dest.Base64(), nil
}

// Compile-time check that DestinationResolverAdapter implements handler.DestinationResolver.
var _ handler.DestinationResolver = (*DestinationResolverAdapter)(nil)

// ClientDestinationResolverAdapter implements handler.DestinationResolver using the I2CP client.
// It uses the first available I2CP session for lookups, making it suitable for global resolver use.
//
// This adapter is useful for NAMING LOOKUP commands that may occur before or after
// specific session creation.
//
// A lookup needs an active I2CP session because the HostLookupMessage is sent over
// one. On a cold router that can take minutes, so Resolve waits for a session
// (up to sessionWait) instead of failing immediately, and reports
// handler.ErrRouterNotReady when the wait expires. Callers that need names the
// router already knows without a network query should consult a
// HostsTxtDestinationResolver first.
type ClientDestinationResolverAdapter struct {
	client      *Client
	timeout     time.Duration
	sessionWait time.Duration
	sessionPoll time.Duration
}

// NewClientDestinationResolverAdapter creates a DestinationResolver adapter using the I2CP client.
//
// timeout bounds the router-side HostLookup query; sessionWait bounds how long
// to wait for an active I2CP session. Pass 0 for either to use the default.
func NewClientDestinationResolverAdapter(client *Client, timeout time.Duration) (*ClientDestinationResolverAdapter, error) {
	if client == nil {
		return nil, fmt.Errorf("client cannot be nil")
	}
	return &ClientDestinationResolverAdapter{
		client:      client,
		timeout:     normalizePositive(timeout, DefaultLookupTimeout),
		sessionWait: DefaultSessionWait,
		sessionPoll: DefaultSessionPollInterval,
	}, nil
}

// SetTimeout sets the router-side HostLookup query timeout.
func (a *ClientDestinationResolverAdapter) SetTimeout(timeout time.Duration) {
	a.timeout = normalizePositive(timeout, DefaultLookupTimeout)
}

// SetSessionWait sets how long Resolve waits for an active I2CP session before
// reporting handler.ErrRouterNotReady. Pass 0 to restore the default.
func (a *ClientDestinationResolverAdapter) SetSessionWait(wait time.Duration) {
	a.sessionWait = normalizePositive(wait, DefaultSessionWait)
}

// SetSessionPollInterval sets how often Resolve re-checks for an active session.
func (a *ClientDestinationResolverAdapter) SetSessionPollInterval(interval time.Duration) {
	a.sessionPoll = normalizePositive(interval, DefaultSessionPollInterval)
}

// normalizePositive returns d when it is a usable duration, otherwise def.
func normalizePositive(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// Resolve looks up an I2P destination by name using any available session.
// Implements handler.DestinationResolver interface.
//
// Returns an error wrapping handler.ErrRouterNotReady when no session became
// available in time, so the SAM layer can answer with a retryable error rather
// than a not-found the client would cache.
func (a *ClientDestinationResolverAdapter) Resolve(ctx context.Context, name string) (string, error) {
	if a.client == nil {
		return "", fmt.Errorf("client not available")
	}

	session, err := a.waitForSession(ctx, name)
	if err != nil {
		return "", err
	}

	// Bound the router query itself by the lookup timeout, independent of the
	// (longer) end-to-end budget the handler applied for the session wait.
	// Without this, a router that accepts the HostLookup but never replies
	// would stall for the full resolve timeout.
	lookupCtx, cancelLookup := context.WithTimeout(ctx, a.timeout)
	defer cancelLookup()

	dest, err := session.LookupDestinationSync(lookupCtx, name, a.timeout)
	if err != nil {
		return "", err
	}

	if dest == nil {
		return "", fmt.Errorf("destination not found: %s", name)
	}

	return dest.Base64(), nil
}

// waitForSession returns the first I2CP session whose underlying go-i2cp
// session is established, waiting up to the configured session budget.
//
// The budget is bounded by ctx: a caller that passes a tighter deadline gets
// that deadline honoured.
func (a *ClientDestinationResolverAdapter) waitForSession(ctx context.Context, name string) (*I2CPSession, error) {
	// Without a router connection no session can appear, and waiting would
	// just stall the request. Report the retryable condition immediately.
	// A session that is there has a connection of its own.
	if a.activeSession() == nil && !a.client.IsConnected() {
		return nil, fmt.Errorf("%w: not connected to I2P router for lookup of %s", handler.ErrRouterNotReady, name)
	}

	wait := a.sessionWait
	if wait <= 0 {
		wait = DefaultSessionWait
	}
	poll := a.sessionPoll
	if poll <= 0 {
		poll = DefaultSessionPollInterval
	}

	deadline := time.NewTimer(wait)
	defer deadline.Stop()

	for {
		if sess := a.activeSession(); sess != nil {
			return sess, nil
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("%w: no active session available for lookup of %s: %v", handler.ErrRouterNotReady, name, ctx.Err())
		}

		select {
		case <-deadline.C:
			return nil, fmt.Errorf("%w: no active session available for lookup of %s within %s", handler.ErrRouterNotReady, name, wait)
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: no active session available for lookup of %s: %v", handler.ErrRouterNotReady, name, ctx.Err())
		case <-time.After(poll):
		}
	}
}

// activeSession returns a registered session with an established underlying
// I2CP session, or nil if none is ready.
func (a *ClientDestinationResolverAdapter) activeSession() *I2CPSession {
	sess := a.client.GetFirstSession()
	if sess == nil {
		return nil
	}
	if sess.Session() == nil {
		return nil
	}
	return sess
}

// Compile-time check that ClientDestinationResolverAdapter implements handler.DestinationResolver.
var _ handler.DestinationResolver = (*ClientDestinationResolverAdapter)(nil)
