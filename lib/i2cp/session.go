// Package i2cp provides I2CP session management for the SAM bridge.
package i2cp

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	go_i2cp "github.com/go-i2p/go-i2cp"

	"github.com/go-i2p/go-sam-bridge/lib/handler"
)

// I2CPSession wraps a go-i2cp Session to provide SAM-specific functionality.
// Each SAM session maps to one I2CPSession which manages the underlying
// I2P tunnels and destination.
//
// Thread-safety: All methods are safe for concurrent use.
type I2CPSession struct {
	mu sync.RWMutex

	// client is the parent I2CP client.
	client *Client

	// session is the underlying go-i2cp session.
	session *go_i2cp.Session

	// config holds the session configuration.
	config *SessionConfig

	// destination is the I2P destination for this session.
	destination *go_i2cp.Destination

	// samSessionID is the SAM session identifier (nickname).
	samSessionID string

	// active indicates if the session is active.
	active bool

	// created is when the session was created.
	created time.Time

	// onClose releases the connection of a session that has its own.
	onClose func()

	// done is closed when a session that has its own connection is closed or
	// loses the connection.
	done chan struct{}

	// callbacks holds session-level callbacks.
	callbacks *SessionCallbacks

	// streamCallbacks are those of the StreamManager that uses this session.
	streamCallbacks go_i2cp.SessionCallbacks

	// tunnelReady is closed when tunnels are built and ready.
	// Per SAMv3.md: "the router builds tunnels before responding with SESSION STATUS"
	// ISSUE-003: Used to block SESSION STATUS response until tunnels are ready.
	tunnelReady chan struct{}

	// tunnelReadyOnce ensures tunnelReady is only closed once.
	tunnelReadyOnce sync.Once

	// refused is closed when the router refuses the session.
	refused     chan struct{}
	refusedOnce sync.Once

	// pendingLookups tracks pending async destination lookups by address.
	// Each entry is a list of channels waiting for the result.
	pendingLookups   map[string][]chan *go_i2cp.Destination
	pendingLookupsMu sync.Mutex
}

// SessionConfig holds configuration for an I2CP session.
// These options map to SAM SESSION CREATE options.
type SessionConfig struct {
	// SignatureType is the signature algorithm (default: 7 = Ed25519).
	SignatureType int

	// EncryptionTypes specifies encryption algorithms (default: [4, 0]).
	EncryptionTypes []int

	// InboundQuantity is the number of inbound tunnels (default: 3).
	InboundQuantity int

	// OutboundQuantity is the number of outbound tunnels (default: 3).
	OutboundQuantity int

	// InboundLength is the number of hops for inbound tunnels (default: 3).
	InboundLength int

	// OutboundLength is the number of hops for outbound tunnels (default: 3).
	OutboundLength int

	// InboundBackupQuantity is the number of backup inbound tunnels.
	InboundBackupQuantity int

	// OutboundBackupQuantity is the number of backup outbound tunnels.
	OutboundBackupQuantity int

	// FastReceive enables fast receive mode.
	FastReceive bool

	// ReduceIdleTime enables tunnel reduction when idle (seconds, 0 = disabled).
	ReduceIdleTime int

	// CloseIdleTime closes session after idle (seconds, 0 = disabled).
	CloseIdleTime int

	// ExistingDestination is an existing private key to use.
	// If nil, a new transient destination is generated.
	ExistingDestination []byte
}

// DefaultSessionConfig returns a SessionConfig with recommended defaults.
// Uses Ed25519 signatures and ECIES-X25519 encryption per SAM best practices.
func DefaultSessionConfig() *SessionConfig {
	return &SessionConfig{
		SignatureType:    7,        // Ed25519
		EncryptionTypes:  []int{4}, // ECIES-X25519
		InboundQuantity:  3,
		OutboundQuantity: 3,
		InboundLength:    3,
		OutboundLength:   3,
		FastReceive:      true,
	}
}

// SessionCallbacks holds callbacks for session-level events.
type SessionCallbacks struct {
	// OnCreated is called when the session is created and ready.
	OnCreated func(dest *go_i2cp.Destination)

	// OnDestroyed is called when the session is destroyed.
	OnDestroyed func()

	// OnMessage is called when a message is received.
	OnMessage func(srcDest *go_i2cp.Destination, protocol uint8, srcPort, destPort uint16, payload []byte)

	// OnMessageStatus is called with message delivery status.
	OnMessageStatus func(nonce uint32, status int)
}

// CreateSession creates a new I2CP session with the given configuration.
// This allocates I2P tunnels and establishes the session with the router.
//
// The creation process:
//  1. Create go-i2cp Session with callbacks
//  2. Apply configuration options (tunnels, crypto)
//  3. Send CreateSession to router
//  4. Wait for session confirmation
//
// Returns the session or an error if creation fails.
func (c *Client) CreateSession(ctx context.Context, samSessionID string, config *SessionConfig) (*I2CPSession, error) {
	c.mu.RLock()
	if !c.connected {
		c.mu.RUnlock()
		return nil, fmt.Errorf("not connected to I2P router")
	}
	i2cpClient := c.i2cpClient
	c.mu.RUnlock()

	if config == nil {
		config = DefaultSessionConfig()
	}

	// Create the I2CP session wrapper
	sess := &I2CPSession{
		client:       c,
		config:       config,
		samSessionID: samSessionID,
		created:      time.Now(),
		tunnelReady:  make(chan struct{}),
		refused:      make(chan struct{}),
	}

	// Set up session callbacks - match go-i2cp SessionCallbacks signature
	callbacks := go_i2cp.SessionCallbacks{
		OnMessage:       sess.onMessage,
		OnStatus:        sess.onStatus,
		OnDestination:   sess.onDestination,
		OnMessageStatus: sess.onMessageStatus,
	}

	// Create the go-i2cp session
	i2cpSession := go_i2cp.NewSession(i2cpClient, callbacks)
	sess.session = i2cpSession

	// Configure session properties via the session's config
	sess.applyConfig(config)

	// Apply timeout to context
	sessionCtx := ctx
	timeout := c.config.SessionTimeout
	if timeout > 0 {
		var cancel context.CancelFunc
		sessionCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	// Create the session with the router
	if err := i2cpClient.CreateSession(sessionCtx, i2cpSession); err != nil {
		return nil, fmt.Errorf("failed to create I2CP session: %w", err)
	}

	// Get the destination and mark active (protected by mutex since callbacks
	// can be triggered from go-i2cp's ProcessIO goroutine concurrently)
	sess.mu.Lock()
	sess.destination = i2cpSession.Destination()
	sess.active = true
	sess.mu.Unlock()

	// Register the session
	c.RegisterSession(samSessionID, sess)

	return sess, nil
}

// applyConfig applies the SessionConfig to the go-i2cp session's config.
func (sess *I2CPSession) applyConfig(config *SessionConfig) {
	sessionConfig := sess.session.Config()

	// Set tunnel configuration using go-i2cp SessionConfigProperty constants
	sessionConfig.SetProperty(go_i2cp.SESSION_CONFIG_PROP_INBOUND_QUANTITY, fmt.Sprintf("%d", config.InboundQuantity))
	sessionConfig.SetProperty(go_i2cp.SESSION_CONFIG_PROP_OUTBOUND_QUANTITY, fmt.Sprintf("%d", config.OutboundQuantity))
	sessionConfig.SetProperty(go_i2cp.SESSION_CONFIG_PROP_INBOUND_LENGTH, fmt.Sprintf("%d", config.InboundLength))
	sessionConfig.SetProperty(go_i2cp.SESSION_CONFIG_PROP_OUTBOUND_LENGTH, fmt.Sprintf("%d", config.OutboundLength))

	if config.InboundBackupQuantity > 0 {
		sessionConfig.SetProperty(go_i2cp.SESSION_CONFIG_PROP_INBOUND_BACKUP_QUANTITY, fmt.Sprintf("%d", config.InboundBackupQuantity))
	}
	if config.OutboundBackupQuantity > 0 {
		sessionConfig.SetProperty(go_i2cp.SESSION_CONFIG_PROP_OUTBOUND_BACKUP_QUANTITY, fmt.Sprintf("%d", config.OutboundBackupQuantity))
	}

	// Set encryption type
	if len(config.EncryptionTypes) > 0 {
		encTypes := ""
		for i, t := range config.EncryptionTypes {
			if i > 0 {
				encTypes += ","
			}
			encTypes += fmt.Sprintf("%d", t)
		}
		sessionConfig.SetProperty(go_i2cp.SESSION_CONFIG_PROP_I2CP_LEASESET_ENC_TYPE, encTypes)
	}

	// Set fast receive
	if config.FastReceive {
		sessionConfig.SetProperty(go_i2cp.SESSION_CONFIG_PROP_I2CP_FAST_RECEIVE, "true")
	}

	// Set message reliability to none for performance
	sessionConfig.SetProperty(go_i2cp.SESSION_CONFIG_PROP_I2CP_MESSAGE_RELIABILITY, "none")
}

// Close closes the I2CP session and releases resources.
// Safe to call multiple times.
func (sess *I2CPSession) Close() error {
	sess.mu.Lock()

	if !sess.active {
		sess.mu.Unlock()
		return nil
	}

	sess.active = false

	// Unregister from client
	if sess.client != nil {
		sess.client.UnregisterSession(sess.samSessionID)
	}

	// Capture session and callbacks before releasing lock
	// We must release the lock before calling session.Close() because
	// go-i2cp's Close() invokes status callbacks which try to acquire our lock.
	session := sess.session
	callbacks := sess.callbacks
	onClose := sess.onClose
	done := sess.done
	sess.mu.Unlock()

	lost := false
	select {
	case <-done:
		lost = true
	case <-sess.refused:
		lost = onClose != nil
	default:
	}

	if lost {
		// Don't wait for an answer of the router: it can't be read any more, or
		// the router doesn't have the session.
		go func() {
			onClose()
			_ = session.Close()
		}()
	} else if onClose != nil {
		defer onClose()
	}

	// Close the I2CP session (outside of lock to prevent deadlock)
	if session != nil && !lost {
		if err := session.Close(); err != nil {
			return fmt.Errorf("failed to close I2CP session: %w", err)
		}
	}

	// Notify callback (outside of lock)
	if callbacks != nil && callbacks.OnDestroyed != nil {
		callbacks.OnDestroyed()
	}

	return nil
}

// Done returns a channel that is closed when the session is closed or loses its
// connection to the router. It is nil for sessions that share a connection.
func (sess *I2CPSession) Done() <-chan struct{} {
	sess.mu.RLock()
	defer sess.mu.RUnlock()
	return sess.done
}

// IsActive returns true if the session is active.
func (sess *I2CPSession) IsActive() bool {
	sess.mu.RLock()
	defer sess.mu.RUnlock()
	return sess.active
}

// SAMSessionID returns the SAM session identifier.
func (sess *I2CPSession) SAMSessionID() string {
	sess.mu.RLock()
	defer sess.mu.RUnlock()
	return sess.samSessionID
}

// Destination returns the I2P destination for this session.
func (sess *I2CPSession) Destination() *go_i2cp.Destination {
	sess.mu.RLock()
	defer sess.mu.RUnlock()
	return sess.destination
}

// DestinationBase64 returns the base64-encoded destination.
// Implements session.I2CPSessionHandle interface.
func (sess *I2CPSession) DestinationBase64() string {
	sess.mu.RLock()
	dest := sess.destination
	sess.mu.RUnlock()

	if dest == nil {
		return ""
	}
	return dest.Base64()
}

// Session returns the underlying go-i2cp session.
// This allows direct access for advanced operations.
func (sess *I2CPSession) Session() *go_i2cp.Session {
	sess.mu.RLock()
	defer sess.mu.RUnlock()
	return sess.session
}

// I2CPClient returns the go-i2cp client that this session uses.
// Returns nil if it is not connected.
func (sess *I2CPSession) I2CPClient() *go_i2cp.Client {
	if sess.client == nil {
		return nil
	}
	return sess.client.I2CPClient()
}

// Config returns the session configuration.
func (sess *I2CPSession) Config() *SessionConfig {
	sess.mu.RLock()
	defer sess.mu.RUnlock()
	return sess.config
}

// SetCallbacks sets the session callbacks.
func (sess *I2CPSession) SetCallbacks(callbacks *SessionCallbacks) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.callbacks = callbacks
}

// SetStreamCallbacks sets the callbacks of the StreamManager that uses this
// session. Without them it does not receive anything.
func (sess *I2CPSession) SetStreamCallbacks(callbacks go_i2cp.SessionCallbacks) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	sess.streamCallbacks = callbacks
}

// onMessage handles incoming messages from the I2CP session.
// Matches go-i2cp SessionCallbacks.OnMessage signature.
func (sess *I2CPSession) onMessage(session *go_i2cp.Session, srcDest *go_i2cp.Destination, protocol uint8, srcPort, destPort uint16, payload *go_i2cp.Stream) {
	sess.mu.RLock()
	callbacks := sess.callbacks
	onStreamMessage := sess.streamCallbacks.OnMessage
	sess.mu.RUnlock()

	if onStreamMessage != nil && payload != nil {
		onStreamMessage(session, srcDest, protocol, srcPort, destPort, payload)
	}

	if callbacks != nil && callbacks.OnMessage != nil {
		// Convert Stream to []byte for our callback interface
		var data []byte
		if payload != nil {
			data = payload.Bytes()
		}
		callbacks.OnMessage(srcDest, protocol, srcPort, destPort, data)
	}
}

// onStatus handles session status updates from the I2CP session.
// Matches go-i2cp SessionCallbacks.OnStatus signature.
//
// Per SAMv3.md: "the router builds tunnels before responding with SESSION STATUS"
// We use I2CP_SESSION_STATUS_UPDATED to detect when tunnels are ready.
// ISSUE-003: Signal tunnel readiness for blocking SESSION STATUS response.
func (sess *I2CPSession) onStatus(session *go_i2cp.Session, status go_i2cp.SessionStatus) {
	sess.mu.RLock()
	callbacks := sess.callbacks
	dest := sess.destination
	onStreamStatus := sess.streamCallbacks.OnStatus
	sess.mu.RUnlock()

	if onStreamStatus != nil {
		onStreamStatus(session, status)
	}

	// I2CP_SESSION_STATUS_CREATED means session created successfully
	if status == go_i2cp.I2CP_SESSION_STATUS_CREATED && callbacks != nil && callbacks.OnCreated != nil {
		callbacks.OnCreated(dest)
	}

	// I2CP_SESSION_STATUS_UPDATED indicates session configuration updated,
	// which typically happens when tunnels are built.
	// Also signal on CREATED since some routers may not send UPDATED.
	// Per I2P implementation: tunnel build status is conveyed via SessionStatus.
	if status == go_i2cp.I2CP_SESSION_STATUS_CREATED || status == go_i2cp.I2CP_SESSION_STATUS_UPDATED {
		sess.signalTunnelReady()
	}
	if sess.refused != nil && (status == go_i2cp.I2CP_SESSION_STATUS_REFUSED || status == go_i2cp.I2CP_SESSION_STATUS_INVALID) {
		sess.refusedOnce.Do(func() { close(sess.refused) })
	}
}

// signalTunnelReady signals that tunnels are ready.
// Safe to call multiple times - only signals once.
// Safe to call even if tunnelReady channel is nil (e.g., in tests).
func (sess *I2CPSession) signalTunnelReady() {
	if sess.tunnelReady == nil {
		return // Channel not initialized, nothing to signal
	}
	sess.tunnelReadyOnce.Do(func() {
		close(sess.tunnelReady)
	})
}

// WaitForTunnels blocks until tunnels are built or context is cancelled.
// Returns nil when tunnels are ready, context error on timeout/cancellation, or
// an error at once if the router refuses the session or closes the connection.
//
// Per SAMv3.md: "the router builds tunnels before responding with SESSION STATUS.
// This could take several seconds."
// ISSUE-003: Use this to block SESSION STATUS response until tunnels are ready.
func (sess *I2CPSession) WaitForTunnels(ctx context.Context) error {
	select {
	case <-sess.tunnelReady:
		return nil
	case <-sess.refused:
		return errors.New("the router refused the session")
	case <-sess.Done():
		return errors.New("the router connection was closed")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// IsTunnelReady returns true if tunnels are built and ready.
func (sess *I2CPSession) IsTunnelReady() bool {
	select {
	case <-sess.tunnelReady:
		return true
	default:
		return false
	}
}

// onMessageStatus handles message delivery status updates.
// Matches go-i2cp SessionCallbacks.OnMessageStatus signature.
func (sess *I2CPSession) onMessageStatus(session *go_i2cp.Session, messageId uint32, status go_i2cp.SessionMessageStatus, size, nonce uint32) {
	sess.mu.RLock()
	callbacks := sess.callbacks
	onStreamMessageStatus := sess.streamCallbacks.OnMessageStatus
	sess.mu.RUnlock()

	if onStreamMessageStatus != nil {
		onStreamMessageStatus(session, messageId, status, size, nonce)
	}

	if callbacks != nil && callbacks.OnMessageStatus != nil {
		callbacks.OnMessageStatus(nonce, int(status))
	}
}

// onDestination handles asynchronous destination lookup results.
// Matches go-i2cp SessionCallbacks.OnDestination signature.
func (sess *I2CPSession) onDestination(session *go_i2cp.Session, requestId uint32, address string, dest *go_i2cp.Destination) {
	sess.pendingLookupsMu.Lock()
	chs, ok := sess.pendingLookups[address]
	if ok {
		delete(sess.pendingLookups, address)
	}
	sess.pendingLookupsMu.Unlock()

	for _, ch := range chs {
		ch <- dest
	}

	sess.mu.RLock()
	onStreamDestination := sess.streamCallbacks.OnDestination
	sess.mu.RUnlock()
	if !ok && onStreamDestination != nil {
		onStreamDestination(session, requestId, address, dest)
	}
}

// registerPendingLookup adds a result channel to the pending lookups map for name.
func (sess *I2CPSession) registerPendingLookup(name string, ch chan *go_i2cp.Destination) {
	sess.pendingLookupsMu.Lock()
	defer sess.pendingLookupsMu.Unlock()
	if sess.pendingLookups == nil {
		sess.pendingLookups = make(map[string][]chan *go_i2cp.Destination)
	}
	sess.pendingLookups[name] = append(sess.pendingLookups[name], ch)
}

// removePendingLookup removes a specific result channel from the pending lookups map.
func (sess *I2CPSession) removePendingLookup(name string, ch chan *go_i2cp.Destination) {
	sess.pendingLookupsMu.Lock()
	defer sess.pendingLookupsMu.Unlock()
	chs := sess.pendingLookups[name]
	for i, c := range chs {
		if c == ch {
			sess.pendingLookups[name] = append(chs[:i], chs[i+1:]...)
			break
		}
	}
	if len(sess.pendingLookups[name]) == 0 {
		delete(sess.pendingLookups, name)
	}
}

// LookupDestinationSync performs a synchronous destination lookup by initiating
// the async LookupDestinationWithContext and waiting for the OnDestination callback.
func (sess *I2CPSession) LookupDestinationSync(ctx context.Context, name string, timeout time.Duration) (*go_i2cp.Destination, error) {
	sess.mu.RLock()
	i2cpSession := sess.session
	sess.mu.RUnlock()

	if i2cpSession == nil {
		return nil, fmt.Errorf("underlying I2CP session not available")
	}

	resultCh := make(chan *go_i2cp.Destination, 1)
	sess.registerPendingLookup(name, resultCh)

	if err := i2cpSession.LookupDestinationWithContext(ctx, name, timeout); err != nil {
		sess.removePendingLookup(name, resultCh)
		return nil, err
	}

	select {
	case dest := <-resultCh:
		return dest, nil
	case <-sess.Done():
		sess.removePendingLookup(name, resultCh)
		return nil, fmt.Errorf("%w: connection lost during lookup of %s", handler.ErrRouterNotReady, name)
	case <-ctx.Done():
		sess.removePendingLookup(name, resultCh)
		return nil, ctx.Err()
	}
}

// SendMessage sends a message to a destination.
func (sess *I2CPSession) SendMessage(dest *go_i2cp.Destination, protocol uint8, srcPort, destPort uint16, payload []byte, nonce uint32) error {
	sess.mu.RLock()
	if !sess.active {
		sess.mu.RUnlock()
		return fmt.Errorf("session is not active")
	}
	session := sess.session
	sess.mu.RUnlock()

	// Create payload stream
	stream := go_i2cp.NewStream(payload)

	return session.SendMessage(dest, protocol, srcPort, destPort, stream, nonce)
}
