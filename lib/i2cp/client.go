// Package i2cp provides I2CP client integration for the SAM bridge.
// This package wraps the go-i2cp library to provide session management
// and tunnel operations required by the SAM protocol.
//
// The I2CP (I2P Control Protocol) is the low-level protocol used to
// communicate with the I2P router for creating sessions, sending messages,
// and managing tunnel lifecycles.
//
// See PLAN.md section 1.7 for integration requirements.
// See SAMv3.md for how SAM sessions map to I2CP sessions.
package i2cp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/go-i2p/logger"

	go_i2cp "github.com/go-i2p/go-i2cp"
)

// Ensure interface is not nil at compile time
var _ = (*go_i2cp.Client)(nil)

// Client wraps the go-i2cp client to provide a SAM-friendly interface.
// It manages the connection to the I2P router and session lifecycle.
//
// Thread-safety: All methods are safe for concurrent use.
// Sessions from CreateSessionForSAM have a connection of their own, as in
// Java I2P: routers keep one session per connection, and close the connection
// when its session is destroyed.
type Client struct {
	mu sync.RWMutex

	// i2cpClient is the underlying go-i2cp client.
	i2cpClient *go_i2cp.Client

	// config holds the I2CP connection configuration.
	config *ClientConfig

	// connected indicates if we have an active router connection.
	connected bool

	// sessions tracks active I2CP sessions by SAM session ID.
	sessions map[string]*I2CPSession

	// callbacks holds the client-level callbacks.
	callbacks *ClientCallbacks

	// ioCancel cancels the background ProcessIO pump goroutine.
	// Guarded by mu.
	ioCancel context.CancelFunc

	// life ends with Close, which also ends the creation of sessions.
	// Guarded by mu.
	life    context.Context
	endLife context.CancelFunc
}

// errClientClosed is returned for sessions that are created during or after Close.
var errClientClosed = errors.New("I2CP client is closed")

// ClientConfig holds configuration for connecting to the I2P router.
type ClientConfig struct {
	// RouterAddr is the I2CP router address (default: 127.0.0.1:7654).
	RouterAddr string

	// Username is the optional I2CP username for authentication.
	Username string

	// Password is the optional I2CP password for authentication.
	Password string

	// TLSEnabled enables TLS for the I2CP connection.
	TLSEnabled bool

	// TLSInsecure allows insecure TLS connections (for testing).
	TLSInsecure bool

	// ConnectTimeout is the timeout for connecting to the router.
	ConnectTimeout time.Duration

	// SessionTimeout is the timeout for session creation.
	SessionTimeout time.Duration
}

// DefaultClientConfig returns a ClientConfig with sensible defaults.
// Uses standard I2CP port 7654 on localhost.
func DefaultClientConfig() *ClientConfig {
	return &ClientConfig{
		RouterAddr:     "127.0.0.1:7654",
		ConnectTimeout: 30 * time.Second,
		SessionTimeout: 60 * time.Second,
	}
}

// ClientCallbacks holds callbacks for client-level events.
type ClientCallbacks struct {
	// OnConnected is called when the router connection is established.
	OnConnected func()

	// OnDisconnected is called when the router connection is lost.
	OnDisconnected func(err error)

	// OnRouterInfo is called when router info is received.
	OnRouterInfo func(version string)
}

// NewClient creates a new I2CP client with the given configuration.
// The client is not connected until Connect() is called.
//
// Per PLAN.md section 1.7: The client wrapper provides connection to
// the I2P router and session creation capabilities.
func NewClient(config *ClientConfig) *Client {
	if config == nil {
		config = DefaultClientConfig()
	}

	life, endLife := context.WithCancel(context.Background())
	return &Client{
		config:   config,
		sessions: make(map[string]*I2CPSession),
		life:     life,
		endLife:  endLife,
	}
}

// Connect establishes a connection to the I2P router.
// This must be called before creating any sessions.
//
// The connection process:
//  1. Parse router address and configure go-i2cp properties
//  2. Create go-i2cp client with callbacks
//  3. Establish TCP/TLS connection to router
//  4. Start I2CP message processing
//
// Returns an error if the connection fails or times out.
func (c *Client) Connect(ctx context.Context) error {
	log.WithFields(logger.Fields{"pkg": "i2cp", "func": "Client.Connect", "addr": c.config.RouterAddr}).Debug("Connecting to I2P router")
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.connected {
		return nil // Already connected
	}

	// Parse host and port from RouterAddr
	host, port, err := net.SplitHostPort(c.config.RouterAddr)
	if err != nil {
		return fmt.Errorf("invalid router address %q: %w", c.config.RouterAddr, err)
	}

	// Create go-i2cp client with our callbacks
	callbacks := &go_i2cp.ClientCallBacks{
		OnConnect:    c.onConnect,
		OnDisconnect: c.onDisconnect,
	}

	i2cpClient := go_i2cp.NewClient(callbacks)

	// Configure I2CP properties
	i2cpClient.SetProperty("i2cp.tcp.host", host)
	i2cpClient.SetProperty("i2cp.tcp.port", port)

	if c.config.Username != "" {
		i2cpClient.SetProperty("i2cp.username", c.config.Username)
	}
	if c.config.Password != "" {
		i2cpClient.SetProperty("i2cp.password", c.config.Password)
	}
	if c.config.TLSEnabled {
		i2cpClient.SetProperty("i2cp.SSL", "true")
	}
	if c.config.TLSInsecure {
		i2cpClient.SetProperty("i2cp.SSL.insecure", "true")
	}

	// Apply timeout to context if not already set
	connectCtx := ctx
	if c.config.ConnectTimeout > 0 {
		var cancel context.CancelFunc
		connectCtx, cancel = context.WithTimeout(ctx, c.config.ConnectTimeout)
		defer cancel()
	}

	// Connect to the I2P router
	if err := i2cpClient.Connect(connectCtx); err != nil {
		log.WithFields(logger.Fields{"pkg": "i2cp", "func": "Client.Connect", "addr": c.config.RouterAddr}).WithError(err).Error("Failed to connect to I2P router")
		return fmt.Errorf("failed to connect to I2P router at %s: %w", c.config.RouterAddr, err)
	}

	// Start the I2CP message processing loop in a background goroutine.
	// go-i2cp's ProcessIO is a one-shot pump: it flushes the output queue and
	// processes whatever is already readable, then returns. The embedder must
	// call it repeatedly (see go-i2cp client_connect.go CreateSession docs),
	// otherwise responses such as SessionStatus are never read and session
	// creation hangs until the router closes the idle connection.
	// If ProcessIO returns an error it means the router connection dropped or
	// the client was closed; invoke onDisconnect so callers can react
	// (e.g. reconnect, surface error).
	go func() {
		ctx, cancel := context.WithCancel(context.Background())
		c.mu.Lock()
		c.ioCancel = cancel
		c.mu.Unlock()

		for {
			err := i2cpClient.ProcessIO(ctx)
			if err == nil {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			// Stop cleanly when the client is closed or the context is
			// cancelled; otherwise surface the disconnect to callers.
			if errors.Is(err, go_i2cp.ErrClientClosed) || ctx.Err() != nil {
				cancel()
				return
			}
			cancel()
			c.onDisconnect(i2cpClient, err.Error(), nil)
			return
		}
	}()

	c.i2cpClient = i2cpClient
	c.connected = true
	if c.life.Err() != nil {
		c.life, c.endLife = context.WithCancel(context.Background())
	}

	log.WithFields(logger.Fields{"pkg": "i2cp", "func": "Client.Connect", "addr": c.config.RouterAddr}).Info("Connected to I2P router")

	return nil
}

// Close closes the connection to the I2P router and all sessions.
// Safe to call multiple times.
func (c *Client) Close() error {
	c.mu.Lock()
	// Sessions have connections of their own, so there can be some without c.connected
	c.connected = false
	c.endLife()
	sessions := c.sessions
	c.sessions = make(map[string]*I2CPSession)
	c.mu.Unlock()

	// Close all active sessions, without the lock as they unregister themselves
	for _, sess := range sessions {
		if err := sess.Close(); err != nil {
			// Log but continue closing other sessions
			_ = err // Suppress unused error
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	// Stop the background ProcessIO pump before closing the client so the
	// pump goroutine exits promptly instead of spinning on a closed client.
	if c.ioCancel != nil {
		c.ioCancel()
		c.ioCancel = nil
	}

	// Close the I2CP client
	if c.i2cpClient != nil {
		c.i2cpClient.Close()
		c.i2cpClient = nil
	}

	return nil
}

// IsConnected returns true if connected to the I2P router.
func (c *Client) IsConnected() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.connected
}

// I2CPClient returns the underlying go-i2cp client.
// This allows direct access for advanced operations.
// Returns nil if not connected.
func (c *Client) I2CPClient() *go_i2cp.Client {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.i2cpClient
}

// GetSession returns the I2CP session for the given SAM session ID.
// Returns nil if no session exists with that ID.
func (c *Client) GetSession(samSessionID string) *I2CPSession {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sessions[samSessionID]
}

// GetFirstSession returns any available I2CP session.
// This is useful for operations like NAMING LOOKUP that need a session
// for I2CP queries but don't require a specific session.
// Returns nil if no sessions are registered.
func (c *Client) GetFirstSession() *I2CPSession {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, sess := range c.sessions {
		return sess
	}
	return nil
}

// RegisterSession registers an I2CP session with a SAM session ID.
// This allows looking up sessions by their SAM identifier.
func (c *Client) RegisterSession(samSessionID string, sess *I2CPSession) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessions[samSessionID] = sess
}

// UnregisterSession removes an I2CP session registration.
func (c *Client) UnregisterSession(samSessionID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.sessions, samSessionID)
}

// RouterVersion returns the connected router's version string.
// Returns empty string if not connected or version unknown.
func (c *Client) RouterVersion() string {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if c.i2cpClient == nil {
		return ""
	}
	v := c.i2cpClient.RouterVersion()
	return v.String()
}

// onConnect is called when the I2CP connection is established.
// Matches go-i2cp ClientCallBacks.OnConnect signature.
func (c *Client) onConnect(client *go_i2cp.Client) {
	if c.callbacks != nil && c.callbacks.OnConnected != nil {
		c.callbacks.OnConnected()
	}
}

// onDisconnect is called when the I2CP connection is lost.
// Matches go-i2cp ClientCallBacks.OnDisconnect signature.
func (c *Client) onDisconnect(client *go_i2cp.Client, reason string, opaque *interface{}) {
	c.mu.Lock()
	c.connected = false
	c.mu.Unlock()

	if c.callbacks != nil && c.callbacks.OnDisconnected != nil {
		var err error
		if reason != "" {
			err = fmt.Errorf("disconnected: %s", reason)
		}
		c.callbacks.OnDisconnected(err)
	}
}

// SetCallbacks sets the client callbacks.
// Should be called before Connect().
func (c *Client) SetCallbacks(callbacks *ClientCallbacks) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.callbacks = callbacks
}

// CreateSessionForSAM creates an I2CP session for a SAM session and returns
// a handle implementing session.I2CPSessionHandle.
// This method satisfies the session.I2CPSessionProvider interface.
//
// ISSUE-003: Enables session handler to create I2CP sessions and wait for tunnels.
//
// Per SAMv3.md: "the router builds tunnels before responding with SESSION STATUS.
// This could take several seconds."
// Use the returned handle's WaitForTunnels() to block until ready.
func (c *Client) CreateSessionForSAM(ctx context.Context, samSessionID string, config *SessionConfigFromSession) (I2CPSessionHandleFromSession, error) {
	// Convert session.SessionConfig to i2cp.SessionConfig
	i2cpConfig := DefaultSessionConfig()
	if config != nil {
		i2cpConfig.SignatureType = config.SignatureType
		if len(config.EncryptionTypes) > 0 {
			i2cpConfig.EncryptionTypes = config.EncryptionTypes
		}
		i2cpConfig.InboundQuantity = config.InboundQuantity
		i2cpConfig.OutboundQuantity = config.OutboundQuantity
		i2cpConfig.InboundLength = config.InboundLength
		i2cpConfig.OutboundLength = config.OutboundLength
		i2cpConfig.InboundBackupQuantity = config.InboundBackupQuantity
		i2cpConfig.OutboundBackupQuantity = config.OutboundBackupQuantity
		i2cpConfig.FastReceive = config.FastReceive
		i2cpConfig.ReduceIdleTime = config.ReduceIdleTime
		i2cpConfig.CloseIdleTime = config.CloseIdleTime
	}

	return c.createSessionWithConnection(ctx, samSessionID, i2cpConfig)
}

// createSessionWithConnection creates a session on a new connection, which is
// closed together with the session. It doesn't need the connection of c, which
// the router may have closed since.
func (c *Client) createSessionWithConnection(ctx context.Context, samSessionID string, config *SessionConfig) (*I2CPSession, error) {
	c.mu.RLock()
	life := c.life
	c.mu.RUnlock()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(life, cancel)()

	conn := NewClient(c.config)
	done := make(chan struct{})
	ended := false              // guarded by c.mu
	var registered *I2CPSession // guarded by c.mu
	end := sync.OnceFunc(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		// A newer session can have the same ID by now
		if registered != nil && c.sessions[samSessionID] == registered {
			delete(c.sessions, samSessionID)
		}
		ended = true
		close(done)
	})
	conn.SetCallbacks(&ClientCallbacks{
		OnDisconnected: func(error) { end() },
	})
	if err := conn.Connect(ctx); err != nil {
		return nil, err
	}
	sess, err := conn.CreateSession(ctx, samSessionID, config)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	sess.mu.Lock()
	sess.done = done
	sess.onClose = func() {
		end()
		_ = conn.Close()
	}
	sess.mu.Unlock()

	c.mu.Lock()
	closed := life.Err() != nil
	if !closed && !ended {
		registered = sess
		c.sessions[samSessionID] = sess
	}
	c.mu.Unlock()
	if closed {
		_ = sess.Close()
		return nil, errClientClosed
	}
	return sess, nil
}

// SessionConfigFromSession is an alias type for session package configs.
// We use this to avoid importing session package and creating circular deps.
// The actual conversion happens at the call site.
type SessionConfigFromSession = struct {
	SignatureType          int
	EncryptionTypes        []int
	InboundQuantity        int
	OutboundQuantity       int
	InboundLength          int
	OutboundLength         int
	InboundBackupQuantity  int
	OutboundBackupQuantity int
	FastReceive            bool
	ReduceIdleTime         int
	CloseIdleTime          int
}

// I2CPSessionHandleFromSession is an alias for the session.I2CPSessionHandle interface.
// We define it here to avoid importing session package.
type I2CPSessionHandleFromSession interface {
	WaitForTunnels(ctx context.Context) error
	IsTunnelReady() bool
	Close() error
	DestinationBase64() string
}

// Compile-time check that I2CPSession implements I2CPSessionHandleFromSession.
var _ I2CPSessionHandleFromSession = (*I2CPSession)(nil)
