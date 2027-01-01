package embedding

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-i2p/go-i2p/lib/config"
	"github.com/go-i2p/go-i2p/lib/embedded"
	"github.com/go-i2p/logger"

	"github.com/go-i2p/go-sam-bridge/lib/bridge"
	"github.com/go-i2p/go-sam-bridge/lib/datagram"
	"github.com/go-i2p/go-sam-bridge/lib/i2cp"
)

// Lifecycle defines the interface for controlling a Bridge.
type Lifecycle interface {
	// Start begins serving SAM connections. Non-blocking.
	// Returns an error if the bridge cannot start.
	Start(ctx context.Context) error

	// Stop gracefully shuts down the bridge.
	// The context can be used to set a timeout for shutdown.
	Stop(ctx context.Context) error

	// Wait blocks until the bridge has stopped.
	// Returns any error that caused the shutdown.
	Wait() error

	// Running returns true if the bridge is actively serving.
	Running() bool
}

// Bridge is an embeddable SAM bridge server.
// It implements the Lifecycle interface for easy integration.
type Bridge struct {
	config         *Config
	deps           *Dependencies
	server         *bridge.Server
	embeddedRouter embedded.EmbeddedRouter
	connectI2CP    bool // the bridge connects and closes the I2CP client
	udpListener    *datagram.UDPListener

	mu       sync.Mutex
	running  atomic.Bool
	done     chan struct{}
	err      error
	cancelFn context.CancelFunc
	stopOnce sync.Once
}

// Ensure Bridge implements Lifecycle.
var _ Lifecycle = (*Bridge)(nil)

// New creates a new Bridge with the given options.
// Options are applied to a default configuration.
// Returns an error if configuration is invalid.
func New(opts ...Option) (*Bridge, error) {
	cfg, err := buildConfig(opts)
	if err != nil {
		return nil, err
	}

	deps := newDependencies(cfg)

	embeddedRouter, err := createEmbeddedRouter(cfg)
	if err != nil {
		return nil, err
	}

	// The SAM bridge inherently needs an I2CP session to survive. Unless the
	// caller takes care of it, configure an I2CP client for the SAM API to use,
	// which connects to the embedded router or to the one already running.
	connectI2CP := embeddedRouter != nil || cfg.I2CPProvider == nil
	if connectI2CP {
		if err := ensureEmbeddedI2CP(cfg, deps); err != nil {
			return nil, err
		}
	}

	server, err := createServer(cfg, deps)
	if err != nil {
		return nil, err
	}

	// Create UDP listener for datagram port 7655 if configured
	var udpListener *datagram.UDPListener
	if cfg.DatagramPort > 0 {
		udpAddr := fmt.Sprintf(":%d", cfg.DatagramPort)
		udpListener = datagram.NewUDPListener(udpAddr, deps.Registry)
	}

	return &Bridge{
		config:         cfg,
		deps:           deps,
		server:         server,
		embeddedRouter: embeddedRouter,
		connectI2CP:    connectI2CP,
		udpListener:    udpListener,
		done:           make(chan struct{}),
	}, nil
}

// buildConfig creates and validates the bridge configuration.
func buildConfig(opts []Option) (*Config, error) {
	cfg := DefaultConfig()
	for _, opt := range opts {
		opt(cfg)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// createServer creates and configures the bridge server.
func createServer(cfg *Config, deps *Dependencies) (*bridge.Server, error) {
	bridgeConfig := cfg.toBridgeConfig()
	server, err := bridge.NewServer(bridgeConfig, deps.Registry)
	if err != nil {
		return nil, err
	}

	registerHandlers(cfg, server, deps)
	return server, nil
}

// registerHandlers registers command handlers on the server.
func registerHandlers(cfg *Config, server *bridge.Server, deps *Dependencies) {
	registrar := cfg.HandlerRegistrar
	if registrar == nil {
		registrar = DefaultHandlerRegistrar()
	}
	registrar(server.Router(), deps)

	authStore := server.AuthStore()
	if authStore != nil && authStore.IsAuthEnabled() {
		RegisterAuthHandlers(server.Router(), authStore, deps)
	}
}

// createEmbeddedRouter creates an embedded router if needed.
func createEmbeddedRouter(cfg *Config) (embedded.EmbeddedRouter, error) {
	bridgeConfig := cfg.toBridgeConfig()
	if !checkPortAvailable(bridgeConfig.I2CPAddr) {
		return nil, nil
	}

	routercfg := config.DefaultRouterConfig()
	routercfg.I2CP.Address = bridgeConfig.I2CPAddr

	router, err := embedded.NewStandardEmbeddedRouter(routercfg)
	if err != nil {
		return nil, err
	}

	if err := router.Configure(routercfg); err != nil {
		return nil, err
	}

	return router, nil
}

// ensureEmbeddedI2CP configures an I2CP client and session provider for the
// SAM API. The SAM bridge inherently needs an I2CP session to survive, so there
// must always be an I2CP client for the bridge to use, whether the router is
// embedded or was already running.
//
// The client is created here (unconnected) and connected once the router's I2CP
// port is up (see Bridge.startEmbeddedRouter).
// Existing user-provided I2CPClient/I2CPProvider values are preserved.
func ensureEmbeddedI2CP(cfg *Config, deps *Dependencies) error {
	if cfg.I2CPClient == nil {
		cfg.I2CPClient = i2cp.NewClient(&i2cp.ClientConfig{
			RouterAddr:     cfg.I2CPAddr,
			Username:       cfg.I2CPUsername,
			Password:       cfg.I2CPPassword,
			ConnectTimeout: cfg.EmbeddedRouterTimeout,
			SessionTimeout: cfg.EmbeddedRouterTimeout,
		})
		deps.I2CPClient = cfg.I2CPClient
	}
	if cfg.I2CPProvider == nil {
		cfg.I2CPProvider = newClientI2CPProviderAdapter(cfg.I2CPClient)
		deps.I2CPProvider = cfg.I2CPProvider
	}
	return nil
}

// Start begins serving SAM connections.
// The context is used for cancellation - when cancelled, the bridge stops.
// This method is non-blocking and returns immediately after starting.
func (b *Bridge) Start(ctx context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.running.Load() {
		return ErrBridgeAlreadyRunning
	}

	if err := b.startEmbeddedRouter(); err != nil {
		return err
	}

	b.startUDPListener()

	runCtx, cancel := context.WithCancel(ctx)
	b.cancelFn = cancel

	if err := b.startTCPServer(); err != nil {
		b.cleanupStartupResources()
		return err
	}

	b.running.Store(true)
	b.watchContext(runCtx)

	b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.Start", "addr": b.config.ListenAddr}).Info("SAM bridge started")

	return nil
}

func (b *Bridge) startEmbeddedRouter() error {
	// Only start embedded router if we created one (port was available during New()).
	if b.embeddedRouter == nil {
		if b.connectI2CP {
			return b.connectToRouter()
		}
		return nil
	}

	if err := b.embeddedRouter.Start(); err != nil {
		return err
	}

	timeout := b.config.EmbeddedRouterTimeout
	if timeout <= 0 {
		timeout = DefaultEmbeddedRouterTimeout
	}
	deadline := time.Now().Add(timeout)
	for checkPortAvailable(b.config.I2CPAddr) {
		if time.Now().After(deadline) {
			return ErrEmbeddedRouterTimeout
		}
		time.Sleep(500 * time.Millisecond)
	}

	// The embedded router's I2CP port is up: connect the I2CP client that was
	// configured for the SAM API so sessions get I2CP transports.
	if err := b.connectToRouter(); err != nil {
		return err
	}

	b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.startEmbeddedRouter"}).Info("Embedded router started")
	return nil
}

// connectToRouter connects the bridge's I2CP client to the embedded router, or
// to the one already running. It is a no-op when no I2CP client is configured
// or already connected.
func (b *Bridge) connectToRouter() error {
	client := b.deps.I2CPClient
	if client == nil || client.IsConnected() {
		return nil
	}

	if err := client.Connect(context.Background()); err != nil {
		b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.connectToRouter"}).WithError(err).Warn("Failed to connect I2CP client to router")
		return fmt.Errorf("failed to connect I2CP client to router at %s: %w", b.config.I2CPAddr, err)
	}

	b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.connectToRouter", "addr": b.config.I2CPAddr}).Info("Connected I2CP client to router")
	return nil
}

// stopEmbeddedRouter stops the embedded router and releases its resources.
// With connections to other routers, Stop only returns after Close has ended
// them, so Close must not wait for it.
func (b *Bridge) stopEmbeddedRouter(ctx context.Context) error {
	stopped := make(chan error, 1)
	go func() { stopped <- b.embeddedRouter.Stop() }()

	b.embeddedRouter.Wait()
	closeErr := b.embeddedRouter.Close()

	select {
	case err := <-stopped:
		return errors.Join(err, closeErr)
	case <-ctx.Done():
		return errors.Join(ctx.Err(), closeErr)
	}
}

func (b *Bridge) startUDPListener() {
	if b.udpListener == nil {
		return
	}

	if err := b.udpListener.Start(); err != nil {
		b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.startUDPListener"}).WithError(err).Warn("Failed to start UDP datagram listener")
		return
	}

	b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.startUDPListener", "addr": b.udpListener.Addr()}).Info("UDP datagram listener started")
}

func (b *Bridge) startTCPServer() error {
	// Disable the server's own UDP listener since the embedding layer
	// already manages UDP on the datagram port (avoids double-bind).
	b.server.Config().DatagramPort = 0

	startErrCh := make(chan error, 1)
	go b.runServer(startErrCh)

	select {
	case err := <-startErrCh:
		if err != nil {
			return fmt.Errorf("server failed to start: %w", err)
		}
	case <-time.After(100 * time.Millisecond):
		// No immediate error — listener is accepting connections.
	}

	return nil
}

func (b *Bridge) runServer(startErrCh chan<- error) {
	var err error
	if b.config.Listener != nil {
		err = b.server.Serve(b.config.Listener)
	} else {
		err = b.server.ListenAndServe()
	}

	select {
	case startErrCh <- err:
	default:
	}

	b.mu.Lock()
	b.err = err
	b.running.Store(false)
	b.mu.Unlock()

	close(b.done)
}

func (b *Bridge) cleanupStartupResources() {
	if b.udpListener != nil {
		_ = b.udpListener.Close()
	}
	if b.embeddedRouter != nil {
		_ = b.stopEmbeddedRouter(context.Background())
	}
}

func (b *Bridge) watchContext(ctx context.Context) {
	go func() {
		<-ctx.Done()
		b.Stop(context.Background())
	}()
}

// Stop gracefully shuts down the bridge.
// The context can be used to set a timeout for shutdown operations.
// Stop is safe to call concurrently; only the first call performs cleanup.
func (b *Bridge) Stop(ctx context.Context) error {
	if !b.running.Load() {
		return nil // Already stopped
	}

	b.stopOnce.Do(func() {
		b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.Stop"}).Info("Stopping SAM bridge...")

		b.running.Store(false)

		// Cancel the start context
		if b.cancelFn != nil {
			b.cancelFn()
		}

		// Close the server
		if err := b.server.Close(); err != nil {
			b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.Stop"}).WithError(err).Warn("Error closing server")
		}

		// Close all sessions
		if err := b.deps.Registry.Close(); err != nil {
			b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.Stop"}).WithError(err).Warn("Error closing sessions")
		}

		// Close UDP listener
		if b.udpListener != nil {
			if err := b.udpListener.Close(); err != nil {
				b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.Stop"}).WithError(err).Warn("Error closing UDP listener")
			} else {
				b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.Stop"}).Info("UDP datagram listener stopped")
			}
		}

		b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.Stop"}).Info("SAM bridge stopped")

		// Close the I2CP client if the bridge connected it
		if b.deps.I2CPClient != nil && b.connectI2CP {
			if err := b.deps.I2CPClient.Close(); err != nil {
				b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.Stop"}).WithError(err).Warn("Error closing I2CP client")
			}
		}

		// Stop embedded router if we started one
		if b.embeddedRouter != nil {
			if err := b.stopEmbeddedRouter(ctx); err != nil {
				b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.Stop"}).WithError(err).Warn("Error stopping embedded router")
			}
			b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.Stop"}).Info("Embedded router stopped")
		}
	})

	return nil
}

// Wait blocks until the bridge has stopped.
// Returns any error that caused the shutdown.
func (b *Bridge) Wait() error {
	<-b.done
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

// Running returns true if the bridge is actively serving.
func (b *Bridge) Running() bool {
	return b.running.Load()
}

// Server returns the underlying bridge.Server.
// This allows advanced access to the server's Router and other internals.
func (b *Bridge) Server() *bridge.Server {
	return b.server
}

// Dependencies returns the bridge's dependencies.
// This allows access to the registry, logger, etc.
func (b *Bridge) Dependencies() *Dependencies {
	return b.deps
}

// Config returns the bridge's configuration.
// This is a read-only view; modifying the returned config has no effect.
func (b *Bridge) Config() *Config {
	return b.config
}
