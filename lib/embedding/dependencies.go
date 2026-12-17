package embedding

import (
	"time"

	"github.com/go-i2p/go-sam-bridge/lib/destination"
	"github.com/go-i2p/go-sam-bridge/lib/handler"
	"github.com/go-i2p/go-sam-bridge/lib/i2cp"
	"github.com/go-i2p/go-sam-bridge/lib/session"
	"github.com/go-i2p/logger"
)

// Dependencies bundles shared resources used by handlers.
// This struct is passed to handler registrar functions to allow
// access to common dependencies without tight coupling.
type Dependencies struct {
	// Registry manages all active sessions.
	Registry session.Registry

	// I2CPProvider creates I2CP sessions for SAM sessions.
	I2CPProvider session.I2CPSessionProvider

	// DestManager handles I2P destination creation and management.
	DestManager destination.Manager

	// DestResolver resolves I2P hostnames and .b32.i2p addresses via I2CP.
	// The I2CP server provides hosts.txt resolution by default.
	DestResolver handler.DestinationResolver

	// I2CPClient is the I2CP client used to create streaming and datagram connections.
	// When non-nil, DefaultHandlerRegistrar wires StreamManagers for STREAM sessions
	// and DatagramConns for DATAGRAM/RAW/DATAGRAM2/DATAGRAM3 sessions.
	I2CPClient *i2cp.Client

	// NamingHosts is the local hosts.txt table consulted before any network
	// lookup for NAMING LOOKUP. Nil means "load the bundled default table".
	NamingHosts *i2cp.HostsTxtDestinationResolver

	// NamingResolveTimeout bounds a whole NAMING LOOKUP. Zero uses
	// handler.DefaultResolveTimeout.
	NamingResolveTimeout time.Duration

	// NamingSessionWait bounds how long NAMING LOOKUP waits for an active I2CP
	// session before reporting the router as not ready. Zero uses
	// i2cp.DefaultSessionWait.
	NamingSessionWait time.Duration

	// DatagramPort is the local UDP port for datagram sessions (default 7655).
	DatagramPort int

	// Logger is the structured logger for all components.
	Logger *logger.Logger
}

// newDependencies creates a Dependencies struct from the configuration.
// It initializes any nil dependencies with their default implementations.
func newDependencies(cfg *Config) *Dependencies {
	deps := &Dependencies{
		Registry:             cfg.Registry,
		I2CPProvider:         cfg.I2CPProvider,
		DestManager:          destination.NewManager(),
		DestResolver:         cfg.DestinationResolver,
		I2CPClient:           cfg.I2CPClient,
		NamingHosts:          cfg.NamingHosts,
		NamingResolveTimeout: cfg.NamingResolveTimeout,
		NamingSessionWait:    cfg.NamingSessionWait,
		DatagramPort:         cfg.DatagramPort,
		Logger:               cfg.Logger,
	}

	// Create default registry if not provided
	if deps.Registry == nil {
		deps.Registry = session.NewRegistry()
	}

	// Create default logger if not provided
	if deps.Logger == nil {
		deps.Logger = logger.GetGoI2PLogger()
		if cfg.Debug {
			deps.Logger.SetLevel(logger.DebugLevel)
		} else {
			deps.Logger.SetLevel(logger.InfoLevel)
		}
	}

	return deps
}
