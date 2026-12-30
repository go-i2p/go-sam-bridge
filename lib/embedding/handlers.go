package embedding

import (
	"strconv"
	"time"

	"github.com/go-i2p/go-datagrams"
	"github.com/go-i2p/logger"

	"github.com/go-i2p/go-sam-bridge/lib/bridge"
	"github.com/go-i2p/go-sam-bridge/lib/handler"
	"github.com/go-i2p/go-sam-bridge/lib/i2cp"
	"github.com/go-i2p/go-sam-bridge/lib/session"
	samstreaming "github.com/go-i2p/go-sam-bridge/lib/streaming"
	gostreaming "github.com/go-i2p/go-streaming"
)

// DefaultHandlerRegistrar returns a HandlerRegistrarFunc that registers
// all standard SAM command handlers. This is the default handler setup
// used when no custom HandlerRegistrar is provided.
//
// This registers handlers for:
//   - HELLO VERSION (handshake)
//   - SESSION CREATE/ADD/REMOVE
//   - STREAM CONNECT/ACCEPT/FORWARD
//   - DATAGRAM SEND
//   - RAW SEND
//   - NAMING LOOKUP
//   - DEST GENERATE
//   - PING
//   - QUIT/STOP/EXIT
//   - HELP
//   - AUTH ENABLE/DISABLE/ADD/REMOVE (if authentication enabled)
func DefaultHandlerRegistrar() HandlerRegistrarFunc {
	return func(router *handler.Router, deps *Dependencies) {
		log := deps.Logger

		// Register HELLO handler (must be first command per SAMv3.md)
		helloConfig := handler.DefaultHelloConfig()
		helloHandler := handler.NewHelloHandler(helloConfig)
		router.Register("HELLO VERSION", helloHandler)
		log.WithFields(logger.Fields{"pkg": "embedding", "func": "DefaultHandlerRegistrar"}).Debug("Registered HELLO VERSION handler")

		// Create STREAM handlers
		streamConnector := handler.NewStreamingConnector()
		streamAcceptor := handler.NewStreamingAcceptor()
		streamForwarder := handler.NewStreamingForwarder()

		// Create NAMING handler early so session callback can wire leaseset provider
		namingHandler := handler.NewNamingHandler(deps.DestManager)
		wireNamingResolver(namingHandler, deps)

		// Register SESSION handler with I2CP provider for tunnel waiting
		sessionHandler := handler.NewSessionHandler(deps.DestManager)
		if deps.I2CPProvider != nil {
			sessionHandler.SetI2CPProvider(deps.I2CPProvider)
		}

		// Set session created callback to wire StreamManager per session
		sessionHandler.SetSessionCreatedCallback(createStreamManagerCallback(
			deps, streamConnector, streamAcceptor, streamForwarder, namingHandler,
		))

		router.Register("SESSION CREATE", sessionHandler)
		router.Register("SESSION ADD", sessionHandler)
		router.Register("SESSION REMOVE", sessionHandler)
		log.WithFields(logger.Fields{"pkg": "embedding", "func": "DefaultHandlerRegistrar"}).Debug("Registered SESSION handlers")

		// Register STREAM handlers
		streamHandler := handler.NewStreamHandler(streamConnector, streamAcceptor, streamForwarder)
		router.Register("STREAM CONNECT", streamHandler)
		router.Register("STREAM ACCEPT", streamHandler)
		router.Register("STREAM FORWARD", streamHandler)
		log.WithFields(logger.Fields{"pkg": "embedding", "func": "DefaultHandlerRegistrar"}).Debug("Registered STREAM handlers")

		// Register DATAGRAM handler
		handler.RegisterDatagramHandler(router)
		log.WithFields(logger.Fields{"pkg": "embedding", "func": "DefaultHandlerRegistrar"}).Debug("Registered DATAGRAM handler")

		// Register RAW handler
		rawHandler := handler.NewRawHandler()
		router.Register("RAW SEND", rawHandler)
		log.WithFields(logger.Fields{"pkg": "embedding", "func": "DefaultHandlerRegistrar"}).Debug("Registered RAW handler")

		// Register NAMING handler
		router.Register("NAMING LOOKUP", namingHandler)
		log.WithFields(logger.Fields{"pkg": "embedding", "func": "DefaultHandlerRegistrar"}).Debug("Registered NAMING handler")

		// Register DEST handler
		destHandler := handler.NewDestHandler(deps.DestManager)
		router.Register("DEST GENERATE", destHandler)
		log.WithFields(logger.Fields{"pkg": "embedding", "func": "DefaultHandlerRegistrar"}).Debug("Registered DEST handler")

		// Register PING handler
		handler.RegisterPingHandler(router)
		log.WithFields(logger.Fields{"pkg": "embedding", "func": "DefaultHandlerRegistrar"}).Debug("Registered PING handler")

		// Register utility handlers (QUIT, HELP, etc.)
		handler.RegisterUtilityHandlers(router)
		handler.RegisterHelpHandler(router)
		log.WithFields(logger.Fields{"pkg": "embedding", "func": "DefaultHandlerRegistrar"}).Debug("Registered utility handlers")

		log.WithFields(logger.Fields{"pkg": "embedding", "func": "DefaultHandlerRegistrar", "count": router.Count()}).Info("All SAM command handlers registered")
	}
}

// RegisterAuthHandlers adds authentication handlers to a router.
// Call this separately when authentication is enabled.
func RegisterAuthHandlers(router *handler.Router, authStore *bridge.AuthStore, deps *Dependencies) {
	handler.RegisterAuthHandlers(router, authStore)
	deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "RegisterAuthHandlers"}).Debug("Registered AUTH handlers")
}

// wireNamingResolver configures the NAMING LOOKUP destination resolver on the
// given handler, preferring an explicit resolver, then the default chain
// (local hosts.txt table + I2CP network lookup), then a hosts-only table when
// there is no I2CP client.
//
// The local table is consulted first so names already in the bundled address
// book resolve without an active I2CP session or tunnels. This is the fix for
// the cold-start ordering problem where even a bundled name failed with
// "no active session available for lookup" for the first minutes of a run.
func wireNamingResolver(namingHandler *handler.NamingHandler, deps *Dependencies) {
	log := deps.Logger
	const fn = "wireNamingResolver"

	if deps.DestResolver != nil {
		namingHandler.SetDestinationResolver(deps.DestResolver)
		if deps.NamingResolveTimeout > 0 {
			namingHandler.SetResolveTimeout(deps.NamingResolveTimeout)
		}
		return
	}

	if deps.I2CPClient != nil {
		// Network HostLookup query timeout uses the adapter default; the
		// end-to-end budget is the handler's resolveTimeout below.
		resolver, err := i2cp.NewDefaultDestinationResolver(
			deps.I2CPClient, deps.NamingHosts, 0, deps.NamingSessionWait,
		)
		if err != nil {
			log.WithFields(logger.Fields{"pkg": "embedding", "func": fn}).WithError(err).
				Warn("Failed to build NAMING resolver; hostnames will return KEY_NOT_FOUND")
			return
		}
		namingHandler.SetDestinationResolver(resolver)
		if deps.NamingResolveTimeout > 0 {
			namingHandler.SetResolveTimeout(deps.NamingResolveTimeout)
		}
		log.WithFields(logger.Fields{"pkg": "embedding", "func": fn}).
			Debug("Auto-wired NAMING resolver (local hosts.txt + I2CP lookup)")
		return
	}

	// No I2CP client: network lookups are impossible, but the bundled table
	// still answers plain .i2p names.
	hosts := deps.NamingHosts
	if hosts == nil {
		var err error
		hosts, err = i2cp.NewHostsTxtDestinationResolver()
		if err != nil {
			log.WithFields(logger.Fields{"pkg": "embedding", "func": fn}).WithError(err).
				Warn("Failed to load local hosts.txt; hostnames will return KEY_NOT_FOUND")
			return
		}
	}
	namingHandler.SetDestinationResolver(hosts)
	log.WithFields(logger.Fields{"pkg": "embedding", "func": fn}).
		Debug("Auto-wired local hosts.txt NAMING resolver (no I2CP client)")
}

// createStreamManagerCallback creates a session callback that wires
// StreamManager for STREAM sessions, DatagramConn for datagram/raw sessions,
// and LeasesetLookupProvider for NAMING LOOKUP OPTIONS=true.
// This is internal and not exported.
func createStreamManagerCallback(
	deps *Dependencies,
	connector *handler.StreamingConnector,
	acceptor *handler.StreamingAcceptor,
	forwarder *handler.StreamingForwarder,
	namingHandler *handler.NamingHandler,
) handler.SessionCreatedCallback {
	var leasesetWired bool
	return func(sess session.Session, i2cpHandle session.I2CPSessionHandle) {
		if i2cpHandle == nil || deps.I2CPClient == nil {
			deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "createStreamManagerCallback", "sessionID": sess.ID(), "style": sess.Style()}).Warn("Session created without I2CP transport: STREAM/DATAGRAM/RAW send not available until I2CP is connected")
			return
		}

		i2cpSess, ok := i2cpHandle.(*i2cp.I2CPSession)
		if !ok {
			deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "createStreamManagerCallback", "sessionID": sess.ID()}).Warn("Cannot wire session: unexpected I2CP session type")
			return
		}

		// Wire LeasesetLookupProvider on first I2CP session (AUDIT: NAMING OPTIONS wiring)
		if !leasesetWired && namingHandler != nil {
			if adapter, err := i2cp.NewLeasesetAdapter(i2cpSess); err == nil {
				namingHandler.SetLeasesetProvider(adapter)
				leasesetWired = true
				deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "createStreamManagerCallback"}).Debug("Auto-wired LeasesetLookupProvider for NAMING LOOKUP OPTIONS=true")
			}
		}

		switch sess.Style() {
		case session.StyleStream:
			if streamManager := newStreamManager(deps, i2cpSess, sess); streamManager != nil {
				wireStreamManager(deps, streamManager, sess, connector, acceptor, forwarder)
			}
		case session.StyleDatagram, session.StyleRaw, session.StyleDatagram2, session.StyleDatagram3:
			wireDatagramConn(deps, i2cpSess, sess)
		case session.StylePrimary, session.StyleMaster:
			wirePrimarySession(deps, i2cpSess, sess, connector, acceptor, forwarder)
		}
	}
}

// newStreamManager creates the StreamManager of an I2CP session. There must be
// only one, as it answers packets of streams it doesn't know with a reset.
func newStreamManager(deps *Dependencies, i2cpSess *i2cp.I2CPSession, sess session.Session) *gostreaming.StreamManager {
	sessionID := sess.ID()
	underlyingSession := i2cpSess.Session()
	underlyingClient := i2cpSess.I2CPClient()
	if underlyingSession == nil || underlyingClient == nil {
		deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "newStreamManager", "sessionID": sessionID}).Warn("Cannot create StreamManager: no underlying I2CP session/client")
		return nil
	}

	streamManager, err := gostreaming.NewStreamManagerFromSession(underlyingClient, underlyingSession)
	if err != nil {
		deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "newStreamManager", "sessionID": sessionID}).WithError(err).Warn("Failed to create StreamManager from session")
		return nil
	}
	streamManager.SetConnectDelay(connectDelay(sess))
	i2cpSess.SetStreamCallbacks(streamManager.GetSessionCallbacks())
	return streamManager
}

// connectDelay returns the i2p.streaming.connectDelay option of a session, which
// is in milliseconds. If it is set, STREAM CONNECT succeeds at once, and the
// first data the client sends goes out along with the connection request.
func connectDelay(sess session.Session) time.Duration {
	configured, ok := sess.(interface{ Config() *session.SessionConfig })
	if !ok || configured.Config() == nil {
		return 0
	}
	ms, err := strconv.Atoi(configured.Config().I2CPOptions["i2p.streaming.connectDelay"])
	if err != nil || ms < 0 {
		return 0
	}
	return time.Duration(ms) * time.Millisecond
}

// wireStreamManager registers the StreamManager for a STREAM session.
func wireStreamManager(
	deps *Dependencies,
	streamManager *gostreaming.StreamManager,
	sess session.Session,
	connector *handler.StreamingConnector,
	acceptor *handler.StreamingAcceptor,
	forwarder *handler.StreamingForwarder,
) {
	sessionID := sess.ID()
	adapter, err := samstreaming.NewAdapter(streamManager)
	if err != nil {
		deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "wireStreamManager", "sessionID": sessionID}).WithError(err).Warn("Failed to create StreamManager adapter")
		return
	}

	if configured, ok := sess.(interface{ Config() *session.SessionConfig }); ok && configured.Config() != nil {
		adapter.SetListenPort(uint16(configured.Config().ListenPort))
	}

	connector.RegisterManager(sessionID, adapter)
	if err := acceptor.RegisterManager(sessionID, adapter); err != nil {
		deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "wireStreamManager", "sessionID": sessionID}).WithError(err).Warn("Failed to register acceptor StreamManager")
	}
	forwarder.RegisterManager(sessionID, adapter)

	deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "wireStreamManager", "sessionID": sessionID}).Debug("Registered StreamManager for STREAM session")
}

// wireDatagramConn creates and sets a DatagramConn for a datagram/raw session.
func wireDatagramConn(deps *Dependencies, i2cpSess *i2cp.I2CPSession, sess session.Session) {
	setter, ok := sess.(session.DatagramConnSetter)
	if !ok {
		return
	}

	underlyingSession := i2cpSess.Session()
	if underlyingSession == nil {
		deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "wireDatagramConn", "sessionID": sess.ID()}).Warn("Cannot create DatagramConn: no underlying I2CP session")
		return
	}

	localPort := uint16(deps.DatagramPort)
	protocol := datagramProtocolForStyle(sess.Style())

	conn, err := datagrams.NewDatagramConnWithProtocol(underlyingSession, localPort, protocol)
	if err != nil {
		deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "wireDatagramConn", "sessionID": sess.ID()}).WithError(err).Warn("Failed to create DatagramConn for session")
		return
	}

	setter.SetDatagramConn(conn)
	deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "wireDatagramConn", "sessionID": sess.ID(), "style": sess.Style()}).Debug("Wired DatagramConn for datagram session")
}

// wirePrimarySession sets up a PRIMARY session by registering a subsession callback
// that wires transport (StreamManager or DatagramConn) for each subsession as it is added.
// This enables subsessions to receive and send data using the parent session's I2CP tunnels.
func wirePrimarySession(
	deps *Dependencies,
	i2cpSess *i2cp.I2CPSession,
	sess session.Session,
	connector *handler.StreamingConnector,
	acceptor *handler.StreamingAcceptor,
	forwarder *handler.StreamingForwarder,
) {
	primary, ok := sess.(*session.PrimarySessionImpl)
	if !ok {
		deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "wirePrimarySession", "sessionID": sess.ID()}).Warn("Cannot wire PRIMARY session: unexpected type")
		return
	}

	var streamManager *gostreaming.StreamManager
	primary.SetSubsessionCreatedCallback(func(sub session.Session, _ *session.PrimarySessionImpl) {
		switch sub.Style() {
		case session.StyleStream:
			if streamManager == nil {
				streamManager = newStreamManager(deps, i2cpSess, sess)
			}
			if streamManager != nil {
				wireStreamManager(deps, streamManager, sub, connector, acceptor, forwarder)
			}
		case session.StyleDatagram, session.StyleRaw, session.StyleDatagram2, session.StyleDatagram3:
			wireDatagramConn(deps, i2cpSess, sub)
		}
		deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "wirePrimarySession.subsessionCallback", "subsessionID": sub.ID(), "style": sub.Style()}).Debug("Wired transport for PRIMARY subsession")
	})

	deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "wirePrimarySession", "sessionID": sess.ID()}).Debug("Wired PRIMARY session with subsession callback")
}

// datagramProtocolForStyle returns the I2CP protocol number for the given SAM session style.
func datagramProtocolForStyle(style session.Style) uint8 {
	switch style {
	case session.StyleRaw:
		return datagrams.ProtocolRaw
	case session.StyleDatagram2:
		return datagrams.ProtocolDatagram2
	case session.StyleDatagram3:
		return datagrams.ProtocolDatagram3
	default: // StyleDatagram
		return datagrams.ProtocolDatagram1
	}
}
