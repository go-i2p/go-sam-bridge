package bridge

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-i2p/logger"

	"github.com/go-i2p/go-sam-bridge/lib/datagram"
	"github.com/go-i2p/go-sam-bridge/lib/handler"
	"github.com/go-i2p/go-sam-bridge/lib/protocol"
	"github.com/go-i2p/go-sam-bridge/lib/session"
)

// Server is the SAM bridge server that accepts client connections
// and processes SAM protocol commands.
type Server struct {
	config    *Config
	listener  net.Listener
	router    *handler.Router
	registry  session.Registry
	parser    *protocol.Parser
	authStore *AuthStore

	// udpListener handles UDP datagrams on port 7655 per SAM specification.
	// May be nil if DatagramPort is 0 (disabled).
	udpListener *datagram.UDPListener

	mu          sync.Mutex
	connections map[*Connection]struct{}
	closed      atomic.Bool

	// done is closed when the server shuts down.
	done chan struct{}
}

// NewServer creates a new SAM bridge server with the given configuration.
func NewServer(config *Config, registry session.Registry) (*Server, error) {
	if err := config.Validate(); err != nil {
		log.WithFields(logger.Fields{"pkg": "bridge", "func": "NewServer"}).WithError(err).Error("Invalid server configuration")
		return nil, err
	}

	// Initialize AuthStore from config
	authStore := NewAuthStoreFromConfig(config.Auth)

	return &Server{
		config:      config,
		registry:    registry,
		router:      handler.NewRouter(),
		parser:      protocol.NewParser(),
		authStore:   authStore,
		connections: make(map[*Connection]struct{}),
		done:        make(chan struct{}),
	}, nil
}

// Router returns the command router for handler registration.
func (s *Server) Router() *handler.Router {
	return s.router
}

// Registry returns the session registry.
func (s *Server) Registry() session.Registry {
	return s.registry
}

// Config returns the server configuration.
func (s *Server) Config() *Config {
	return s.config
}

// AuthStore returns the authentication store for handler registration.
// Implements handler.AuthManager interface for AUTH commands.
func (s *Server) AuthStore() *AuthStore {
	return s.authStore
}

// ListenAndServe starts listening on the configured address and serves clients.
// This method blocks until the server is closed.
func (s *Server) ListenAndServe() error {
	log.WithFields(logger.Fields{"pkg": "bridge", "func": "Server.ListenAndServe", "addr": s.config.ListenAddr}).Debug("Starting SAM bridge server")
	// Start UDP datagram listener if enabled
	if s.config.DatagramPort > 0 {
		if err := s.startUDPListener(); err != nil {
			log.WithFields(logger.Fields{"pkg": "bridge", "func": "Server.ListenAndServe"}).WithError(err).Error("Failed to start UDP listener")
			return fmt.Errorf("failed to start UDP listener: %w", err)
		}
	}

	listener, err := net.Listen("tcp", s.config.ListenAddr)
	if err != nil {
		s.stopUDPListener() // Clean up UDP if TCP fails
		log.WithFields(logger.Fields{"pkg": "bridge", "func": "Server.ListenAndServe", "addr": s.config.ListenAddr}).WithError(err).Error("Failed to bind TCP listener")
		return err
	}
	log.WithFields(logger.Fields{"pkg": "bridge", "func": "Server.ListenAndServe", "addr": s.config.ListenAddr}).Info("SAM bridge TCP listener started")

	// Wrap with TLS if configured
	if s.config.TLSConfig != nil {
		listener = tls.NewListener(listener, s.config.TLSConfig)
	}

	return s.Serve(listener)
}

// startUDPListener initializes and starts the UDP datagram listener.
// Per SAM specification, UDP port 7655 accepts datagrams for sending.
func (s *Server) startUDPListener() error {
	addr := fmt.Sprintf(":%d", s.config.DatagramPort)
	s.udpListener = datagram.NewUDPListener(addr, s.registry)
	return s.udpListener.Start()
}

// stopUDPListener stops the UDP listener if running.
func (s *Server) stopUDPListener() {
	if s.udpListener != nil {
		s.udpListener.Close()
		s.udpListener = nil
	}
}

// SetListener tells the server its listener before Serve runs, so that Addr and
// Close work from then on.
func (s *Server) SetListener(listener net.Listener) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listener = listener
}

// Serve accepts connections on the listener and handles them.
// This method blocks until the server is closed.
func (s *Server) Serve(listener net.Listener) error {
	s.SetListener(listener)

	for {
		conn, err := listener.Accept()
		if err != nil {
			if s.closed.Load() {
				return nil // Server was closed
			}
			// Check if it's a temporary error
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			return err
		}

		// Check connection limits
		if !s.canAccept() {
			conn.Close()
			continue
		}

		go s.handleConnection(conn)
	}
}

// canAccept returns true if the server can accept a new connection.
func (s *Server) canAccept() bool {
	if s.config.Limits.MaxConnections == 0 {
		return true
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.connections) < s.config.Limits.MaxConnections
}

// handleConnection processes a single client connection.
func (s *Server) handleConnection(conn net.Conn) {
	c := NewConnection(conn, s.config.Limits.ReadBufferSize)
	remoteAddr := conn.RemoteAddr().String()
	log.WithFields(logger.Fields{"pkg": "bridge", "func": "Server.handleConnection", "remote": remoteAddr}).Debug("New SAM client connection")

	s.mu.Lock()
	s.connections[c] = struct{}{}
	s.mu.Unlock()

	var ctx *handler.Context

	defer func() {
		s.mu.Lock()
		delete(s.connections, c)
		s.mu.Unlock()
		if ctx != nil {
			ctx.CloseForwardListeners()
			// Per SAMv3.md: "The session is terminated when the socket is disconnected."
			// Close the bound session and unregister it to prevent resource leaks.
			if ctx.Session != nil {
				_ = ctx.Session.Close()
				_ = s.registry.Unregister(ctx.Session.ID())
			}
		}
		c.Close()
		log.WithFields(logger.Fields{"pkg": "bridge", "func": "Server.handleConnection", "remote": remoteAddr}).Debug("SAM client connection closed")
	}()

	ctx = handler.NewContext(conn, s.registry)

	// Command loop
	for {
		if s.closed.Load() {
			return
		}

		// Check for PONG timeout
		if c.IsPongOverdue(s.config.Timeouts.PongTimeout) {
			s.sendPongTimeoutError(c)
			return
		}

		// Read and parse command
		cmd, shouldReturn := s.readAndParseCommand(ctx, c)
		if shouldReturn {
			return
		}
		if cmd == nil {
			continue // Parse error, already handled
		}

		// Handle PONG responses
		if strings.EqualFold(cmd.Verb, "PONG") {
			c.ClearPendingPing()
			continue
		}

		// Process command and send response
		if shouldReturn := s.processCommand(ctx, c, cmd); shouldReturn {
			return
		}

		// Update context state from connection
		s.syncContextState(ctx, c)
	}
}

// readAndParseCommand reads a line and parses it as a SAM command.
// Returns (cmd, shouldReturn). If shouldReturn is true, caller should return.
// If cmd is nil and shouldReturn is false, there was a parse error that was handled.
func (s *Server) readAndParseCommand(ctx *handler.Context, c *Connection) (*protocol.Command, bool) {
	// Set read deadline based on state
	if err := c.SetReadDeadline(s.getDeadline(ctx, c)); err != nil {
		return nil, true
	}

	// Read command line
	line, err := s.readLine(c.Reader())
	if err != nil {
		if s.isTimeoutError(err) {
			s.sendTimeoutError(c)
		}
		return nil, true
	}

	c.UpdateActivity()

	// The command may turn the connection into a stream, which has no deadline.
	if err := c.SetReadDeadline(time.Time{}); err != nil {
		return nil, true
	}

	// Parse command
	cmd, err := s.parser.Parse(line)
	if err != nil {
		s.sendParseError(c, err)
		return nil, false
	}
	return cmd, false
}

// processCommand dispatches the command and sends the response.
// Returns true if the connection should be closed.
func (s *Server) processCommand(ctx *handler.Context, c *Connection, cmd *protocol.Command) bool {
	response, err := s.dispatchCommand(ctx, c, cmd)
	if err != nil {
		return true // Internal error, close connection
	}

	if response != nil {
		if err := s.sendResponse(c, response); err != nil {
			return true
		}
	}
	// After STREAM CONNECT/ACCEPT, the socket is a raw data pipe. Forward here
	// until the stream ends, as the connection is closed when the loop exits.
	if ctx.HasStreamConn() {
		ctx.Conn = bufferedConn{ctx.Conn, c.Reader()}
		_ = ctx.ForwardData(ctx.StreamConn)
		return true
	}
	return false
}

// syncContextState updates the handler context from connection state.
func (s *Server) syncContextState(ctx *handler.Context, c *Connection) {
	if c.Version() != "" && ctx.Version == "" {
		ctx.Version = c.Version()
		ctx.HandshakeComplete = true
	}
	if c.IsAuthenticated() {
		ctx.Authenticated = true
	}
}

// getDeadline returns the appropriate read deadline for the connection state.
// A connection that holds a session or a STREAM FORWARD has none: closing it
// ends them, and the client has no reason to send anything on it.
func (s *Server) getDeadline(ctx *handler.Context, c *Connection) time.Time {
	if ctx.Session != nil || len(ctx.ForwardListeners) > 0 {
		return time.Time{}
	}

	var timeout time.Duration

	switch c.State() {
	case StateNew, StateHandshaking:
		timeout = s.config.Timeouts.Handshake
	default:
		timeout = s.config.Timeouts.Command
	}

	if timeout > 0 {
		return time.Now().Add(timeout)
	}
	return time.Time{}
}

// readLine reads a single line from the reader, enforcing max line length.
func (s *Server) readLine(reader *bufio.Reader) (string, error) {
	var line strings.Builder
	maxLen := s.config.Limits.MaxLineLength

	for {
		part, isPrefix, err := reader.ReadLine()
		if err != nil {
			return "", err
		}

		line.Write(part)

		if line.Len() > maxLen {
			return "", errors.New("line too long")
		}

		if !isPrefix {
			break
		}
	}

	return line.String(), nil
}

// dispatchCommand routes the command to the appropriate handler.
func (s *Server) dispatchCommand(
	ctx *handler.Context,
	c *Connection,
	cmd *protocol.Command,
) (*protocol.Response, error) {
	log.WithFields(logger.Fields{"pkg": "bridge", "func": "Server.dispatchCommand", "cmd": cmd.Verb + " " + cmd.Action}).Debug("Dispatching SAM command")
	// Check handshake state
	if !ctx.HandshakeComplete && !isHandshakeCommand(cmd) {
		return protocol.NewResponse("HELLO").
			WithAction("REPLY").
			WithResult("I2P_ERROR").
			WithMessage("handshake not complete"), nil
	}

	// Check authentication if required (use AuthStore for runtime state)
	if s.authStore.IsAuthEnabled() && !ctx.Authenticated && !isAuthCommand(cmd) {
		return protocol.NewResponse(cmd.Verb).
			WithResult("I2P_ERROR").
			WithMessage("authentication required"), nil
	}

	// Route to handler
	h := s.router.Route(cmd)
	if h == nil {
		return protocol.NewResponse(cmd.Verb).
			WithResult("I2P_ERROR").
			WithMessage("unknown command"), nil
	}

	response, err := h.Handle(ctx, cmd)
	if err != nil {
		return nil, err
	}

	// Update connection state based on command success
	s.updateConnectionState(c, cmd, response)

	return response, nil
}

// updateConnectionState updates connection state after successful commands.
func (s *Server) updateConnectionState(
	c *Connection,
	cmd *protocol.Command,
	response *protocol.Response,
) {
	if response == nil {
		return
	}

	// Check if response indicates success
	result := getOptionValue(response.Options, "RESULT")
	if result != "OK" {
		return
	}

	verb := strings.ToUpper(cmd.Verb)
	action := strings.ToUpper(cmd.Action)

	switch {
	case verb == "HELLO":
		version := getOptionValue(response.Options, "VERSION")
		if version != "" {
			c.SetVersion(version)
			c.SetState(StateReady)

			// Handle authentication from HELLO
			if user := cmd.Get("USER"); user != "" {
				if s.config.CheckPassword(user, cmd.Get("PASSWORD")) {
					c.SetAuthenticated(user)
				}
			}
		}

	case verb == "SESSION" && action == "CREATE":
		// Session was created, bind it to connection
		if id := getOptionValue(response.Options, "ID"); id != "" {
			c.BindSession(id)
		}
	}
}

// getOptionValue extracts a value from response options by key.
// Options are stored as "KEY=VALUE" strings.
func getOptionValue(options []string, key string) string {
	prefix := key + "="
	for _, opt := range options {
		if strings.HasPrefix(opt, prefix) {
			value := strings.TrimPrefix(opt, prefix)
			// Remove quotes if present
			if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
				value = value[1 : len(value)-1]
			}
			return value
		}
	}
	return ""
}

// isHandshakeCommand returns true if the command is a HELLO handshake.
func isHandshakeCommand(cmd *protocol.Command) bool {
	return strings.EqualFold(cmd.Verb, "HELLO")
}

// isAuthCommand returns true if the command is related to authentication.
// Per SAM 3.2, HELLO (with USER/PASSWORD) and AUTH commands can be used
// before authentication is established.
func isAuthCommand(cmd *protocol.Command) bool {
	verb := strings.ToUpper(cmd.Verb)
	return verb == "HELLO" || verb == "AUTH"
}

// sendParseError sends a protocol error response for parse failures.
func (s *Server) sendParseError(c *Connection, err error) error {
	response := protocol.NewResponse("HELLO").
		WithAction("REPLY").
		WithResult("I2P_ERROR").
		WithMessage("parse error: " + err.Error())
	return s.sendResponse(c, response)
}

// isTimeoutError checks if an error is a network timeout.
func (s *Server) isTimeoutError(err error) bool {
	var netErr net.Error
	if errors.As(err, &netErr) {
		return netErr.Timeout()
	}
	return false
}

// sendTimeoutError sends a timeout error response based on connection state.
// Per SAM 3.2:
//   - Before HELLO: HELLO REPLY RESULT=I2P_ERROR MESSAGE="..."
//   - After HELLO: SESSION STATUS RESULT=I2P_ERROR MESSAGE="..."
func (s *Server) sendTimeoutError(c *Connection) {
	var response *protocol.Response

	switch c.State() {
	case StateNew, StateHandshaking:
		// Timeout before HELLO is complete
		response = protocol.NewResponse("HELLO").
			WithAction("REPLY").
			WithResult("I2P_ERROR").
			WithMessage("connection timeout: HELLO not received")
	default:
		// Timeout after HELLO, before next command
		response = protocol.NewResponse("SESSION").
			WithAction("STATUS").
			WithResult("I2P_ERROR").
			WithMessage("connection timeout: no command received")
	}

	// Best effort - ignore write errors since we're closing anyway
	_ = s.sendResponse(c, response)
}

// sendPongTimeoutError sends a PONG timeout error response.
// Per SAM 3.2, PING/PONG is used for keepalive. If PONG is not received
// within the configured timeout, the connection is closed.
func (s *Server) sendPongTimeoutError(c *Connection) {
	response := protocol.NewResponse("SESSION").
		WithAction("STATUS").
		WithResult("I2P_ERROR").
		WithMessage("connection timeout: PONG not received")

	// Best effort - ignore write errors since we're closing anyway
	_ = s.sendResponse(c, response)
}

// sendResponse writes a response to the connection.
// If the response has additional lines (e.g., STREAM ACCEPT destination info),
// they are written after the main response line.
func (s *Server) sendResponse(c *Connection, response *protocol.Response) error {
	// response.String() includes trailing newline, use Write not WriteLine
	_, err := c.Write([]byte(response.String()))
	if err != nil {
		return err
	}

	// Send additional lines if present (e.g., destination info for STREAM ACCEPT)
	// Each additional line needs a newline terminator
	for _, additionalLine := range response.AdditionalLines {
		_, err = c.WriteLine(additionalLine)
		if err != nil {
			return err
		}
	}

	return nil
}

// Close gracefully shuts down the server.
func (s *Server) Close() error {
	if s.closed.Swap(true) {
		return nil // Already closed
	}

	close(s.done)

	// Stop UDP listener
	s.stopUDPListener()

	s.mu.Lock()
	listener := s.listener
	connections := make([]*Connection, 0, len(s.connections))
	for c := range s.connections {
		connections = append(connections, c)
	}
	s.mu.Unlock()

	// Close listener first
	if listener != nil {
		listener.Close()
	}

	// Close all connections
	for _, c := range connections {
		c.Close()
	}

	return nil
}

// ConnectionCount returns the number of active connections.
func (s *Server) ConnectionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.connections)
}

// Addr returns the listener address, or empty string if not listening.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// Done returns a channel that is closed when the server shuts down.
func (s *Server) Done() <-chan struct{} {
	return s.done
}

// ReadLine reads a command line from a buffered reader.
// This is exported for testing and custom connection handling.
func ReadLine(reader *bufio.Reader, maxLen int) (string, error) {
	var line strings.Builder

	for {
		part, isPrefix, err := reader.ReadLine()
		if err != nil {
			return "", err
		}

		line.Write(part)

		if line.Len() > maxLen {
			return "", io.ErrShortBuffer
		}

		if !isPrefix {
			break
		}
	}

	return line.String(), nil
}

// SendPing sends a PING command to a connection for keepalive.
// Per SAM 3.2, PING/PONG is used for keepalive. The text is echoed back in PONG.
// This method sets the pending PING state on the connection.
func (s *Server) SendPing(c *Connection, text string) error {
	pingCmd := "PING"
	if text != "" {
		pingCmd += " " + text
	}

	c.SetPendingPing(text)

	_, err := c.WriteLine(pingCmd)
	return err
}

// bufferedConn also reads what arrived together with the last command.
type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c bufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }
