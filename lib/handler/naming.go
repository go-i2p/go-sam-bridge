// Package handler implements SAM command handlers per SAMv3.md specification.
package handler

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/go-i2p/go-sam-bridge/lib/destination"
	"github.com/go-i2p/go-sam-bridge/lib/protocol"
)

// ErrRouterNotReady is returned by a DestinationResolver when the lookup could
// not even be attempted because the router cannot serve it yet — typically
// because no I2CP session (and therefore no client tunnels) is active.
//
// Resolvers must wrap this sentinel (fmt.Errorf("...: %w", ErrRouterNotReady))
// so the NAMING handler can answer with a distinct, retryable result instead
// of a generic KEY_NOT_FOUND. Cold embedded routers take minutes to become
// usable; a name that is genuinely absent and a name the router could not
// look up yet are different answers, and clients cache KEY_NOT_FOUND.
var ErrRouterNotReady = errors.New("router not ready")

// DestinationResolver resolves I2P destination names to full destinations.
// This interface abstracts the go-i2cp DestinationLookup functionality for
// NAMING LOOKUP commands per SAM 3.0-3.3 specification.
//
// Implementations should support:
//   - .b32.i2p addresses (decoded to hash, looked up via I2CP HostLookupMessage type 0)
//   - .i2p hostnames (looked up via I2CP HostLookupMessage type 1)
//
// The resolver is called with a context that may have a deadline for timeout control.
type DestinationResolver interface {
	// Resolve looks up an I2P destination by name.
	// Returns the full Base64-encoded destination on success.
	// Returns empty string and error if the destination cannot be found.
	// The name can be a .b32.i2p address or a .i2p hostname.
	Resolve(ctx context.Context, name string) (string, error)
}

// LeasesetOption represents a single key-value option from a leaseset.
// Per SAM API 0.9.66, options are returned with OPTION: prefix.
type LeasesetOption struct {
	Key   string
	Value string
}

// LeasesetLookupResult contains the result of a leaseset lookup with options.
type LeasesetLookupResult struct {
	// Destination is the resolved destination as Base64.
	Destination string
	// Options contains the leaseset options (service records, etc.).
	Options []LeasesetOption
	// Found indicates whether the leaseset was found.
	Found bool
}

// LeasesetLookupProvider is the interface for querying leasesets with options.
// This abstracts the I2CP integration for testing purposes.
type LeasesetLookupProvider interface {
	// LookupWithOptions performs a leaseset lookup and returns options if requested.
	// Returns the destination and any leaseset options.
	LookupWithOptions(name string) (*LeasesetLookupResult, error)
}

// NamingHandler handles NAMING LOOKUP commands per SAM 3.0-3.3.
// Resolves I2P hostnames, .b32.i2p addresses, and special names like ME.
// As of API 0.9.66, supports OPTIONS=true for leaseset option queries.
//
// NOTE: B33 blinded destination resolution (.b32.i2p addresses with extended
// 55-60 character base32 prefixes) is delegated to go-i2cp without dedicated
// decode or blinding-factor extraction logic. B33 support depends on go-i2cp
// router-level handling, which is currently unverified.
type NamingHandler struct {
	destManager      destination.Manager
	leasesetProvider LeasesetLookupProvider
	resolver         DestinationResolver
	resolveTimeout   time.Duration
}

// DefaultResolveTimeout is the default end-to-end timeout for destination
// resolution.
//
// It must exceed the resolver's session-activation budget
// (i2cp.DefaultSessionWait, 5 minutes): the handler builds the context that
// bounds the whole lookup, so a shorter value here would silently clip the
// wait a cold router needs.
const DefaultResolveTimeout = 6 * time.Minute

// NewNamingHandler creates a new NAMING handler with the given destination manager.
func NewNamingHandler(destManager destination.Manager) *NamingHandler {
	return &NamingHandler{
		destManager:    destManager,
		resolveTimeout: DefaultResolveTimeout,
	}
}

// SetLeasesetProvider sets the leaseset lookup provider for OPTIONS=true support.
// If not set, OPTIONS=true lookups will fail with I2P_ERROR.
func (h *NamingHandler) SetLeasesetProvider(provider LeasesetLookupProvider) {
	h.leasesetProvider = provider
}

// SetDestinationResolver sets the resolver for B32 and hostname lookups.
// This enables NAMING LOOKUP to resolve .b32.i2p addresses and .i2p hostnames
// via the I2P router's network database. If not set, these lookups return KEY_NOT_FOUND.
//
// The resolver is typically backed by go-i2cp's DestinationLookup function:
//
//	client.DestinationLookup(ctx, session, "example.i2p")
//	client.DestinationLookup(ctx, session, "xxx.b32.i2p")
func (h *NamingHandler) SetDestinationResolver(resolver DestinationResolver) {
	h.resolver = resolver
}

// SetResolveTimeout sets the end-to-end timeout for destination resolution.
// Default is DefaultResolveTimeout, which is deliberately long enough to cover
// a cold router's session-activation wait. Setting it below that budget clips
// the wait and reintroduces early-run lookup failures.
func (h *NamingHandler) SetResolveTimeout(timeout time.Duration) {
	if timeout > 0 {
		h.resolveTimeout = timeout
	}
}

// Handle processes a NAMING LOOKUP command.
// Per SAMv3.md, NAMING LOOKUP resolves names to destinations.
//
// Request: NAMING LOOKUP NAME=$name [OPTIONS=true]
// Response: NAMING REPLY RESULT=OK NAME=$name VALUE=$destination [OPTION:key=value...]
//
//	NAMING REPLY RESULT=KEY_NOT_FOUND NAME=$name
//	NAMING REPLY RESULT=INVALID_KEY NAME=$name MESSAGE="..."
//	NAMING REPLY RESULT=LEASESET_NOT_FOUND NAME=$name (when OPTIONS=true)
func (h *NamingHandler) Handle(ctx *Context, cmd *protocol.Command) (*protocol.Response, error) {
	name := cmd.Get("NAME")
	if name == "" {
		return namingInvalidKey("", "missing NAME parameter"), nil
	}

	// Check for OPTIONS=true (API 0.9.66)
	optionsRequested := isOptionsTrue(cmd.Get("OPTIONS"))

	// Special case: NAME=ME returns session destination
	if name == "ME" {
		return h.handleNameMe(ctx, name, optionsRequested)
	}

	// Validate name format
	if !isValidName(name) {
		return namingInvalidKey(name, "invalid name format"), nil
	}

	// If OPTIONS=true, use leaseset lookup path
	if optionsRequested {
		return h.handleOptionsLookup(name)
	}

	// Standard name resolution without options.
	// Return KEY_NOT_FOUND (not I2P_ERROR) when the resolver is unavailable for
	// B32/.i2p names: the name is genuinely unresolvable from this bridge's perspective.
	// Reserve I2P_ERROR for genuine internal failures (resolver timeout, network error).
	if h.resolver == nil && (isB32Address(name) || isI2PHostname(name)) {
		return namingKeyNotFound(name), nil
	}
	dest, err := h.resolveName(name)
	if err != nil {
		// Distinguish "the router could not look this up yet" from "this name
		// does not exist". The former is transient: answering KEY_NOT_FOUND
		// would make well-behaved clients cache a wrong answer for a name that
		// becomes resolvable minutes later, once the router has tunnels.
		if errors.Is(err, ErrRouterNotReady) {
			return namingI2PError(name, routerWarmingMessage), nil
		}
		return namingKeyNotFound(name), nil
	}

	return namingOK(name, dest), nil
}

// routerWarmingMessage is the MESSAGE sent when a lookup could not be
// attempted because the router is not ready to serve it yet.
const routerWarmingMessage = "router warming, retry later: no active I2CP session for lookup"

// handleNameMe returns the destination of the current session.
// When optionsRequested is true, it would also return leaseset options,
// but for the current session, we typically don't have external leaseset options.
func (h *NamingHandler) handleNameMe(ctx *Context, name string, optionsRequested bool) (*protocol.Response, error) {
	if ctx.Session == nil {
		return namingInvalidKey(name, "no session bound"), nil
	}

	dest := ctx.Session.Destination()
	if dest == nil {
		return namingInvalidKey(name, "session has no destination"), nil
	}

	// Return the destination as Base64 string.
	// dest.PublicKey stores Base64-encoded destination bytes per session.Destination docs.
	// Converting to string gives us the Base64 destination for the SAM response.
	return namingOK(name, string(dest.PublicKey)), nil
}

// handleOptionsLookup performs a NAMING LOOKUP with OPTIONS=true per API 0.9.66.
// This queries the leaseset for the destination and returns any options found.
func (h *NamingHandler) handleOptionsLookup(name string) (*protocol.Response, error) {
	// Check if leaseset provider is available
	if h.leasesetProvider == nil {
		// Per SAM 3.2, return I2P_ERROR if the feature is not supported
		return namingI2PError(name, "leaseset options lookup not available"), nil
	}

	// Perform the leaseset lookup
	result, err := h.leasesetProvider.LookupWithOptions(name)
	if err != nil {
		return namingI2PError(name, err.Error()), nil
	}

	// If leaseset not found when OPTIONS=true, return LEASESET_NOT_FOUND per API 0.9.66
	if !result.Found {
		return namingLeasesetNotFound(name), nil
	}

	// Build response with destination and any options
	return namingOKWithOptions(name, result.Destination, result.Options), nil
}

// resolveName attempts to resolve a name to a destination.
// Supports .i2p hostnames and .b32.i2p addresses.
func (h *NamingHandler) resolveName(name string) (string, error) {
	// Check for .b32.i2p address
	if isB32Address(name) {
		return h.resolveB32(name)
	}

	// Check for .i2p hostname
	if isI2PHostname(name) {
		return h.resolveHostname(name)
	}

	// Check if it's already a Base64 destination
	if isBase64Destination(name) {
		return name, nil
	}

	return "", &namingErr{msg: "unknown name format"}
}

// resolveB32 resolves a .b32.i2p address.
// Uses the configured DestinationResolver for network lookup via I2CP.
//
// Per SAMv3.md: "NAMING LOOKUP does not require that a session has been created first.
// However, in some implementations, a .b32.i2p lookup which is uncached and requires
// a network query may fail, as no client tunnels are available."
//
// B33 blinded addresses (55+ character base32 prefix, also ending in .b32.i2p) are
// delegated to the resolver without special handling. Whether go-i2cp correctly strips
// the extended B33 prefix and extracts the blinding factor has not been verified against
// a router with encrypted LeaseSets. If resolution fails for B33 names, KEY_NOT_FOUND
// is returned.
//
// Returns KEY_NOT_FOUND if no resolver is configured.
func (h *NamingHandler) resolveB32(name string) (string, error) {
	if h.resolver == nil {
		return "", &namingErr{msg: "b32 lookup not available: no resolver configured"}
	}

	ctx, cancel := context.WithTimeout(context.Background(), h.resolveTimeout)
	defer cancel()

	dest, err := h.resolver.Resolve(ctx, name)
	if err != nil {
		return "", &namingErr{msg: "b32 lookup failed: " + err.Error(), err: err}
	}
	if dest == "" {
		return "", &namingErr{msg: "b32 address not found"}
	}

	return dest, nil
}

// resolveHostname resolves an .i2p hostname.
// Uses the configured DestinationResolver for lookup via I2CP.
// The I2CP server provides hosts.txt-based hostname resolution by default.
//
// Per SAMv3.md: "NAMING LOOKUP does not require that a session has been created first."
// Returns KEY_NOT_FOUND if no resolver is configured.
func (h *NamingHandler) resolveHostname(name string) (string, error) {
	if h.resolver == nil {
		return "", &namingErr{msg: "hostname lookup not available: no resolver configured"}
	}

	ctx, cancel := context.WithTimeout(context.Background(), h.resolveTimeout)
	defer cancel()

	dest, err := h.resolver.Resolve(ctx, name)
	if err != nil {
		return "", &namingErr{msg: "hostname lookup failed: " + err.Error(), err: err}
	}
	if dest == "" {
		return "", &namingErr{msg: "hostname not found"}
	}

	return dest, nil
}

// isValidName checks if a name is valid for lookup.
func isValidName(name string) bool {
	if name == "" {
		return false
	}
	// Check for obviously invalid characters
	if strings.ContainsAny(name, "\n\r\t") {
		return false
	}
	return true
}

// isB32Address checks if the name is a .b32.i2p address.
func isB32Address(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".b32.i2p")
}

// isB33Address checks if the name is a B33 blinded .b32.i2p address.
// B33 addresses have a longer base32 prefix (55-60 characters) compared to
// standard B32 addresses (~52 characters). Both end in .b32.i2p and are
// delegated to go-i2cp for resolution. This function enables logging and
// diagnostics for B33 addresses without changing resolution behavior.
func isB33Address(name string) bool {
	if !isB32Address(name) {
		return false
	}
	lower := strings.ToLower(name)
	prefix := strings.TrimSuffix(lower, ".b32.i2p")
	return len(prefix) >= 55
}

// isI2PHostname checks if the name is an .i2p hostname (not b32).
func isI2PHostname(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".i2p") && !strings.HasSuffix(lower, ".b32.i2p")
}

// isBase64Destination checks if the name looks like a base64 destination.
// Destinations are 516+ base64 characters.
func isBase64Destination(name string) bool {
	if len(name) < 516 {
		return false
	}
	// Check for valid base64 characters (I2P alphabet)
	for _, c := range name {
		if !isBase64Char(c) {
			return false
		}
	}
	return true
}

// isBase64Char checks if a rune is a valid I2P Base64 character.
func isBase64Char(c rune) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '~'
}

// namingOK returns a successful NAMING REPLY response.
func namingOK(name, destination string) *protocol.Response {
	return protocol.NewResponse(protocol.VerbNaming).
		WithAction(protocol.ActionReply).
		WithResult(protocol.ResultOK).
		WithOption("NAME", name).
		WithOption("VALUE", destination)
}

// namingKeyNotFound returns a KEY_NOT_FOUND response.
func namingKeyNotFound(name string) *protocol.Response {
	return protocol.NewResponse(protocol.VerbNaming).
		WithAction(protocol.ActionReply).
		WithResult(protocol.ResultKeyNotFound).
		WithOption("NAME", name)
}

// namingInvalidKey returns an INVALID_KEY response.
func namingInvalidKey(name, msg string) *protocol.Response {
	resp := protocol.NewResponse(protocol.VerbNaming).
		WithAction(protocol.ActionReply).
		WithResult(protocol.ResultInvalidKey)
	if name != "" {
		resp = resp.WithOption("NAME", name)
	}
	if msg != "" {
		resp = resp.WithMessage(msg)
	}
	return resp
}

// namingLeasesetNotFound returns a LEASESET_NOT_FOUND response per API 0.9.66.
// This is returned when OPTIONS=true and the leaseset cannot be found.
func namingLeasesetNotFound(name string) *protocol.Response {
	return protocol.NewResponse(protocol.VerbNaming).
		WithAction(protocol.ActionReply).
		WithResult(protocol.ResultLeasesetNotFound).
		WithOption("NAME", name)
}

// namingI2PError returns an I2P_ERROR response with a message.
func namingI2PError(name, msg string) *protocol.Response {
	resp := protocol.NewResponse(protocol.VerbNaming).
		WithAction(protocol.ActionReply).
		WithResult(protocol.ResultI2PError)
	if name != "" {
		resp = resp.WithOption("NAME", name)
	}
	if msg != "" {
		resp = resp.WithMessage(msg)
	}
	return resp
}

// namingOKWithOptions returns a successful NAMING REPLY response with leaseset options.
// Per API 0.9.66, options are returned with OPTION: prefix.
func namingOKWithOptions(name, destination string, options []LeasesetOption) *protocol.Response {
	resp := protocol.NewResponse(protocol.VerbNaming).
		WithAction(protocol.ActionReply).
		WithResult(protocol.ResultOK).
		WithOption("NAME", name).
		WithOption("VALUE", destination)

	// Add filtered options with OPTION: prefix per API 0.9.66
	for _, opt := range options {
		if isValidLeasesetOption(opt.Key, opt.Value) {
			resp = resp.WithOption("OPTION:"+opt.Key, opt.Value)
		}
	}

	return resp
}

// isOptionsTrue checks if the OPTIONS parameter is set to true.
// Per SAM spec, empty or missing is treated as false.
func isOptionsTrue(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	return lower == "true" || lower == "yes" || lower == "1"
}

// isValidLeasesetOption checks if a leaseset option key/value pair is valid.
// Per SAM API 0.9.66, keys containing '=' and keys or values containing
// newlines are considered invalid and should be filtered out.
func isValidLeasesetOption(key, value string) bool {
	// Keys cannot contain '='
	if strings.Contains(key, "=") {
		return false
	}
	// Keys and values cannot contain newlines
	if strings.ContainsAny(key, "\n\r") {
		return false
	}
	if strings.ContainsAny(value, "\n\r") {
		return false
	}
	// Empty keys are invalid
	if key == "" {
		return false
	}
	return true
}

// namingErr is an error type for naming lookup errors.
// err carries the underlying cause so errors.Is can classify it — the handler
// distinguishes handler.ErrRouterNotReady (retryable) from a genuine miss.
type namingErr struct {
	msg string
	err error
}

func (e *namingErr) Error() string {
	return e.msg
}

// Unwrap returns the underlying cause, if any.
func (e *namingErr) Unwrap() error {
	return e.err
}

// Ensure NamingHandler implements Handler interface
var _ Handler = (*NamingHandler)(nil)
