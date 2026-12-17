// Package i2cp provides I2CP integration for the SAM bridge.
// This file implements the NAMING LOOKUP destination resolvers: a local
// hosts.txt table that needs no I2CP session, and a chain that falls back
// to network lookups.
package i2cp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	i2pbase64 "github.com/go-i2p/common/base64"
	"github.com/go-i2p/go-i2p/lib/naming"

	"github.com/go-i2p/go-sam-bridge/lib/handler"
)

// errNotInLocalTable is returned by HostsTxtDestinationResolver when a name is
// absent from (or unresolvable by) the local table. ChainedDestinationResolver
// uses it to decide whether to try the next resolver; it never reaches callers.
var errNotInLocalTable = errors.New("name not in local hosts table")

// HostsTxtDestinationResolver resolves .i2p hostnames from a local hosts.txt
// table, without an I2CP session and therefore without tunnels.
//
// The bundled table (go-i2p lib/naming/hosts.txt, the Java router's default
// address book) is preloaded by naming.NewHostsTxtResolver. Plain .i2p names
// present there resolve in microseconds even on a cold router; .b32.i2p
// addresses and unknown names report errNotInLocalTable so a chained network
// resolver gets its turn.
//
// This exists because NAMING LOOKUP used to be gated on an active I2CP
// session: a name that was already in the bundled table still failed fast with
// "no active session available for lookup" for the first minutes of an
// embedded run, even though answering it requires no network at all.
type HostsTxtDestinationResolver struct {
	resolver *naming.HostsTxtResolver
}

// NewHostsTxtDestinationResolver creates a resolver preloaded with the bundled
// default hosts.txt.
func NewHostsTxtDestinationResolver() (*HostsTxtDestinationResolver, error) {
	r, err := naming.NewHostsTxtResolver()
	if err != nil {
		return nil, err
	}
	return &HostsTxtDestinationResolver{resolver: r}, nil
}

// NewHostsTxtDestinationResolverFrom creates a resolver around an existing
// naming.HostsTxtResolver, e.g. one already loaded with user address books.
func NewHostsTxtDestinationResolverFrom(r *naming.HostsTxtResolver) *HostsTxtDestinationResolver {
	return &HostsTxtDestinationResolver{resolver: r}
}

// Size returns the number of hostnames currently in the local table.
func (a *HostsTxtDestinationResolver) Size() int {
	if a == nil || a.resolver == nil {
		return 0
	}
	return a.resolver.Size()
}

// AddHostsFile loads an additional hosts.txt file into the local table.
// Entries override existing entries for the same hostname.
func (a *HostsTxtDestinationResolver) AddHostsFile(path string) error {
	if a == nil || a.resolver == nil {
		return fmt.Errorf("hosts table not available")
	}
	return a.resolver.AddHostsFile(path)
}

// LoadAddressBooksFromDir loads every *.txt address book in a directory.
// A missing directory is not an error.
func (a *HostsTxtDestinationResolver) LoadAddressBooksFromDir(dir string) error {
	if a == nil || a.resolver == nil {
		return fmt.Errorf("hosts table not available")
	}
	return a.resolver.LoadAddressBooksFromDir(dir)
}

// Resolve resolves a .i2p hostname from the local table.
// Implements handler.DestinationResolver.
//
// Returns errNotInLocalTable (wrapped) for .b32.i2p addresses and for names
// the table does not contain, so callers can distinguish "the local table has
// no opinion" from "this name does not exist".
func (a *HostsTxtDestinationResolver) Resolve(_ context.Context, name string) (string, error) {
	if a == nil || a.resolver == nil {
		return "", fmt.Errorf("%w: hosts table not available", errNotInLocalTable)
	}

	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty name", errNotInLocalTable)
	}

	// .b32.i2p is a network question: the table never contains one, and the
	// resolver's b32 path needs a NetDB the bridge does not own.
	if strings.HasSuffix(strings.ToLower(trimmed), naming.B32Suffix) {
		return "", fmt.Errorf("%w: %s is a b32 address", errNotInLocalTable, name)
	}

	dest, err := a.resolver.ResolveHostname(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: %s", errNotInLocalTable, err.Error())
	}
	if len(dest) == 0 {
		return "", fmt.Errorf("%w: %s has an empty destination", errNotInLocalTable, name)
	}

	return i2pbase64.EncodeToString(dest), nil
}

// Compile-time check that HostsTxtDestinationResolver implements handler.DestinationResolver.
var _ handler.DestinationResolver = (*HostsTxtDestinationResolver)(nil)

// ChainedDestinationResolver tries resolvers in order and returns the first
// successful answer. A resolver signals "I have no opinion" by returning an
// error matching errNotInLocalTable; every other error is treated as a
// terminal answer from that resolver and stops the chain, except that a
// router-not-ready error from one resolver is reported only if no later
// resolver produced a more specific failure.
type ChainedDestinationResolver struct {
	resolvers []handler.DestinationResolver
}

// NewChainedDestinationResolver creates a resolver that consults each of the
// given resolvers, in order, until one answers.
func NewChainedDestinationResolver(resolvers ...handler.DestinationResolver) *ChainedDestinationResolver {
	filtered := make([]handler.DestinationResolver, 0, len(resolvers))
	for _, r := range resolvers {
		if r != nil {
			filtered = append(filtered, r)
		}
	}
	return &ChainedDestinationResolver{resolvers: filtered}
}

// NewDefaultDestinationResolver builds the resolver chain used for NAMING
// LOOKUP: the local hosts.txt table first (no session, no tunnels), then the
// I2CP network lookup.
//
// hosts may be nil, in which case the bundled default table is loaded.
// sessionWait bounds how long the network resolver waits for an active I2CP
// session before reporting handler.ErrRouterNotReady; pass 0 for the default.
func NewDefaultDestinationResolver(client *Client, hosts *HostsTxtDestinationResolver, timeout, sessionWait time.Duration) (*ChainedDestinationResolver, error) {
	if hosts == nil {
		var err error
		hosts, err = NewHostsTxtDestinationResolver()
		if err != nil {
			return nil, err
		}
	}

	network, err := NewClientDestinationResolverAdapter(client, timeout)
	if err != nil {
		return nil, err
	}
	network.SetSessionWait(sessionWait)

	return NewChainedDestinationResolver(hosts, network), nil
}

// Resolve tries each resolver in turn. Implements handler.DestinationResolver.
func (c *ChainedDestinationResolver) Resolve(ctx context.Context, name string) (string, error) {
	if c == nil || len(c.resolvers) == 0 {
		return "", fmt.Errorf("%w: no resolver configured", handler.ErrRouterNotReady)
	}

	var lastErr error
	for _, r := range c.resolvers {
		dest, err := r.Resolve(ctx, name)
		if err == nil && dest != "" {
			return dest, nil
		}
		if err == nil {
			err = fmt.Errorf("destination not found: %s", name)
		}
		if errors.Is(err, errNotInLocalTable) {
			lastErr = err
			continue
		}
		// A terminal failure from this resolver. Keep going only if the
		// context still allows work and the failure was transient
		// (router warming); a later resolver may have a cached answer.
		lastErr = err
		if !errors.Is(err, handler.ErrRouterNotReady) {
			return "", err
		}
		if ctx.Err() != nil {
			return "", err
		}
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("destination not found: %s", name)
	}
	return "", lastErr
}

// Compile-time check that ChainedDestinationResolver implements handler.DestinationResolver.
var _ handler.DestinationResolver = (*ChainedDestinationResolver)(nil)
