package embedding

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"github.com/go-i2p/go-i2p/lib/naming"
	gostreaming "github.com/go-i2p/go-streaming"
	"github.com/go-i2p/logger"

	"github.com/go-i2p/go-sam-bridge/lib/i2cp"
	samstreaming "github.com/go-i2p/go-sam-bridge/lib/streaming"
)

const (
	// addressBookSession is the I2CP session that downloads address book lists.
	addressBookSession = "addressbook"
	// addressBookCheck is how often the lists are checked for being due.
	addressBookCheck = 10 * time.Minute
	// addressBookRetry is the first wait after a failed download, it doubles each time.
	addressBookRetry = time.Minute
	// addressBookTimeout limits the wait for tunnels and the download of each list.
	addressBookTimeout = 5 * time.Minute
)

// ensureEmbeddedAddressBook makes NAMING LOOKUP use the address book of the
// embedded router. An existing user-provided table is preserved.
func ensureEmbeddedAddressBook(cfg *Config, deps *Dependencies, workingDir string) (string, error) {
	dir := filepath.Join(workingDir, naming.AddressBookDir)
	if cfg.NamingHosts != nil {
		return dir, nil
	}
	hosts, err := i2cp.NewHostsTxtDestinationResolver()
	if err != nil {
		return "", err
	}
	if err := hosts.LoadAddressBooksFromDir(dir); err != nil {
		return "", err
	}
	cfg.NamingHosts = hosts
	deps.NamingHosts = hosts
	return dir, nil
}

// updateAddressBook keeps the lists that the address book subscribes to up to
// date until ctx is done.
func (b *Bridge) updateAddressBook(ctx context.Context) {
	log := b.deps.Logger.WithFields(logger.Fields{"pkg": "embedding", "func": "Bridge.updateAddressBook"})
	retry := addressBookRetry
	for {
		wait := addressBookCheck
		if naming.SubscriptionsDue(b.addressBookDir) {
			if err := b.downloadSubscriptions(ctx); err != nil && ctx.Err() == nil {
				log.WithError(err).Warn("Failed to update the address book")
				wait = retry
				retry = min(2*retry, naming.SubscriptionInterval)
			} else {
				retry = addressBookRetry
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// downloadSubscriptions downloads the lists that are due. It uses a connection
// and a session of its own: the downloads can't be linked to the user's
// sessions, and the router closes the connection together with the session.
func (b *Bridge) downloadSubscriptions(ctx context.Context) error {
	i2cpClient := newEmbeddedI2CPClient(b.config)
	if err := i2cpClient.Connect(ctx); err != nil {
		return err
	}
	defer i2cpClient.Close()

	config := i2cp.DefaultSessionConfig()
	config.InboundQuantity = 2
	config.OutboundQuantity = 2
	sess, err := i2cpClient.CreateSession(ctx, addressBookSession, config)
	if err != nil {
		return err
	}
	manager, err := gostreaming.NewStreamManagerFromSession(i2cpClient.I2CPClient(), sess.Session())
	if err != nil {
		return err
	}
	sess.SetStreamCallbacks(manager.GetSessionCallbacks())
	streams, err := samstreaming.NewAdapter(manager)
	if err != nil {
		return err
	}

	tunnelsCtx, cancel := context.WithTimeout(ctx, addressBookTimeout)
	defer cancel()
	if err := sess.WaitForTunnels(tunnelsCtx); err != nil {
		return fmt.Errorf("no tunnels for the address book session: %w", err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialStream(ctx, streams, addr)
			},
			DisableKeepAlives: true,
		},
		Timeout: addressBookTimeout,
	}
	return naming.UpdateSubscriptions(ctx, b.addressBookDir, client)
}

// dialStream connects to a host:port address over I2P.
func dialStream(ctx context.Context, streams *samstreaming.Adapter, addr string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}
	dest, err := streams.LookupDestination(ctx, host)
	if err != nil {
		return nil, err
	}
	return streams.Dial(dest, uint16(port), 0)
}
