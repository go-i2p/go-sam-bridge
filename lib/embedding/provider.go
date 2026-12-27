package embedding

import (
	"context"

	"github.com/go-i2p/go-sam-bridge/lib/i2cp"
	"github.com/go-i2p/go-sam-bridge/lib/session"
)

// clientI2CPProviderAdapter wraps an i2cp.Client to implement
// session.I2CPSessionProvider. It is used by the embedding package to expose
// an I2CP session provider for the SAM API when the bridge manages the I2CP
// client itself (e.g. for the embedded router).
type clientI2CPProviderAdapter struct {
	client *i2cp.Client
}

func newClientI2CPProviderAdapter(client *i2cp.Client) *clientI2CPProviderAdapter {
	return &clientI2CPProviderAdapter{client: client}
}

func (a *clientI2CPProviderAdapter) CreateSessionForSAM(ctx context.Context, samSessionID string, config *session.SessionConfig) (session.I2CPSessionHandle, error) {
	i2cpConfig := &i2cp.SessionConfigFromSession{
		SignatureType:          config.SignatureType,
		EncryptionTypes:        config.EncryptionTypes,
		InboundQuantity:        config.InboundQuantity,
		OutboundQuantity:       config.OutboundQuantity,
		InboundLength:          config.InboundLength,
		OutboundLength:         config.OutboundLength,
		InboundBackupQuantity:  config.InboundBackupQuantity,
		OutboundBackupQuantity: config.OutboundBackupQuantity,
		FastReceive:            config.FastReceive,
		ReduceIdleTime:         config.ReduceIdleTime,
		CloseIdleTime:          config.CloseIdleTime,
		ExistingDestination:    config.ExistingDestination,
	}
	return a.client.CreateSessionForSAM(ctx, samSessionID, i2cpConfig)
}

func (a *clientI2CPProviderAdapter) IsConnected() bool {
	return a.client.IsConnected()
}

var _ session.I2CPSessionProvider = (*clientI2CPProviderAdapter)(nil)
