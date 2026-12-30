package embedding

import (
	"testing"
	"time"

	"github.com/go-i2p/go-sam-bridge/lib/session"
)

func TestConnectDelay(t *testing.T) {
	tests := []struct {
		name   string
		option string
		want   time.Duration
	}{
		{"not set", "", 0},
		{"milliseconds", "500", 500 * time.Millisecond},
		{"not a number", "soon", 0},
		{"negative", "-1", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := session.DefaultSessionConfig()
			if tt.option != "" {
				cfg.I2CPOptions["i2p.streaming.connectDelay"] = tt.option
			}
			sess := session.NewBaseSession("test", session.StyleStream, nil, nil, cfg)
			if got := connectDelay(sess); got != tt.want {
				t.Errorf("connectDelay() = %v, want %v", got, tt.want)
			}
		})
	}
}
