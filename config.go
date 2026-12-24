package quic

import (
	"fmt"
	"time"

	"github.com/apernet/quic-go/internal/protocol"
	"github.com/apernet/quic-go/quicvarint"
)

// Clone clones a Config.
func (c *Config) Clone() *Config {
	copy := *c
	return &copy
}

func (c *Config) handshakeTimeout() time.Duration {
	return 2 * c.HandshakeIdleTimeout
}

func (c *Config) maxRetryTokenAge() time.Duration {
	return c.handshakeTimeout()
}

func (c *Config) initialPacketSize() protocol.ByteCount {
	if c.InitialPacketSize == 0 {
		return protocol.InitialPacketSize
	}
	return protocol.ByteCount(c.InitialPacketSize)
}

func validateConfig(config *Config) error {
	if config == nil {
		return nil
	}
	// check that all QUIC versions are actually supported
	for _, v := range config.Versions {
		if !protocol.IsValidVersion(v) {
			return fmt.Errorf("invalid QUIC version: %s", v)
		}
	}
	switch config.CongestionControl {
	case CongestionControlNewReno, CongestionControlPrague:
	default:
		return fmt.Errorf("invalid congestion control algorithm: %d", config.CongestionControl)
	}
	return nil
}

// populateConfig returns a copy of the quic.Config with default values set and out-of-range values clamped
// it may be called with nil
// InitialPacketSize keeps zero to distinguish the default from an explicit packet-size floor.
func populateConfig(config *Config) *Config {
	if config == nil {
		config = &Config{}
	}
	versions := config.Versions
	if len(versions) == 0 {
		versions = protocol.SupportedVersions
	}
	handshakeIdleTimeout := protocol.DefaultHandshakeIdleTimeout
	if config.HandshakeIdleTimeout != 0 {
		handshakeIdleTimeout = config.HandshakeIdleTimeout
	}
	idleTimeout := protocol.DefaultIdleTimeout
	if config.MaxIdleTimeout != 0 {
		idleTimeout = config.MaxIdleTimeout
	}
	initialStreamReceiveWindow := config.InitialStreamReceiveWindow
	if initialStreamReceiveWindow == 0 {
		initialStreamReceiveWindow = protocol.DefaultInitialMaxStreamData
	}
	maxStreamReceiveWindow := min(config.MaxStreamReceiveWindow, quicvarint.Max)
	if maxStreamReceiveWindow == 0 {
		maxStreamReceiveWindow = protocol.DefaultMaxReceiveStreamFlowControlWindow
	}
	initialConnectionReceiveWindow := config.InitialConnectionReceiveWindow
	if initialConnectionReceiveWindow == 0 {
		initialConnectionReceiveWindow = protocol.DefaultInitialMaxData
	}
	maxConnectionReceiveWindow := min(config.MaxConnectionReceiveWindow, quicvarint.Max)
	if maxConnectionReceiveWindow == 0 {
		maxConnectionReceiveWindow = protocol.DefaultMaxReceiveConnectionFlowControlWindow
	}
	const maxStreams = 1 << 60
	maxIncomingStreams := min(config.MaxIncomingStreams, maxStreams)
	if maxIncomingStreams == 0 {
		maxIncomingStreams = protocol.DefaultMaxIncomingStreams
	} else if maxIncomingStreams < 0 {
		maxIncomingStreams = 0
	}
	maxIncomingUniStreams := min(config.MaxIncomingUniStreams, maxStreams)
	if maxIncomingUniStreams == 0 {
		maxIncomingUniStreams = protocol.DefaultMaxIncomingUniStreams
	} else if maxIncomingUniStreams < 0 {
		maxIncomingUniStreams = 0
	}
	// InitialPacketSize stays zero unless set: zero selects the default with the
	// EMSGSIZE fallback, an explicit value is a hard floor.
	initialPacketSize := min(config.InitialPacketSize, protocol.MaxPacketBufferSize)
	if initialPacketSize > 0 && initialPacketSize < protocol.MinInitialPacketSize {
		initialPacketSize = protocol.MinInitialPacketSize
	}
	enableDatagrams := config.EnableDatagrams
	omitMaxDatagramFrameSize := config.OmitMaxDatagramFrameSize
	if config.ChromeParrot {
		// Chrome always advertises DATAGRAM support, so enable it and never omit
		// the transport parameter; leaving it out would be one parameter short of
		// Chrome's set.
		enableDatagrams = true
		omitMaxDatagramFrameSize = false
		// Chrome pins these, so anything the caller asked for is overridden.
		idleTimeout = chromeMaxIdleTimeout
		initialStreamReceiveWindow = chromeInitialMaxStreamData
		initialConnectionReceiveWindow = chromeInitialMaxData
		maxIncomingStreams = chromeMaxIncomingStreams
		maxIncomingUniStreams = chromeMaxIncomingUniStreams
		initialPacketSize = chromeInitialPacketSize
		// The auto-tuning ceilings must not sit below the starting windows.
		maxStreamReceiveWindow = max(maxStreamReceiveWindow, initialStreamReceiveWindow)
		maxConnectionReceiveWindow = max(maxConnectionReceiveWindow, initialConnectionReceiveWindow)
	}
	return &Config{
		GetConfigForClient:               config.GetConfigForClient,
		Versions:                         versions,
		HandshakeIdleTimeout:             handshakeIdleTimeout,
		MaxIdleTimeout:                   idleTimeout,
		KeepAlivePeriod:                  config.KeepAlivePeriod,
		InitialStreamReceiveWindow:       initialStreamReceiveWindow,
		MaxStreamReceiveWindow:           maxStreamReceiveWindow,
		InitialConnectionReceiveWindow:   initialConnectionReceiveWindow,
		MaxConnectionReceiveWindow:       maxConnectionReceiveWindow,
		AllowConnectionWindowIncrease:    config.AllowConnectionWindowIncrease,
		MaxIncomingStreams:               maxIncomingStreams,
		MaxIncomingUniStreams:            maxIncomingUniStreams,
		RequireStreamCreditRelease:       config.RequireStreamCreditRelease,
		TokenStore:                       config.TokenStore,
		EnableDatagrams:                  enableDatagrams,
		OmitMaxDatagramFrameSize:         omitMaxDatagramFrameSize,
		AssumePeerMaxDatagramFrameSize:   config.AssumePeerMaxDatagramFrameSize,
		InitialPacketSize:                initialPacketSize,
		DisablePathMTUDiscovery:          config.DisablePathMTUDiscovery,
		EnableStreamResetPartialDelivery: config.EnableStreamResetPartialDelivery,
		CongestionControl:                config.CongestionControl,
		Allow0RTT:                        config.Allow0RTT,
		Tracer:                           config.Tracer,
		MaxDatagramFrameSize:             config.MaxDatagramFrameSize,
		DisablePathManager:               config.DisablePathManager,
		ChromeParrot:                     config.ChromeParrot,
	}
}
