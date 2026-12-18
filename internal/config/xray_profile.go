package config

const fixedXHTTPPadding = "100-1000"

// Generated Xray wire names and transport parameters are fixed by the application.
type xrayProfileSettings struct {
	InboundVLESSTag      string
	ExitInboundTunnelTag string
	ExitTunnelUserLabel  string
	OutboundExitTag      string
	OutboundDirectTag    string
	OutboundBlockTag     string
	VLESSEncryption      string
	SniffingDestOverride []string
	DomainMatcherSplit   string
	SplithttpMode        string
	RuDirectGeoipMatcher string

	ClientOutboundTag     string
	ClientSOCKSInboundTag string
	ClientSOCKSListen     string
	ClientSOCKSPort       int
	ClientFullLogLevel    string
}

func fixedXrayProfile() xrayProfileSettings {
	r := xrayProfileSettings{
		InboundVLESSTag:      "vless-in",
		ExitInboundTunnelTag: "vless-splithttp",
		ExitTunnelUserLabel:  "tunnel",
		OutboundExitTag:      "to-exit",
		OutboundDirectTag:    "direct",
		OutboundBlockTag:     "block",
		VLESSEncryption:      "none",
		SniffingDestOverride: []string{"http", "tls", "quic"},
		DomainMatcherSplit:   "mph",
		SplithttpMode:        "stream-up",
		RuDirectGeoipMatcher: "geoip:ru",

		ClientOutboundTag:     "proxy",
		ClientSOCKSInboundTag: "socks-in",
		ClientSOCKSListen:     "127.0.0.1",
		ClientSOCKSPort:       10808,
		ClientFullLogLevel:    "warning",
	}
	return r
}
