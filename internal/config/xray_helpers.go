package config

import (
	"net"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

const DefaultTunnelHost = "splithttp.invalid"

func splithttpExtraSettings(spec *Spec) map[string]any {
	extra := map[string]any{"xPaddingBytes": fixedXHTTPPadding}
	// Multiplex the bridge→exit tunnel inside one TLS session instead of
	// parallel sessions: the outbound tunnel TLS originates in Russia and
	// the TSPU freeze pattern (>3 parallel conns to one SNI within 60s)
	// applies to it as much as to the client ingress. specs/001 US4.
	extra["xmux"] = defaultXHTTPXMux()
	if spec.tunnelXMux != nil {
		extra["xmux"] = spec.tunnelXMux
	}
	return extra
}

// splitHostPort splits "host:port" into its components.
// Returns ("127.0.0.1", 10085, nil) on any parse error as a safe fallback.
func splitHostPort(addr string) (host string, port int, err error) {
	h, p, e := net.SplitHostPort(addr)
	if e != nil {
		return "127.0.0.1", 10085, e
	}
	n, e := strconv.Atoi(p)
	if e != nil {
		return "127.0.0.1", 10085, e
	}
	return h, n, nil
}

func resolveSplithttpPath(spec *Spec) string {
	path := spec.SplithttpPath
	if path == "" {
		// Stable across rebuilds and both peers when an explicit path is absent.
		path = "/xhttp"
	}
	return path
}

// splithttpHTTPHost resolves the same Host identity on both tunnel peers. When
// omitted, use a stable shared default instead of deriving it from the bridge's
// exit address, which is not available on the exit.
func splithttpHTTPHost(spec *Spec) string {
	if spec.SplithttpHost != "" {
		return spec.SplithttpHost
	}
	if name := strings.TrimSpace(spec.SplitHTTPTLS.ServerName); name != "" {
		return name
	}
	return DefaultTunnelHost
}

func resolveSplithttpTLS(spec *Spec) (serverName string, alpn []string, fingerprint string) {
	tlsSN := spec.SplitHTTPTLS.ServerName
	if spec.SplitHTTPTLS.OmitSNI {
		tlsSN = ""
	}
	if !spec.SplitHTTPTLS.OmitSNI && tlsSN == "" {
		// No fake SNI: fall back to the real tunnel address; pinned self-signed
		// tunnels omit the SNI entirely (handled by the caller).
		tlsSN = spec.Exit.Address
		if tlsSN == "" {
			tlsSN = DefaultTunnelHost
		}
	}
	alpn = []string{"h2"}
	tlsFP := "chrome"
	return tlsSN, alpn, tlsFP
}

func splithttpOutboundStream(spec *Spec, w xrayProfileSettings, pinnedPeerCertSHA256 string) map[string]any {
	tlsSN, alpn, tlsFP := resolveSplithttpTLS(spec)
	path := resolveSplithttpPath(spec)
	var headers map[string]string
	host := splithttpHTTPHost(spec)
	tlsSettings := map[string]any{
		"serverName":  tlsSN,
		"alpn":        alpn,
		"fingerprint": tlsFP,
	}
	applySelfSignedTunnelTLSClient(tlsSettings, spec.TunnelTLSProvision, pinnedPeerCertSHA256)

	splithttpCfg := map[string]any{
		"host":    host,
		"path":    path,
		"mode":    w.SplithttpMode,
		"headers": headers,
	}
	for k, v := range splithttpExtraSettings(spec) {
		splithttpCfg[k] = v
	}
	for k, v := range xhttpSessionIDSettings() {
		splithttpCfg[k] = v
	}

	out := map[string]any{
		"network":           "splithttp",
		"security":          "tls",
		"tlsSettings":       tlsSettings,
		"splithttpSettings": splithttpCfg,
	}

	return out
}

func splithttpInboundStream(spec *Spec, w xrayProfileSettings) map[string]any {
	tlsSN, alpn, tlsFP := resolveSplithttpTLS(spec)
	path := resolveSplithttpPath(spec)
	var headers map[string]string
	host := splithttpHTTPHost(spec)

	splithttpCfg := map[string]any{
		"host":    host,
		"path":    path,
		"mode":    w.SplithttpMode,
		"headers": headers,
	}
	for k, v := range splithttpExtraSettings(spec) {
		splithttpCfg[k] = v
	}

	return map[string]any{
		"network":  "splithttp",
		"security": "tls",
		"tlsSettings": map[string]any{
			"alpn": alpn,
			"certificates": []any{
				map[string]any{
					"oneTimeLoading":  true,
					"certificateFile": spec.ExitCertPaths.CertFile,
					"keyFile":         spec.ExitCertPaths.KeyFile,
				},
			},
			"serverName":  tlsSN,
			"fingerprint": tlsFP,
		},
		"splithttpSettings": splithttpCfg,
	}
}

func defaultXHTTPXMux() *conf.XmuxConfig {
	return &conf.XmuxConfig{
		MaxConnections:   conf.Int32Range{Left: 2, Right: 2},
		HMaxRequestTimes: conf.Int32Range{Left: 600, Right: 900},
		HMaxReusableSecs: conf.Int32Range{Left: 1800, Right: 3000},
	}
}
