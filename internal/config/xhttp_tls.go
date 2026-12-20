package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
)

// PublicXHTTPTLSSpec describes the current public client ingress.
type PublicXHTTPTLSSpec struct {
	Port            int    `json:"port"`
	ServerName      string `json:"server_name"`
	CertificateFile string `json:"certificate_file"`
	KeyFile         string `json:"key_file"`
	Path            string `json:"path"`
}

func xhttpSessionIDSettings() map[string]any {
	// Avoid XHTTP's default canonical UUID path token, which has been reported
	// as a TLS-terminating WAF fingerprint. This changes the token shape only;
	// it is not evidence that a particular censor will allow the connection.
	return map[string]any{"sessionIDTable": "Base62", "sessionIDLength": "16-32"}
}

const publicXHTTPFingerprint = "firefox"

func (t *PublicXHTTPTLSSpec) clientFingerprint() string { return publicXHTTPFingerprint }

func publicTLSSettings(t *PublicXHTTPTLSSpec, server bool) map[string]any {
	mode := "stream-up"
	settings := map[string]any{"path": t.Path, "mode": mode, "xPaddingBytes": fixedXHTTPPadding}
	if !server {
		settings["xmux"] = defaultXHTTPXMux()
		for key, value := range xhttpSessionIDSettings() {
			settings[key] = value
		}
	}

	return settings
}
func publicTLSStream(s *Spec, server bool) map[string]any {
	t := s.PublicXHTTPTLS
	tls := map[string]any{"serverName": t.ServerName, "alpn": []string{"h2"}}
	if server {
		tls["certificates"] = []any{map[string]any{"oneTimeLoading": true, "certificateFile": t.CertificateFile, "keyFile": t.KeyFile}}
	} else {
		tls["fingerprint"] = t.clientFingerprint()
	}
	return map[string]any{
		"network":       "xhttp",
		"security":      "tls",
		"tlsSettings":   tls,
		"xhttpSettings": publicTLSSettings(s.PublicXHTTPTLS, server),
	}
}
func buildPublicTLSExport(s *Spec, u auth.User) *ClientExport {
	return buildXHTTPTLSExport(s, u, s.PublicHost, s.PublicXHTTPTLS)
}

func buildXHTTPTLSExport(s *Spec, u auth.User, host string, t *PublicXHTTPTLSSpec) *ClientExport {
	child := *s
	child.PublicXHTTPTLS = t
	s = &child
	w := fixedXrayProfile()
	settings := map[string]any{"address": host, "port": t.Port}
	for key, value := range vlessUserFieldsNoFlow(s, u.UUID) {
		settings[key] = value
	}
	outbound := map[string]any{
		"tag":            w.ClientOutboundTag,
		"protocol":       "vless",
		"settings":       settings,
		"streamSettings": publicTLSStream(s, false),
	}
	extra, _ := json.Marshal(publicTLSSettings(s.PublicXHTTPTLS, false))
	mode := "stream-up"
	q := url.Values{
		"type":       {"xhttp"},
		"security":   {"tls"},
		"encryption": {"none"},
		"sni":        {t.ServerName},
		"fp":         {t.clientFingerprint()},
		"alpn":       {"h2"},
		"path":       {t.Path},
		"mode":       {mode},
		"extra":      {string(extra)},
	}
	uri := fmt.Sprintf(
		"vless://%s@%s?%s#%s",
		u.UUID,
		net.JoinHostPort(host, strconv.Itoa(t.Port)),
		q.Encode(),
		url.PathEscape(u.Name+" XHTTP TLS"),
	)
	return &ClientExport{VLESSURI: uri, XRayOutboundJSON: outbound}
}

// PublicEntry describes an explicitly provisioned TCP passthrough, not another database owner.
type PublicEntry struct {
	ID           string `json:"id"`
	Host         string `json:"host"`
	TCPPort      int    `json:"tcp_port"`
	XHTTPTLSPort int    `json:"xhttp_tls_port,omitempty"`
}
