package config

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
)

// ClientExport holds wire-format artifacts for compatible clients (JSON fragment and connection URI).
type ClientExport struct {
	XRayOutboundJSON map[string]any `json:"xray_client_json"`
	VLESSURI         string         `json:"vless_uri"`
	HysteriaURI      string         `json:"hysteria_uri,omitempty"`
	ClientAPIBaseURL string         `json:"client_api_base_url,omitempty"`
}

// ClientProfileExport describes one importable client profile. Legacy clients can keep using
// ClientExport.VLESSURI; newer UIs can surface this list as primary/fallback choices.
type ClientProfileExport struct {
	LocationID       string         `json:"location_id,omitempty"`
	RouteID          string         `json:"route_id,omitempty"`
	EntryID          string         `json:"entry_id"`
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	Transport        string         `json:"transport"`
	Protocol         string         `json:"protocol,omitempty"`
	XRayOutboundJSON map[string]any `json:"xray_client_json"`
	VLESSURI         string         `json:"vless_uri"`
	HysteriaURI      string         `json:"hysteria_uri,omitempty"`
	FullConfigBase64 string         `json:"full_xray_config_base64"`
	ClientAPIBaseURL string         `json:"client_api_base_url,omitempty"`
}

func addClientAPIParam(vlessURI, clientAPIBaseURL string) string {
	clientAPIBaseURL = strings.TrimSpace(clientAPIBaseURL)
	if clientAPIBaseURL == "" || vlessURI == "" {
		return vlessURI
	}
	u, err := url.Parse(vlessURI)
	if err != nil {
		return vlessURI
	}
	q := u.Query()
	q.Set("api", clientAPIBaseURL)
	u.RawQuery = q.Encode()
	return u.String()
}

func WithClientAPIBaseURL(exp *ClientExport, clientAPIBaseURL string) *ClientExport {
	if exp == nil {
		return nil
	}
	cp := *exp
	cp.ClientAPIBaseURL = strings.TrimSpace(clientAPIBaseURL)
	cp.VLESSURI = addClientAPIParam(cp.VLESSURI, cp.ClientAPIBaseURL)
	return &cp
}

func WithClientAPIBaseURLProfiles(profiles []ClientProfileExport, clientAPIBaseURL string) []ClientProfileExport {
	if strings.TrimSpace(clientAPIBaseURL) == "" {
		return profiles
	}
	out := make([]ClientProfileExport, len(profiles))
	copy(out, profiles)
	for i := range out {
		out[i].ClientAPIBaseURL = strings.TrimSpace(clientAPIBaseURL)
		out[i].VLESSURI = addClientAPIParam(out[i].VLESSURI, out[i].ClientAPIBaseURL)
	}
	return out
}

// BuildClientExport builds a minimal outbound fragment and a connection URI for one user.
func vlessUserFields(spec *Spec, userUUID string) map[string]any {
	return map[string]any{
		"id":         userUUID,
		"encryption": fixedXrayProfile().VLESSEncryption,
	}
}

func vlessUserFieldsNoFlow(spec *Spec, userUUID string) map[string]any {
	return map[string]any{
		"id":         userUUID,
		"encryption": fixedXrayProfile().VLESSEncryption,
	}
}

// BuildClientExport builds a minimal outbound fragment and a connection URI for one user.
func BuildClientExport(spec *Spec, user auth.User) (*ClientExport, error) {
	if spec == nil {
		return nil, fmt.Errorf("client: subscription bridge configuration is unsupported")
	}
	if spec.PrimaryXHTTP != nil && !spec.PrimaryXHTTPIsPublished() {
		return nil, fmt.Errorf("client: primary XHTTP/TLS ingress is not published")
	}
	if spec.PrimaryXHTTPIsPublished() {
		return buildXHTTPTLSExport(spec, user, spec.PrimaryXHTTP.Host, &spec.PrimaryXHTTP.PublicXHTTPTLSSpec), nil
	}
	if !spec.DevMode && spec.PublicXHTTPTLS != nil {
		return buildPublicTLSExport(spec, user), nil
	}
	w := fixedXrayProfile()
	enc := w.VLESSEncryption
	if spec.DevMode {
		settings := map[string]any{"address": spec.PublicHost, "port": spec.VLESSPort}
		for key, value := range vlessUserFields(spec, user.UUID) {
			settings[key] = value
		}
		frag := map[string]any{
			"protocol": "vless",
			"settings": settings,
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": "none",
			},
			"tag": w.ClientOutboundTag,
		}
		q := url.Values{}
		q.Set("encryption", enc)
		q.Set("security", "none")
		q.Set("type", "tcp")
		uri := fmt.Sprintf("vless://%s@%s:%d?%s#%s",
			user.UUID, spec.PublicHost, spec.VLESSPort, q.Encode(), url.PathEscape(user.Name))
		return &ClientExport{XRayOutboundJSON: frag, VLESSURI: uri}, nil
	}
	return nil, fmt.Errorf("client: no published XHTTP/TLS ingress is configured")
}

func fullClientXRayJSONForOutbound(spec *Spec, user auth.User, outbound map[string]any) ([]byte, error) {
	w := fixedXrayProfile()
	remarks := user.Name
	if remarks == "" {
		remarks = "ultra-relay"
	}
	full := map[string]any{
		"remarks": remarks,
		"log":     map[string]any{"loglevel": w.ClientFullLogLevel},
		"inbounds": []any{
			map[string]any{
				"listen":   w.ClientSOCKSListen,
				"port":     w.ClientSOCKSPort,
				"protocol": "socks",
				"settings": map[string]any{"udp": true},
				"tag":      w.ClientSOCKSInboundTag,
			},
		},
		"outbounds": []any{
			outbound,
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": w.ClientOutboundTag},
			},
		},
	}
	b, err := json.MarshalIndent(full, "", "  ")
	if err != nil {
		return nil, err
	}
	return b, nil
}

// FullClientXRayJSON returns a minimal runnable config document for a single client (file import).
func FullClientXRayJSON(spec *Spec, user auth.User) (vlessURI string, jsonBytes []byte, err error) {
	exp, err := BuildClientExport(spec, user)
	if err != nil {
		return "", nil, err
	}
	b, err := fullClientXRayJSONForOutbound(spec, user, exp.XRayOutboundJSON)
	if err != nil {
		return "", nil, err
	}
	return exp.VLESSURI, b, nil
}

// BuildClientProfiles exports only configured XHTTP TLS listeners.
func buildTransportProfiles(spec *Spec, user auth.User) ([]ClientProfileExport, error) {
	if user.RoutePurpose == auth.RouteGaming {
		export, err := BuildHysteriaClientExport(spec, user)
		if err != nil {
			return nil, err
		}
		full, err := fullClientXRayJSONForOutbound(spec, user, export.XRayOutboundJSON)
		if err != nil {
			return nil, err
		}
		return []ClientProfileExport{{
			EntryID: "primary", ID: "primary_hysteria2", Name: user.Name, Transport: "hysteria2", Protocol: "hysteria2",
			XRayOutboundJSON: export.XRayOutboundJSON, HysteriaURI: export.HysteriaURI,
			FullConfigBase64: base64.StdEncoding.EncodeToString(full),
		}}, nil
	}
	exportSpec := spec
	if spec != nil && spec.PrimaryXHTTP != nil && !spec.PrimaryXHTTPIsPublished() && !spec.DevMode && spec.PublicXHTTPTLS != nil {
		fallback := *spec
		fallback.PrimaryXHTTP = nil
		exportSpec = &fallback
	}
	fast, err := BuildClientExport(exportSpec, user)
	if err != nil {
		return nil, err
	}
	profiles := []ClientProfileExport{}
	add := func(id, name, transport string, exp *ClientExport) error {
		full, err := fullClientXRayJSONForOutbound(spec, user, exp.XRayOutboundJSON)
		if err != nil {
			return err
		}
		protocol := "vless"
		uri := exp.VLESSURI
		if exp.HysteriaURI != "" {
			protocol, uri = "hysteria2", exp.HysteriaURI
		}
		profile := ClientProfileExport{
			EntryID:          "primary",
			ID:               id,
			Name:             name,
			Transport:        transport,
			Protocol:         protocol,
			XRayOutboundJSON: exp.XRayOutboundJSON,
			FullConfigBase64: base64.StdEncoding.EncodeToString(full),
		}
		if protocol == "hysteria2" {
			profile.HysteriaURI = uri
		} else {
			profile.VLESSURI = uri
		}
		profiles = append(profiles, profile)
		return nil
	}
	if !spec.PrimaryXHTTPIsPublished() && (spec.PublicXHTTPTLS == nil || spec.DevMode) {
		return nil, fmt.Errorf("client profiles: only published XHTTP TLS profiles are supported")
	}
	id, name := "primary_xhttp_tls", "Основной · XHTTP TLS"
	transport := "xhttp"
	if err := add(id, name, transport, fast); err != nil {
		return nil, err
	}
	for _, entry := range spec.PublicEntries {
		child := *spec
		child.PublicEntries = nil
		child.PublicHost = entry.Host
		child.VLESSPort = entry.TCPPort
		if spec.PrimaryXHTTPIsPublished() {
			// Entries without a TLS forwarding port cannot carry the published transport.
			if entry.XHTTPTLSPort == 0 {
				continue
			}
			primary := *spec.PrimaryXHTTP
			primary.Host, primary.Port = entry.Host, entry.XHTTPTLSPort
			child.PrimaryXHTTP = &primary
		}
		child.PublicXHTTPTLS = nil
		if entry.XHTTPTLSPort > 0 && spec.PublicXHTTPTLS != nil {
			tls := *spec.PublicXHTTPTLS
			tls.Port = entry.XHTTPTLSPort
			child.PublicXHTTPTLS = &tls
		}
		extra, err := buildTransportProfiles(&child, user)
		if err != nil {
			return nil, err
		}
		for _, p := range extra {
			p.EntryID = entry.ID
			p.ID = entry.ID + "/" + p.ID
			p.Name = entry.ID + " · " + p.Name
			uri, err := url.Parse(p.VLESSURI)
			if err != nil {
				return nil, err
			}
			uri.Fragment = entry.ID + " · " + uri.Fragment
			p.VLESSURI = uri.String()
			profiles = append(profiles, p)
		}
	}
	return profiles, nil
}

// BuildClientProfiles keeps legacy IDs and appends stable per-location credentials.
func BuildClientProfiles(spec *Spec, user auth.User) ([]ClientProfileExport, error) {
	base, e := buildTransportProfiles(spec, user)
	if e != nil {
		return nil, e
	}
	decorate := func(p *ClientProfileExport, prefix string) {
		p.Name = prefix + " · " + p.Name
		rawURI := p.VLESSURI
		if p.Protocol == "hysteria2" {
			rawURI = p.HysteriaURI
		}
		uri, err := url.Parse(rawURI)
		if err == nil {
			uri.Fragment = p.Name
			if p.Protocol == "hysteria2" {
				p.HysteriaURI = uri.String()
			} else {
				p.VLESSURI = uri.String()
			}
		}
	}
	for i := range base {
		base[i].RouteID = "default"
		if len(user.Routes) > 0 {
			decorate(&base[i], "Автоматически · выбор из Mini App")
		}
	}
	for _, route := range user.Routes {
		if !route.Published {
			continue
		}
		alias := user
		alias.UUID = route.UUID
		alias.RoutePurpose = route.Purpose
		alias.Routes = nil
		profiles, err := buildTransportProfiles(spec, alias)
		if err != nil {
			return nil, err
		}
		for i := range profiles {
			profiles[i].ID = "location/" + route.LocationID + "/" + profiles[i].ID
			profiles[i].LocationID = route.LocationID
			profiles[i].RouteID = route.LocationID
			name := route.Name
			if route.Purpose == auth.RouteGaming {
				parts := strings.Split(name, ",")
				name = "🎮 Gaming · " + strings.TrimSpace(parts[len(parts)-1])
			}
			decorate(&profiles[i], name)
		}
		base = append(base, profiles...)
	}
	return base, nil
}

// BuildSubscriptionExport selects one configured TLS transport without expanding routes
// or rendering full client configs.
func BuildSubscriptionExport(spec *Spec, user auth.User, transport string) (*ClientExport, error) {
	if user.RoutePurpose == auth.RouteGaming {
		return BuildHysteriaClientExport(spec, user)
	}
	if transport == "xhttp-tls" {
		if spec.PrimaryXHTTPIsPublished() {
			return buildXHTTPTLSExport(spec, user, spec.PrimaryXHTTP.Host, &spec.PrimaryXHTTP.PublicXHTTPTLSSpec), nil
		}
		if spec.DevMode || spec.PublicXHTTPTLS == nil {
			return nil, fmt.Errorf("subscription: XHTTP TLS listener is not configured")
		}
		return buildPublicTLSExport(spec, user), nil
	}
	if transport != "" {
		return nil, fmt.Errorf("subscription: unknown transport")
	}
	if spec.PrimaryXHTTPIsPublished() {
		return BuildClientExport(spec, user)
	}
	if !spec.DevMode && spec.PublicXHTTPTLS != nil {
		return buildPublicTLSExport(spec, user), nil
	}
	return BuildClientExport(spec, user)
}

// BuildHysteriaClientExport renders the fixed public Hysteria2 route used by gaming credentials.
func BuildHysteriaClientExport(spec *Spec, user auth.User) (*ClientExport, error) {
	if spec == nil || user.UUID == "" {
		return nil, fmt.Errorf("client: gaming route is not configured")
	}
	host, port, serverName := "", 0, ""
	if spec.PrimaryXHTTPIsPublished() {
		host, port, serverName = spec.PrimaryXHTTP.Host, spec.PrimaryXHTTP.Port, spec.PrimaryXHTTP.ServerName
	} else if !spec.DevMode && spec.PublicXHTTPTLS != nil {
		host, port, serverName = spec.PublicHost, spec.PublicXHTTPTLS.Port, spec.PublicXHTTPTLS.ServerName
	} else {
		return nil, fmt.Errorf("client: Hysteria2 ingress is not configured")
	}
	if host == "" || port < 1 || port > 65535 || serverName == "" {
		return nil, fmt.Errorf("client: invalid Hysteria2 ingress")
	}
	settings := map[string]any{"version": 2, "address": host, "port": port}
	outbound := map[string]any{
		"tag": "gaming-bridge", "protocol": "hysteria", "settings": settings,
		"streamSettings": map[string]any{
			"network": "hysteria", "security": "tls",
			"tlsSettings":      map[string]any{"serverName": serverName, "alpn": []string{"h3"}},
			"hysteriaSettings": map[string]any{"version": 2, "auth": user.UUID},
		},
	}
	query := url.Values{"sni": {serverName}}
	uri := "hysteria2://" + url.User(user.UUID).
		String() +
		"@" + net.JoinHostPort(
		host,
		strconv.Itoa(port),
	) + "/?" + query.Encode() + "#" + url.PathEscape(
		user.Name,
	)
	return &ClientExport{XRayOutboundJSON: outbound, HysteriaURI: uri}, nil
}
