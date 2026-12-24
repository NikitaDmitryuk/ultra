package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/xtls/xray-core/infra/conf"
)

// CurrentSpecSchemaVersion is bumped when JSON fields or semantics change incompatibly.
const CurrentSpecSchemaVersion = 1

// TunnelTLSProvision describes how the exit node obtained TLS credentials for bridge→exit splithttp.
// See deploy/TLS.md. Empty means unspecified (legacy configs).
type TunnelTLSProvision string

const (
	TunnelTLSACME       TunnelTLSProvision = "acme_letsencrypt"
	TunnelTLSUserProv   TunnelTLSProvision = "user_provided"
	TunnelTLSSelfSigned TunnelTLSProvision = "self_signed"
)

// Role selects bridge (outer) or exit (upstream-facing) node profile.
type Role string

const (
	RoleBridge Role = "bridge"
	RoleExit   Role = "exit"
)

// Routing modes for bridge SplitRouting (see Spec.RoutingMode).
const (
	RoutingModeBlocklist = "blocklist"
	RoutingModeRUDirect  = "ru_direct"
)

// AntiCensorSpec contains non-transport anti-censorship policy settings.
type AntiCensorSpec struct {
	// ExitFallbackHost is the host:port the exit node forwards unrecognized TCP connections to
	// (active-probe defence). Defaults to a neutral HTTPS endpoint.
	ExitFallbackHost string `json:"exit_fallback_host,omitempty"`

	// DisableDOH disables the built-in DNS over HTTPS resolver in Xray (default: DoH is enabled).
	// When false (default), Xray uses DoH servers to hide DNS queries from the local ISP.
	DisableDOH bool `json:"disable_doh,omitempty"`

	// WARPProxy routes all exit outbound traffic through a local Cloudflare WARP SOCKS5 proxy
	// on WARPProxyPort (default 40000). This changes the exit IP seen by destination servers
	// from the VPS datacenter IP to Cloudflare's IP pool.
	// Requires warp-cli to be installed and connected on the exit node.
	WARPProxy bool `json:"warp_proxy,omitempty"`

	// WARPProxyPort is the local port where warp-cli listens in proxy mode (default 40000).
	WARPProxyPort int `json:"warp_proxy_port,omitempty"`

	// WARPDirectDomains bypasses WARP for these exact destination domains on the exit.
	WARPDirectDomains []string `json:"warp_direct_domains,omitempty"`
}

// DatabaseSpec configures the PostgreSQL connection for user storage and traffic stats.
type DatabaseSpec struct {
	// DSN is a libpq-compatible connection string, e.g.:
	// "postgres://ultra:secret@db-host:5432/ultra_db?sslmode=require"
	DSN string `json:"dsn"`
	// PrimaryHost is the physical DB host from the deployment plan, not the
	// connection endpoint (which may be a local tunnel). Empty means unknown.
	PrimaryHost string `json:"primary_host,omitempty"`
}

// StatsSpec configures Xray in-process traffic stat collection.
type StatsSpec struct {
	// CollectIntervalSeconds is how often the collector polls Xray counters (default 60).
	CollectIntervalSeconds int `json:"collect_interval_seconds"`
	// APIListen is the loopback address for the Xray gRPC API inbound (default "127.0.0.1:10085").
	APIListen string `json:"api_listen"`
}

// Spec is relay deployment configuration (JSON file: -spec flag).
type Spec struct {
	// GamingEnabled adds the private bridge-to-exit Hysteria2 transport on a managed gaming exit.
	GamingEnabled bool `json:"gaming_enabled,omitempty"`
	// ExitPing enables the synthetic HTTP probe through the user's effective exit.
	ExitPing bool `json:"exit_ping,omitempty"`
	// HappProviderID is a stable public provider identifier for Happ metadata.
	HappProviderID string `json:"happ_provider_id,omitempty"`
	// HappExitPing publishes the synthetic exit probe to Happ clients.
	HappExitPing bool `json:"happ_exit_ping,omitempty"`
	// SchemaVersion defaults to 1 when zero (see Validate).
	SchemaVersion              int                  `json:"schema_version"`
	ProbeURLs                  []string             `json:"probe_urls,omitempty"`
	PublicXHTTPTLS             *PublicXHTTPTLSSpec  `json:"public_xhttp_tls,omitempty"`
	PrimaryXHTTP               *PrimaryXHTTPIngress `json:"primary_xhttp,omitempty"`
	ExperimentalProfileFile    string               `json:"experimental_profile_file,omitempty"`
	GatewayVLESSPort           int                  `json:"gateway_vless_port,omitempty"`
	PublicEntries              []PublicEntry        `json:"public_entries,omitempty"`
	SubscriptionBridges        []SubscriptionBridge `json:"subscription_bridges,omitempty"`
	HappDefaultJSON            bool                 `json:"happ_default_json,omitempty"`
	SubscriptionPreviewBridges []SubscriptionBridge `json:"subscription_preview_bridges,omitempty"`

	Role Role `json:"role"`

	// TunnelTLSProvision documents exit TLS provisioning for operators (optional).
	TunnelTLSProvision TunnelTLSProvision `json:"tunnel_tls_provision,omitempty"`
	// tunnelXMux is an internal test seam; production always uses the fixed policy.
	tunnelXMux *conf.XmuxConfig

	ListenAddress string `json:"listen_address"`
	VLESSPort     int    `json:"vless_port"`

	AdminListen string `json:"admin_listen"` // e.g. 127.0.0.1:8443

	// PublicHost is the hostname or IP clients use to reach the bridge.
	PublicHost string `json:"public_host"`

	// DevMode uses cleartext TCP for the public inbound (local testing only).
	DevMode bool `json:"dev_mode"`

	Exit ExitTunnelSpec `json:"exit"`

	// TLS for splithttp between bridge and exit (server cert on exit).
	SplitHTTPTLS SplitHTTPTLSSpec `json:"splithttp_tls"`

	// SplithttpPath must be identical on bridge and exit (set explicitly in production).
	// If empty, config rendering uses the stable /xhttp fallback.
	SplithttpPath string `json:"splithttp_path"`

	// SplithttpHost is the explicit HTTP Host header for splithttp (bridge→exit).
	SplithttpHost string `json:"splithttp_host,omitempty"`

	// ExitCertPaths are required on the exit node when using TLS on splithttp inbound.
	ExitCertPaths CertPaths `json:"exit_cert"`

	// --- Bridge-only: split routing (geo rules: direct vs upstream exit) ---

	// SplitRouting selects whether the bridge uses geo-based path rules.
	// JSON null/omitted defaults to true (split on). Explicit false sends all traffic via exit (legacy).
	SplitRouting *bool `json:"split_routing,omitempty"`

	// GeoAssetsDir is the directory containing geoip.dat and geosite.dat (XRAY_LOCATION_ASSET).
	// Required on bridge when split routing is enabled (default).
	GeoAssetsDir string `json:"geo_assets_dir,omitempty"`

	// RoutingMode selects split policy when SplitRouting is true:
	//   "blocklist" — geosite/geoip/domain_exit → exit; everything else → direct (default).
	//   "ru_direct" — RU / private (geosite, geoip, optional TLD regex, domain_direct) → direct; everything else → exit.
	RoutingMode string `json:"routing_mode,omitempty"`

	// GeositeBlockTags are geosite.dat category names (no "geosite:" prefix) routed to blackhole when non-empty.
	// Prepended before other rules on the bridge; requires a block outbound in generated Xray JSON.
	GeositeBlockTags []string `json:"geosite_block_tags,omitempty"`

	// GeositeDirectTags (ru_direct only): categories (no "geosite:" prefix) sent to direct.
	// JSON null/omitted or []: no geosite direct rule (default; compatible with runetfreedom bundle).
	// Set e.g. ["ru"] only if your geosite.dat defines that code (v2fly full list, not guaranteed in runetfreedom).
	GeositeDirectTags []string `json:"geosite_direct_tags,omitempty"`

	// GeoipDirectTags (ru_direct only): geoip tags sent to direct. JSON null/omitted defaults to ["ru","private"].
	// Explicit empty array [] disables the geoip-based direct rule.
	GeoipDirectTags []string `json:"geoip_direct_tags,omitempty"`

	// RuDirectTLDRegex (ru_direct only): when true, append regexp matchers for .ru, .su, and .xn--p1ai (IDN .рф).
	// JSON null/omitted defaults to true.
	RuDirectTLDRegex *bool `json:"ru_direct_tld_regex,omitempty"`

	// GeositeExitTags are geosite.dat category names without the "geosite:" prefix, routed to exit in blocklist mode.
	// Empty defaults to a broad built-in tag list; narrower lists reduce matching cost.
	GeositeExitTags []string `json:"geosite_exit_tags,omitempty"`

	// GeoipExitTags are geoip.dat tags without the "geoip:" prefix, routed to exit in blocklist mode.
	GeoipExitTags []string `json:"geoip_exit_tags,omitempty"`

	// DomainExit are Xray domain matchers (e.g. "domain:example.com", "regexp:...") routed to exit (blocklist and ru_direct).
	DomainExit []string `json:"domain_exit,omitempty"`

	// DomainDirect are Xray domain matchers forced to direct, evaluated before other rules (blocklist and ru_direct).
	DomainDirect []string `json:"domain_direct,omitempty"`

	// BotTelegramProxy is a local SOCKS5 inbound for ultra-bot Telegram API traffic (routed to active exit).
	BotTelegramProxy *BotTelegramProxySpec `json:"bot_telegram_proxy,omitempty"`

	// Database configures the PostgreSQL backend for user storage and traffic stats (required on bridge).
	Database *DatabaseSpec `json:"database,omitempty"`

	// Stats configures Xray traffic stat collection. Requires Database to be set.
	Stats *StatsSpec `json:"stats,omitempty"`

	// AntiCensor groups optional connection tuning settings.
	// All fields have safe defaults; the block may be omitted entirely.
	AntiCensor *AntiCensorSpec `json:"anti_censor,omitempty"`
}

// UnmarshalJSON rejects explicitly retired protocol fields while preserving
// forward-compatible extension fields owned by other components.
func (s *Spec) UnmarshalJSON(data []byte) error {
	type specAlias Spec
	if err := rejectRetiredSpecFields(data); err != nil {
		return err
	}
	var decoded specAlias
	if err := json.Unmarshal(data, &decoded); err != nil {
		return fmt.Errorf("config: decode spec: %w", err)
	}
	*s = Spec(decoded)
	return nil
}

func rejectRetiredSpecFields(data []byte) error {
	var root map[string]json.RawMessage
	if err := json.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("config: decode spec: %w", err)
	}
	for _, key := range []string{"reality", "mimic_preset", "legacy_public_enabled", "vless_flow", "xray_wire", "tunnel_transport", "tunnel_xmux"} {
		if _, present := rawJSONField(root, key); present {
			return fmt.Errorf("config: unsupported retired spec field %q", key)
		}
	}
	for _, objectName := range []string{"primary_xhttp", "public_xhttp_tls", "splithttp_tls"} {
		raw, present := rawJSONField(root, objectName)
		if !present {
			continue
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			return fmt.Errorf("config: decode %s: %w", objectName, err)
		}
		for _, key := range []string{"mode", "alpn", "fingerprint", "xmux", "download", "sni_mode", "omit_sni"} {
			if _, present := rawJSONField(object, key); present {
				return fmt.Errorf("config: %s.%s is fixed by the application and cannot be configured", objectName, key)
			}
		}
	}
	if raw, present := rawJSONField(root, "anti_censor"); present {
		var anti map[string]json.RawMessage
		if err := json.Unmarshal(raw, &anti); err != nil {
			return fmt.Errorf("config: decode anti_censor: %w", err)
		}
		for _, key := range []string{"public_xhttp_port", "reality_fingerprints", "grpc_initial_window_size", "profile", "fragment", "splithttp_padding", "splithttp_max_chunk_kb"} {
			if _, exists := rawJSONField(anti, key); exists {
				return fmt.Errorf("config: unsupported retired anti_censor field %q", key)
			}
		}
	}
	var entries []map[string]json.RawMessage
	if raw, present := rawJSONField(root, "public_entries"); present {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return fmt.Errorf("config: decode public_entries: %w", err)
		}
		for _, entry := range entries {
			if _, exists := rawJSONField(entry, "xhttp_reality_port"); exists {
				return errors.New("config: unsupported retired public entry field \"xhttp_reality_port\"")
			}
		}
	}
	for _, key := range []string{"subscription_bridges", "subscription_preview_bridges"} {
		var bridges []map[string]json.RawMessage
		if raw, present := rawJSONField(root, key); present {
			if err := json.Unmarshal(raw, &bridges); err != nil {
				return fmt.Errorf("config: decode %s: %w", key, err)
			}
		}
		for _, bridge := range bridges {
			for _, retired := range []string{"public_key", "short_id"} {
				if _, present := rawJSONField(bridge, retired); present {
					return fmt.Errorf("config: unsupported retired subscription field %q", retired)
				}
			}
			for _, fixed := range []string{"transport", "security", "fingerprint"} {
				if _, present := rawJSONField(bridge, fixed); present {
					return fmt.Errorf("config: subscription bridge %s is fixed by the application and cannot be configured", fixed)
				}
			}
		}
	}
	return nil
}

func rawJSONField(object map[string]json.RawMessage, field string) (json.RawMessage, bool) {
	for key, value := range object {
		if strings.EqualFold(key, field) {
			return value, true
		}
	}
	return nil, false
}

type ExitTunnelSpec struct {
	Address    string `json:"address"`
	Port       int    `json:"port"`
	TunnelUUID string `json:"tunnel_uuid"` // shared tunnel identity bridge→exit
	// PinnedPeerCertSHA256 is the exit leaf cert SHA-256 (hex, no colons) for bridge→exit TLS when self_signed.
	PinnedPeerCertSHA256 string `json:"pinned_peer_cert_sha256,omitempty"`
}

type SplitHTTPTLSSpec struct {
	OmitSNI    bool   `json:"-"` // Derived from pinned IP/self-signed endpoint identity.
	ServerName string `json:"server_name"`
}

type CertPaths struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
}

// LoadSpec reads and validates a JSON spec file.
func LoadSpec(path string) (*Spec, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Spec
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if err := s.requireGeoAssetFilesIfNeeded(); err != nil {
		return nil, err
	}
	return &s, nil
}

// requireGeoAssetFilesIfNeeded ensures geoip.dat and geosite.dat exist when loading a bridge spec from disk.
// Programmatic builds (e.g. ultra-install before SSH bootstrap) validate without this check.
func (s *Spec) requireGeoAssetFilesIfNeeded() error {
	if s.Role != RoleBridge || !s.SplitRoutingEnabled() {
		return nil
	}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		p := filepath.Join(s.GeoAssetsDir, name)
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("config: geo asset %s: %w", name, err)
		}
	}
	return nil
}

// SplitRoutingEnabled returns the effective split-routing flag for the bridge.
// Omitted split_routing in JSON means true.
func (s *Spec) SplitRoutingEnabled() bool {
	if s.SplitRouting == nil {
		return true
	}
	return *s.SplitRouting
}

// BoolPtr returns a pointer to b (for specs/tests).
func BoolPtr(b bool) *bool {
	return &b
}

func (s *Spec) Validate() error {
	if err := s.ValidateExitPing(); err != nil {
		return err
	}
	if err := s.validateTransportExtensions(); err != nil {
		return err
	}
	for _, target := range s.ProbeURLs {
		u, err := url.Parse(target)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return errors.New("probe_urls must be HTTPS URLs without credentials")
		}
	}
	if len(s.ProbeURLs) != 0 && len(s.ProbeURLs) != 2 {
		return errors.New("probe_urls requires two independent HTTPS targets")
	}

	ver := s.SchemaVersion
	if ver == 0 {
		ver = 1
	}
	if ver != CurrentSpecSchemaVersion {
		return errors.New("config: unsupported schema_version (rebuild ultra-relay or migrate spec)")
	}
	if s.Role != RoleBridge && s.Role != RoleExit {
		return errors.New("config: role must be bridge or exit")
	}
	if s.GamingEnabled && s.Role != RoleExit {
		return errors.New("config: gaming_enabled is only valid on exit role")
	}
	if s.TunnelTLSProvision != "" {
		allowed := []TunnelTLSProvision{TunnelTLSACME, TunnelTLSUserProv, TunnelTLSSelfSigned}
		if !slices.Contains(allowed, s.TunnelTLSProvision) {
			return errors.New("config: invalid tunnel_tls_provision")
		}
	}
	if s.TunnelTLSProvision == TunnelTLSACME {
		if s.SplithttpHost == "" || s.SplitHTTPTLS.ServerName != s.SplithttpHost {
			return errors.New("config: managed tunnel TLS requires aligned HTTP host and TLS server name")
		}
	}
	maxVLESSPort := 65533
	if s.Role == RoleExit && !s.DevMode {
		maxVLESSPort = 65532
	}
	if s.VLESSPort <= 0 || s.VLESSPort > maxVLESSPort {
		return errors.New("config: invalid vless_port")
	}
	if s.ListenAddress == "" {
		s.ListenAddress = "0.0.0.0"
	}
	switch s.Role {
	case RoleBridge:
		if strings.TrimSpace(s.AdminListen) == "" {
			s.AdminListen = "127.0.0.1:8443"
		}
		if s.PublicHost == "" {
			return errors.New("config: bridge requires public_host for client export")
		}
		if !s.DevMode && !s.PrimaryXHTTPIsPublished() && s.PublicXHTTPTLS == nil {
			return errors.New("config: bridge requires a published XHTTP/TLS ingress")
		}
		if s.Exit.Address == "" || s.Exit.Port <= 0 || s.Exit.TunnelUUID == "" {
			return errors.New("config: bridge requires exit.address, exit.port, exit.tunnel_uuid")
		}
		if s.SplitRoutingEnabled() {
			if s.GeoAssetsDir == "" {
				return errors.New("config: split_routing requires geo_assets_dir on bridge")
			}
			absGeo, err := filepath.Abs(s.GeoAssetsDir)
			if err != nil {
				return fmt.Errorf("config: geo_assets_dir: %w", err)
			}
			s.GeoAssetsDir = absGeo
			mode := s.RoutingMode
			if mode == "" {
				mode = RoutingModeBlocklist
			}
			if mode != RoutingModeBlocklist && mode != RoutingModeRUDirect {
				return errors.New("config: routing_mode must be blocklist or ru_direct when split_routing is set")
			}
		}

		if s.BotTelegramProxy != nil && s.BotTelegramProxy.Enabled {
			port := botTelegramProxyPort(s.BotTelegramProxy)
			if port == s.VLESSPort {
				return errors.New("config: bot_telegram_proxy.port must differ from vless_port")
			}
			if port == HealthProbePort {
				return errors.New("config: bot_telegram_proxy.port conflicts with health probe port")
			}

		}
	case RoleExit:

		if s.BotTelegramProxy != nil && s.BotTelegramProxy.Enabled {
			return errors.New("config: bot_telegram_proxy is only valid on bridge role")
		}
		if s.Exit.TunnelUUID == "" {
			return errors.New("config: exit requires exit.tunnel_uuid for inbound tunnel")
		}
		if s.ExitCertPaths.CertFile == "" || s.ExitCertPaths.KeyFile == "" {
			return errors.New("config: exit requires exit_cert.cert_file and key_file")
		}
	}
	return nil
}

// HealthTargets are fetched through each exit, never through a direct fallback.
func (s *Spec) HealthTargets() []string {
	if len(s.ProbeURLs) > 0 {
		return s.ProbeURLs
	}
	return []string{"https://speed.cloudflare.com/__down?bytes=65536", "https://httpbingo.org/bytes/65536"}
}

func (s *Spec) validateTransportExtensions() error {
	if err := s.validatePrimaryIngress(); err != nil {
		return err
	}
	if err := validateSubscriptionBridges(s.SubscriptionBridges); err != nil {
		return err
	}
	if err := validateSubscriptionBridges(s.SubscriptionPreviewBridges); err != nil {
		return err
	}
	if s.Role != RoleBridge && (s.HappDefaultJSON || len(s.SubscriptionPreviewBridges) > 0) {
		return errors.New("subscription publication requires bridge role")
	}
	if s.Role != RoleBridge && (s.PublicXHTTPTLS != nil || len(s.PublicEntries) > 0) {
		return errors.New("public listeners and entries require bridge role")
	}
	ids := map[string]bool{"primary": true}
	for _, entry := range s.PublicEntries {
		if entry.ID == "" || strings.ContainsAny(entry.ID, "/ \t\n") || ids[entry.ID] || entry.Host == "" ||
			strings.ContainsAny(entry.Host, "/@?# \t\r\n") ||
			entry.TCPPort < 1 ||
			entry.TCPPort > 65535 {
			return errors.New("invalid or duplicate public entry")
		}
		ids[entry.ID] = true
		if entry.XHTTPTLSPort < 0 || entry.XHTTPTLSPort > 65535 {
			return errors.New("invalid entry port")
		}
		if entry.XHTTPTLSPort > 0 && s.PublicXHTTPTLS == nil && !s.PrimaryXHTTPIsPublished() {
			return errors.New("entry requires existing XHTTP TLS listener")
		}
	}
	if t := s.PublicXHTTPTLS; t != nil {
		if t.Port <= 0 || t.Port > 65535 || t.Port == s.VLESSPort {
			return errors.New("public_xhttp_tls requires a distinct port")
		}
		if _, p, err := net.SplitHostPort(s.AdminListen); err == nil && p == strconv.Itoa(t.Port) {
			return errors.New("public_xhttp_tls conflicts with admin port")
		}
		if t.Port == HealthProbePort {
			return errors.New("public_xhttp_tls conflicts with an existing listener")
		}
		if t.ServerName == "" || strings.ContainsAny(t.ServerName, "/: \t\r\n") || net.ParseIP(t.ServerName) != nil ||
			t.CertificateFile == "" ||
			t.KeyFile == "" {
			return errors.New("public_xhttp_tls requires server_name, certificate_file and key_file")
		}
		if t.Path == "" || !strings.HasPrefix(t.Path, "/") {
			return errors.New("public_xhttp_tls requires absolute HTTP path")
		}
	}
	return nil
}
