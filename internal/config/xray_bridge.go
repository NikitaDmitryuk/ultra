package config

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
)

// statsAPIListen returns the gRPC API listen address from spec, defaulting to "127.0.0.1:10085".
func statsAPIListen(spec *Spec) string {
	if spec.Stats != nil && spec.Stats.APIListen != "" {
		return spec.Stats.APIListen
	}
	return "127.0.0.1:10085"
}

// HealthProbe* are the loopback dokodemo-door coordinates the bridge spawns so that
// the admin API can measure exit→internet latency over the full tunnel.
const (
	HealthProbeInboundTag   = "health-probe"
	HealthProbeListenAddr   = "127.0.0.1"
	HealthProbePort         = 11800
	HealthProbeTargetHost   = "1.1.1.1"
	HealthProbeTargetPort   = 443
	HealthProbeListenIPPort = "127.0.0.1:11800"
)

// BuildBridgeXRayJSON returns a full xray JSON config for the bridge role.
// exitNodes lists enabled upstream exits; activeExitID selects routing target (empty uses legacy to-exit / spec.Exit).
// xrayLogLevel is passed to Xray's log.loglevel (e.g. debug, warning, none); empty means warning.
// When spec.Stats is set, per-user traffic stats and the Xray gRPC API inbound are enabled.
func BuildBridgeXRayJSON(
	spec *Spec,
	users []auth.User,
	exitNodes []exits.Node,
	activeExitID string,
	xrayLogLevel string,
) ([]byte, error) {
	if spec == nil {
		return nil, fmt.Errorf("config: retired public ingress configuration")
	}
	if spec.Role != RoleBridge {
		return nil, fmt.Errorf("config: expected bridge role")
	}
	statsEnabled := spec.Stats != nil && spec.Database != nil

	w := fixedXrayProfile()
	xhttpClients := make([]map[string]any, 0, len(users))
	gamingClients := make([]map[string]any, 0, len(users))
	gamingOutbounds, gamingTags := buildGamingExitOutbounds(spec, exitNodes, users)
	userExitTags := make(map[string]string)
	for _, u := range users {
		if u.UUID == "" {
			continue
		}
		if u.Kind != "" && u.Kind != "vless" {
			continue
		}
		email := u.UUID
		if u.RoutePurpose == auth.RouteGaming {
			gamingClients = append(gamingClients, map[string]any{"auth": u.UUID, "email": email})
			if tag := gamingTags[u.EffectiveExitID]; tag != "" {
				userExitTags[u.UUID] = tag
			} else {
				userExitTags[u.UUID] = w.OutboundBlockTag
			}
		} else {
			xhttpClients = append(xhttpClients, map[string]any{"id": u.UUID, "email": email})
			if u.EffectiveExitID == auth.BlockedExit {
				userExitTags[u.UUID] = w.OutboundBlockTag
			} else if u.EffectiveExitID != "" && u.EffectiveExitID != activeExitID {
				userExitTags[u.UUID] = exits.OutboundTag(u.EffectiveExitID)
			}
		}
	}

	if xrayLogLevel == "" {
		xrayLogLevel = "warning"
	}
	buildOutStream := func(address, pinnedPeerCertSHA256 string) map[string]any {
		// The IP and certificate pin authenticate this peer. An unrelated synthetic
		// SNI adds no authentication and can make an otherwise reachable tunnel stall.
		child := *spec
		pin, pinErr := hex.DecodeString(normalizeCertSHA256(pinnedPeerCertSHA256))
		// Managed IP exits carry their own certificate identity even when the
		// static exit uses ACME. The shared bridge policy must not discard it.
		safeOmission := net.ParseIP(address) != nil && pinErr == nil && len(pin) == 32
		if safeOmission {
			child.TunnelTLSProvision = TunnelTLSSelfSigned
		}
		child.SplitHTTPTLS.OmitSNI = safeOmission
		return splithttpOutboundStream(&child, w, pinnedPeerCertSHA256)
	}

	domainStrategy, routeRules := buildBridgeRouting(spec, resolveActiveExitTag(activeExitID, w), userExitTags)
	pingRules := []any{}
	if spec.ExitPing {
		pingRules = injectUserExitRules(
			[]any{exitPingRule(resolveActiveExitTag(activeExitID, w))},
			resolveActiveExitTag(activeExitID, w),
			userExitTags,
		)
	}
	pingRules = append(pingRules, exitPingBlockRule())
	serviceRules := serviceRouting(users, resolveActiveExitTag(activeExitID, w), w.OutboundBlockTag)
	gamingRules := make([]any, 0, len(gamingClients))
	for _, client := range gamingClients {
		user, _ := client["email"].(string)
		if tag := userExitTags[user]; user != "" && tag != "" {
			gamingRules = append(gamingRules, map[string]any{
				"type": "field", "user": []string{user}, "network": "tcp,udp", "outboundTag": tag,
			})
		}
	}
	activeTag := resolveActiveExitTag(activeExitID, w)

	// Prepend the API routing rule when stats are enabled.
	if statsEnabled {
		apiRule := map[string]any{
			"type":        "field",
			"inboundTag":  []any{"api"},
			"outboundTag": "api",
		}
		routeRules = append([]any{apiRule}, routeRules...)
	}

	// Prepend a health-probe routing rule that forces dokodemo-door traffic onto the
	// bridge→exit tunnel, regardless of split routing.
	probeRule := map[string]any{
		"type":        "field",
		"inboundTag":  []any{HealthProbeInboundTag},
		"outboundTag": activeTag,
	}
	routeRules = append([]any{probeRule}, routeRules...)

	if p := spec.botTelegramProxy(); p != nil {
		botRule := map[string]any{
			"type":        "field",
			"inboundTag":  []any{BotTelegramProxyInboundTag},
			"outboundTag": activeTag,
		}
		routeRules = append([]any{botRule}, routeRules...)
	}

	// Credential restrictions also precede the synthetic probe; reserve its
	// address before inbound-specific forwarding (including the local bot SOCKS).
	routeRules = append(gamingRules, routeRules...)
	routeRules = append(pingRules, routeRules...)
	routeRules = append(serviceRules, routeRules...)
	routing := map[string]any{
		"domainStrategy": domainStrategy,
		"rules":          routeRules,
	}
	if spec.SplitRoutingEnabled() {
		routing["domainMatcher"] = w.DomainMatcherSplit
	}

	apiListenHost, apiListenPort, _ := splitHostPort(statsAPIListen(spec))
	inbounds := []any{}
	if spec.DevMode && !spec.PrimaryXHTTPIsPublished() {
		// DevMode is a loopback-only harness. Keep its plaintext TCP inbound so
		// local routing/failover tests can exercise bridge behavior without a
		// certificate or public ingress; production schemas require XHTTP/TLS.
		sniffing := map[string]any{
			"enabled":      true,
			"destOverride": w.SniffingDestOverride,
			"ipsExcluded":  []string{ExitPingIPv4},
		}
		if ip := net.ParseIP(spec.PublicHost); ip != nil && ip.String() != ExitPingIPv4 {
			sniffing["ipsExcluded"] = append(sniffing["ipsExcluded"].([]string), ip.String())
		}
		inbounds = append(inbounds, map[string]any{
			"tag":            w.InboundVLESSTag + "-dev",
			"listen":         "127.0.0.1",
			"port":           spec.VLESSPort,
			"protocol":       "vless",
			"settings":       map[string]any{"clients": xhttpClients, "decryption": w.VLESSEncryption},
			"streamSettings": map[string]any{"network": "tcp", "security": "none"},
			"sniffing":       sniffing,
		})
	}
	if spec.PublicXHTTPTLS != nil && !spec.DevMode {
		inbounds = append(
			inbounds,
			map[string]any{"tag": w.InboundVLESSTag + "-xhttp-tls", "listen": spec.ListenAddress, "port": spec.PublicXHTTPTLS.Port,
				"protocol": "vless", "settings": map[string]any{"clients": xhttpClients, "decryption": w.VLESSEncryption},
				"streamSettings": publicTLSStream(spec, true)},
		)
	}
	if p := spec.PrimaryXHTTP; p != nil {
		child := *spec
		child.PublicXHTTPTLS = &p.PublicXHTTPTLSSpec
		stream := publicTLSStream(&child, true)
		delete(stream, "tlsSettings")
		stream["security"] = "none"
		stream["sockopt"] = map[string]any{"trustedXForwardedFor": []string{"X-Ultra-Proxy"}}
		inbounds = append(
			inbounds,
			map[string]any{"tag": w.InboundVLESSTag + "-primary-xhttp", "listen": "127.0.0.1", "port": p.BackendPort,
				"protocol": "vless", "settings": map[string]any{"clients": xhttpClients, "decryption": w.VLESSEncryption}, "streamSettings": stream},
		)
	}
	if p := spec.PrimaryXHTTP; len(gamingClients) > 0 && p != nil && spec.PrimaryXHTTPIsPublished() {
		inbounds = append(inbounds, map[string]any{
			"tag": w.InboundVLESSTag + "-gaming-hysteria", "listen": spec.ListenAddress, "port": p.Port,
			"protocol": "hysteria", "settings": map[string]any{"version": 2, "users": gamingClients},
			"streamSettings": map[string]any{
				"network": "hysteria", "security": "tls",
				"tlsSettings": map[string]any{
					"alpn": []string{"h3"},
					"certificates": []any{map[string]any{
						"oneTimeLoading": true, "certificateFile": "/etc/ultra-relay/ingress-fullchain.pem",
						"keyFile": "/etc/ultra-relay/ingress-privkey.pem",
					}},
				},
				"hysteriaSettings": map[string]any{"version": 2, "masquerade": hysteriaMasquerade(bridgeLandingPort(spec))},
			},
		})
	}
	if spec.GatewayVLESSPort > 0 {
		inbounds = append(
			inbounds,
			map[string]any{"tag": w.InboundVLESSTag + "-gateway", "listen": "127.0.0.1", "port": spec.GatewayVLESSPort,
				"protocol": "vless", "settings": map[string]any{"clients": xhttpClients, "decryption": w.VLESSEncryption},
				"streamSettings": map[string]any{
					"network":  "tcp",
					"security": "none",
					"sockopt":  map[string]any{"acceptProxyProtocol": true},
				}},
		)
	}
	if statsEnabled {
		inbounds = append(inbounds, map[string]any{
			"tag":      "api",
			"listen":   apiListenHost,
			"port":     apiListenPort,
			"protocol": "dokodemo-door",
			"settings": map[string]any{"address": apiListenHost},
		})
	}

	// Internal dokodemo-door forwarding to a stable internet target through the
	// bridge→exit tunnel; used by /v1/health to verify exit's internet access.
	inbounds = append(inbounds, map[string]any{
		"tag":      HealthProbeInboundTag,
		"listen":   HealthProbeListenAddr,
		"port":     HealthProbePort,
		"protocol": "dokodemo-door",
		"settings": map[string]any{
			"address": HealthProbeTargetHost,
			"port":    HealthProbeTargetPort,
			"network": "tcp",
		},
	})

	if p := spec.botTelegramProxy(); p != nil {
		inbounds = append(inbounds, map[string]any{
			"tag":      BotTelegramProxyInboundTag,
			"listen":   botTelegramProxyListen(p),
			"port":     botTelegramProxyPort(p),
			"protocol": "socks",
			"settings": map[string]any{
				"auth": "noauth",
				"udp":  false,
			},
		})
	}

	outbounds := buildBridgeExitOutbounds(spec, exitNodes, w, buildOutStream)
	outbounds = append(outbounds, gamingOutbounds...)
	outbounds = append(outbounds, exitPingBlackhole())
	outbounds = append(outbounds,
		map[string]any{
			"tag":      w.OutboundDirectTag,
			"protocol": "freedom",
			"settings": freedomDNSSettings(spec),
		},
	)
	if statsEnabled {
		outbounds = append(outbounds, map[string]any{
			"tag":      "api",
			"protocol": "freedom",
			"settings": freedomDNSSettings(spec),
		})
	}
	// Keep the block outbound in every config. Health changes can route a user
	// to it temporarily; adding/removing it would change outbound topology and
	// force a full core restart, interrupting unrelated active streams.
	outbounds = append(outbounds, map[string]any{
		"tag":      w.OutboundBlockTag,
		"protocol": "blackhole",
		"settings": freedomDNSSettings(spec),
	})

	cfg := map[string]any{
		"log":       map[string]any{"loglevel": xrayLogLevel},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   routing,
	}
	if dns := buildDNSSection(spec); dns != nil {
		cfg["dns"] = dns
	}
	if statsEnabled {
		cfg["api"] = map[string]any{
			"tag":      "api",
			"services": []any{"StatsService"},
		}
		cfg["stats"] = map[string]any{}
		cfg["policy"] = map[string]any{
			"system": map[string]any{
				"statsInboundUplink":   true,
				"statsInboundDownlink": true,
			},
			"levels": map[string]any{
				"0": map[string]any{
					"statsUserUplink":   true,
					"statsUserDownlink": true,
					"statsUserOnline":   true,
				},
			},
		}
	}
	return json.MarshalIndent(cfg, "", "  ")
}
