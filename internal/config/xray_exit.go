package config

import (
	"encoding/json"
	"fmt"
	"strings"
)

// warpProxyPort returns the WARP SOCKS5 listen port (default 40000).
func warpProxyPort(spec *Spec) int {
	if spec.AntiCensor != nil && spec.AntiCensor.WARPProxyPort > 0 {
		return spec.AntiCensor.WARPProxyPort
	}
	return 40000
}

// BuildExitXRayJSON returns xray JSON for the exit node (splithttp inbound -> freedom / WARP).
// xrayLogLevel is Xray log.loglevel; empty means warning.
func BuildExitXRayJSON(spec *Spec, xrayLogLevel string) ([]byte, error) {
	return BuildExitXRayJSONWithPingPort(spec, xrayLogLevel, 0)
}

// BuildExitXRayJSONWithPingPort binds the synthetic route to a runtime-only
// loopback responder. Zero keeps the route blocked, including with WARP enabled.
func BuildExitXRayJSONWithPingPort(spec *Spec, xrayLogLevel string, pingPort int) ([]byte, error) {
	if spec == nil {
		return nil, fmt.Errorf("config: retired public ingress configuration")
	}
	if pingPort < 0 || pingPort > 65535 {
		return nil, fmt.Errorf("config: invalid exit ping responder port")
	}
	if spec.Role != RoleExit {
		return nil, fmt.Errorf("config: expected exit role")
	}
	w := fixedXrayProfile()
	if xrayLogLevel == "" {
		xrayLogLevel = "warning"
	}
	inStream := splithttpInboundStream(spec, w)
	listen, inboundPort := "127.0.0.1", spec.VLESSPort+1
	if spec.DevMode {
		// DevMode is the local integration harness and has no Nginx front door.
		listen, inboundPort = spec.ListenAddress, spec.VLESSPort
	} else {
		delete(inStream, "tlsSettings")
		inStream["security"] = "none"
		inStream["sockopt"] = map[string]any{"trustedXForwardedFor": []string{"X-Ultra-Proxy"}}
	}

	warpEnabled := spec.AntiCensor != nil && spec.AntiCensor.WARPProxy

	// Build outbounds and routing rules.
	// WARP proxy mode is TCP-only; UDP must bypass it via a plain freedom outbound.
	var outbounds []any
	var routingRules []any
	if warpEnabled {
		outbounds = []any{
			// TCP traffic → WARP SOCKS5 so destination servers see a Cloudflare IP.
			map[string]any{
				"tag":      w.OutboundDirectTag,
				"protocol": "socks",
				"settings": map[string]any{
					"address": "127.0.0.1",
					"port":    warpProxyPort(spec),
				},
			},
			// UDP traffic (DNS, QUIC) → plain freedom; WARP SOCKS5 doesn't support UDP relay.
			map[string]any{
				"tag":      "direct-udp",
				"protocol": "freedom",
				"settings": freedomDNSSettings(spec),
			},
		}
		routingRules = []any{
			map[string]any{"type": "field", "network": "udp", "outboundTag": "direct-udp"},
			map[string]any{"type": "field", "network": "tcp", "outboundTag": w.OutboundDirectTag},
		}
		domains := make([]string, 0, len(spec.AntiCensor.WARPDirectDomains))
		for _, domain := range spec.AntiCensor.WARPDirectDomains {
			if domain = strings.TrimSpace(domain); domain != "" {
				domains = append(domains, "full:"+domain)
			}
		}
		if len(domains) > 0 {
			outbounds = append(outbounds, map[string]any{"tag": "warp-bypass", "protocol": "freedom", "settings": freedomDNSSettings(spec)})
			routingRules = append([]any{map[string]any{"type": "field", "domain": domains, "outboundTag": "warp-bypass"}}, routingRules...)
		}
	} else {
		outbounds = []any{
			map[string]any{
				"tag":      w.OutboundDirectTag,
				"protocol": "freedom",
				"settings": freedomDNSSettings(spec),
			},
		}
		routingRules = []any{
			map[string]any{"type": "field", "network": "tcp,udp", "outboundTag": w.OutboundDirectTag},
		}
	}

	pingRules := []any{}
	if spec.ExitPing && pingPort > 0 {
		rule := exitPingRule(exitPingOutboundTag)
		inboundTags := []string{w.ExitInboundTunnelTag}
		if spec.GamingEnabled {
			inboundTags = append(inboundTags, w.ExitInboundTunnelTag+"-gaming")
		}
		rule["inboundTag"] = inboundTags
		pingRules = append(pingRules, rule)
		outbounds = append(outbounds, map[string]any{
			"tag": exitPingOutboundTag, "protocol": "freedom",
			"settings": map[string]any{
				"redirect": fmt.Sprintf("127.0.0.1:%d", pingPort),
				"finalRules": []any{
					map[string]any{
						"action":  "allow",
						"network": "tcp",
						"ip":      []string{ExitPingIPv4 + "/32"},
						"port":    fmt.Sprint(ExitPingPort),
					},
					map[string]any{"action": "allow", "network": "tcp", "ip": []string{"127.0.0.1/32"}, "port": fmt.Sprint(pingPort)},
					map[string]any{"action": "block"},
				},
			},
		})
	}
	pingRules = append(pingRules, exitPingBlockRule())
	routingRules = append(pingRules, routingRules...)
	outbounds = append(outbounds, exitPingBlackhole())
	cfg := map[string]any{
		"log": map[string]any{"loglevel": xrayLogLevel},
		"inbounds": []any{
			map[string]any{
				"tag":      w.ExitInboundTunnelTag,
				"listen":   listen,
				"port":     inboundPort,
				"protocol": "vless",
				"settings": map[string]any{
					"clients": []any{
						map[string]any{
							"id":    spec.Exit.TunnelUUID,
							"email": w.ExitTunnelUserLabel,
						},
					},
					"decryption": w.VLESSEncryption,
				},
				"streamSettings": inStream,
				"sniffing": map[string]any{
					"enabled":      true,
					"destOverride": w.SniffingDestOverride,
					"ipsExcluded":  []string{ExitPingIPv4},
				},
			},
		},
		"outbounds": outbounds,
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules":          routingRules,
		},
	}
	if spec.GamingEnabled {
		gamingStream := map[string]any{
			"network": "hysteria", "security": "tls",
			"tlsSettings": map[string]any{
				"alpn": []string{"h3"},
				"certificates": []any{
					map[string]any{
						"oneTimeLoading":  true,
						"certificateFile": spec.ExitCertPaths.CertFile,
						"keyFile":         spec.ExitCertPaths.KeyFile,
					},
				},
			},
			"hysteriaSettings": map[string]any{"version": 2, "masquerade": hysteriaMasquerade(exitLandingPort(spec))},
		}
		cfg["inbounds"] = append(cfg["inbounds"].([]any), map[string]any{
			"tag": w.ExitInboundTunnelTag + "-gaming", "listen": spec.ListenAddress, "port": spec.VLESSPort,
			"protocol": "hysteria",
			"settings": map[string]any{
				"version": 2,
				"users":   []any{map[string]any{"auth": spec.Exit.TunnelUUID, "email": w.ExitTunnelUserLabel}},
			},
			"streamSettings": gamingStream,
		})
	}

	if dns := buildDNSSection(spec); dns != nil {
		cfg["dns"] = dns
	}

	return json.MarshalIndent(cfg, "", "  ")
}
