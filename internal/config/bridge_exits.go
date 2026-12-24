package config

import (
	"encoding/hex"
	"net"
	"sort"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/exits"
)

func resolveActiveExitTag(activeExitID string, w xrayProfileSettings) string {
	if activeExitID != "" {
		return exits.OutboundTag(activeExitID)
	}
	return w.OutboundExitTag
}

func buildBridgeExitOutbounds(
	spec *Spec,
	exitNodes []exits.Node,
	w xrayProfileSettings,
	buildStream func(address, pinnedPeerCertSHA256 string) map[string]any,
) []any {
	enabled := exits.FilterEnabled(exitNodes)
	if len(enabled) == 0 {
		return []any{
			bridgeExitVLESSOutbound(
				w.OutboundExitTag,
				spec.Exit.Address,
				spec.Exit.Port,
				spec.Exit.TunnelUUID,
				w,
				buildStream(spec.Exit.Address, spec.Exit.PinnedPeerCertSHA256),
			),
		}
	}
	var out []any
	for _, n := range enabled {
		out = append(
			out,
			bridgeExitVLESSOutbound(
				exits.OutboundTag(n.ID),
				n.Address,
				n.Port,
				n.TunnelUUID,
				w,
				buildStream(n.Address, n.PinnedPeerCertSHA256),
			),
		)
	}
	// Generated routes use per-node tags whenever an active ID is present. Keep
	// the legacy fallback alias stable across health selections so those changes
	// replace routing rules without replacing outbounds and established streams.
	legacyNode, _ := exits.SelectActive(enabled, nil)
	if legacyNode.ID != "" {
		out = append(
			out,
			bridgeExitVLESSOutbound(
				w.OutboundExitTag,
				legacyNode.Address,
				legacyNode.Port,
				legacyNode.TunnelUUID,
				w,
				buildStream(legacyNode.Address, legacyNode.PinnedPeerCertSHA256),
			),
		)
	}
	return out
}

func buildGamingExitOutbounds(spec *Spec, exitNodes []exits.Node, users []auth.User) ([]any, map[string]string) {
	needed := map[string]bool{}
	for _, u := range users {
		// Gaming credentials are fixed to their assigned location. Keep that
		// outbound present even while health temporarily blocks routing to it;
		// otherwise an eligibility transition changes Xray's outbound topology
		// and forces a full core restart that drops every user's streams.
		if u.RoutePurpose == auth.RouteGaming && u.FixedExit && u.PreferredExitID != nil && *u.PreferredExitID != "" {
			needed[*u.PreferredExitID] = true
		}
	}
	byID := map[string]exits.Node{}
	for _, n := range exits.FilterEnabled(exitNodes) {
		byID[n.ID] = n
	}
	out := make([]any, 0, len(needed))
	tags := make(map[string]string, len(needed))
	ids := make([]string, 0, len(needed))
	for id := range needed {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		n, ok := byID[id]
		if !ok || n.TunnelUUID == "" {
			continue
		}
		tag := exits.GamingOutboundTag(id)
		provision := spec.TunnelTLSProvision
		serverName := spec.SplitHTTPTLS.ServerName
		pin, pinErr := hex.DecodeString(normalizeCertSHA256(n.PinnedPeerCertSHA256))
		if net.ParseIP(n.Address) != nil && pinErr == nil && len(pin) == 32 {
			provision = TunnelTLSSelfSigned
			serverName = ""
		} else if serverName == "" {
			serverName = n.Address
		}
		tls := map[string]any{"serverName": serverName, "alpn": []string{"h3"}, "fingerprint": "chrome"}
		if provision == TunnelTLSSelfSigned {
			applySelfSignedTunnelTLSClient(tls, provision, n.PinnedPeerCertSHA256)
		}
		out = append(out, map[string]any{
			"tag": tag, "protocol": "hysteria",
			"settings": map[string]any{"version": 2, "address": n.Address, "port": n.Port},
			"streamSettings": map[string]any{
				"network": "hysteria", "security": "tls", "tlsSettings": tls,
				"hysteriaSettings": map[string]any{"version": 2, "auth": n.TunnelUUID},
			},
		})
		tags[id] = tag
	}
	return out, tags
}

func bridgeExitVLESSOutbound(
	tag, address string,
	port int,
	tunnelUUID string,
	w xrayProfileSettings,
	outStream map[string]any,
) map[string]any {
	return map[string]any{
		"tag":      tag,
		"protocol": "vless",
		"settings": map[string]any{
			"address":    address,
			"port":       port,
			"id":         tunnelUUID,
			"encryption": w.VLESSEncryption,
		},
		"streamSettings": outStream,
	}
}
