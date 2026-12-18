package config

import (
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
			"vnext": []any{
				map[string]any{
					"address": address,
					"port":    port,
					"users": []any{
						map[string]any{
							"id":         tunnelUUID,
							"encryption": w.VLESSEncryption,
						},
					},
				},
			},
		},
		"streamSettings": outStream,
	}
}
