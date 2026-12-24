package config

import (
	"fmt"
	"strings"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
)

// SubscriptionBridge contains only public XHTTP/TLS connection parameters.
// This static publication list is also usable for client acceptance before clustering.
type SubscriptionBridge struct {
	ID         string `json:"id"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ServerName string `json:"server_name"`
	Path       string `json:"path,omitempty"`
}

func validateSubscriptionBridges(bridges []SubscriptionBridge) error {
	ids := map[string]bool{}
	for _, b := range bridges {
		if b.ID == "" || strings.ContainsAny(b.ID, "/ \t\r\n") || ids[b.ID] || b.Host == "" || strings.ContainsAny(b.Host, "/@?# \t\r\n") ||
			b.Port < 1 ||
			b.Port > 65535 ||
			b.ServerName == "" ||
			strings.ContainsAny(b.ServerName, "/@?# \t\r\n") {
			return fmt.Errorf("invalid or duplicate subscription bridge %q", b.ID)
		}
		if b.Path == "" || !strings.HasPrefix(b.Path, "/") || strings.ContainsAny(b.Path, "?# \t\r\n") {
			return fmt.Errorf("invalid TLS subscription endpoint %q", b.ID)
		}
		ids[b.ID] = true
	}
	return nil
}

// BuildHappProfile builds a complete Xray profile whose credentials select the
// same server-side route on every bridge. No direct client outbound is installed.
func BuildHappProfile(spec *Spec, user auth.User, name string) (map[string]any, error) {
	if err := spec.ValidateExitPing(); err != nil {
		return nil, err
	}
	if err := validateSubscriptionBridges(spec.SubscriptionBridges); err != nil {
		return nil, err
	}
	outbounds := []any{map[string]any{"tag": "block", "protocol": "blackhole"}}
	add := func(s *Spec, tag string) error {
		export, err := BuildSubscriptionExport(s, user, "")
		if err != nil {
			return err
		}
		export.XRayOutboundJSON["tag"] = tag
		outbounds = append(outbounds, export.XRayOutboundJSON)
		return nil
	}
	if len(spec.SubscriptionBridges) == 0 {
		if err := add(spec, "bridge-primary"); err != nil {
			return nil, err
		}
	}
	for _, b := range spec.SubscriptionBridges {
		child := *spec
		child.PrimaryXHTTP = nil
		child.PublicXHTTPTLS = nil
		child.PublicEntries = nil
		child.SubscriptionBridges = nil
		child.PublicHost, child.VLESSPort = b.Host, b.Port
		child.AntiCensor = nil
		child.SplithttpPath = b.Path
		child.PrimaryXHTTP = &PrimaryXHTTPIngress{
			Host:               b.Host,
			Published:          BoolPtr(true),
			PublicXHTTPTLSSpec: PublicXHTTPTLSSpec{Port: b.Port, ServerName: b.ServerName, Path: b.Path},
		}
		if err := add(&child, "bridge-"+b.ID); err != nil {
			return nil, err
		}
	}
	profile := map[string]any{
		"remarks": name,
		"log":     map[string]any{"loglevel": "warning"},
		"inbounds": []any{
			map[string]any{
				"listen":   "127.0.0.1",
				"port":     10808,
				"protocol": "socks",
				"settings": map[string]any{"udp": true},
				"tag":      "socks",
			},
		},
		"outbounds": outbounds,
	}
	if len(outbounds) == 2 {
		// A sole bridge needs no health-based choice. Route the first request
		// through it even before an observatory could report a result.
		profile["outbounds"] = outbounds[1:]
		return profile, nil
	}

	probeURL := "https://www.google.com/generate_204"
	if spec.HappExitPing {
		probeURL = ExitPingURL
	}
	profile["burstObservatory"] = map[string]any{
		"subjectSelector": []string{"bridge-"},
		"pingConfig": map[string]any{
			"destination": probeURL,
			"interval":    "10s",
			"sampling":    1,
			"timeout":     "5s",
			"httpMethod":  "GET",
		},
	}
	profile["routing"] = map[string]any{
		"domainStrategy": "AsIs",
		"balancers": []any{
			map[string]any{
				"tag":         "bridges",
				"selector":    []string{"bridge-"},
				"fallbackTag": "block",
				"strategy":    map[string]any{"type": "leastPing"},
			},
		},
		"rules": []any{map[string]any{"type": "field", "network": "tcp,udp", "balancerTag": "bridges"}},
	}
	return profile, nil
}

// BuildHappFaultProfiles is a restricted acceptance export. Unreachable .invalid
// hosts affect only these client profiles, never production listeners or routes.
func BuildHappFaultProfiles(spec *Spec, user auth.User) ([]map[string]any, error) {
	if len(spec.SubscriptionBridges) != 2 {
		return nil, fmt.Errorf("fault preview requires two endpoints")
	}
	primary, reserve := 0, 1
	profiles := make([]map[string]any, 0, 4)
	for _, test := range []struct {
		name                     string
		primaryDown, reserveDown bool
	}{
		{"Тест · оба входа", false, false},
		{"Тест · основной недоступен", true, false},
		{"Тест · резерв недоступен", false, true},
		{"Тест · оба недоступны", true, true},
	} {
		copySpec := *spec
		copySpec.SubscriptionBridges = append([]SubscriptionBridge(nil), spec.SubscriptionBridges...)
		if test.primaryDown {
			copySpec.SubscriptionBridges[primary].Host = "primary-unavailable.invalid"
		}
		if test.reserveDown {
			copySpec.SubscriptionBridges[reserve].Host = "reserve-unavailable.invalid"
		}
		profile, err := BuildHappProfile(&copySpec, user, test.name)
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, profile)
	}
	return profiles, nil
}
