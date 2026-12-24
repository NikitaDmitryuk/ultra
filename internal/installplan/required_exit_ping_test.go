package installplan

import (
	"strings"
	"testing"
)

func TestRequireExitPingDesiredPolicy(t *testing.T) {
	yes, no := true, false
	provider := "fixture-provider"
	for _, tc := range []struct {
		name     string
		features FeatureConfig
		want     string
	}{
		{"defaults", FeatureConfig{HappProviderID: &provider}, ""},
		{"enabled", FeatureConfig{ExitPing: &yes, HappExitPing: &yes, HappProviderID: &provider}, ""},
		{"old disabled dataplane", FeatureConfig{ExitPing: &no, HappProviderID: &provider}, "mandatory"},
		{"old disabled publication", FeatureConfig{HappExitPing: &no, HappProviderID: &provider}, "mandatory"},
		{"missing provider", FeatureConfig{}, "HAPP_PROVIDER_ID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &InstallPlan{Features: tc.features}
			err := RequireExitPing(p)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err != nil || p.Features.ExitPing == nil || !*p.Features.ExitPing || p.Features.HappExitPing == nil ||
				!*p.Features.HappExitPing {
				t.Fatalf("policy not enabled: %+v, %v", p.Features, err)
			}
		})
	}
}
