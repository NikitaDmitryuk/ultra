package main

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCleanReinstallControlUnavailableBeforeHandlerInstall(t *testing.T) {
	h := &runtimeHTTP{token: sha256.Sum256([]byte("fixture-token"))}
	for _, tc := range []struct {
		name, authorization string
		want                int
	}{
		{"authenticated", "Bearer fixture-token", http.StatusServiceUnavailable},
		{"unauthenticated", "", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/v1/exits", nil)
			req.Header.Set("Authorization", tc.authorization)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d", w.Code, tc.want)
			}
		})
	}
}

func TestCleanReinstallNoMigrateStartup(t *testing.T) {
	t.Skip("candidate startup mode and existing-schema connection integration are not implemented (T026); current runtime calls db.Open")
}

func TestCleanReinstallReconnectSchemaAdmission(t *testing.T) {
	t.Skip("reconnect schema admission and usable-pool gate are not implemented (T026)")
}

func TestCleanReinstallDelayedProviderReenable(t *testing.T) {
	t.Skip("pending/unknown provider outcome and verified activation gate are not implemented in relay")
}

func TestCleanReinstallPreservesVPNAndDBData(t *testing.T) {
	t.Skip("candidate-mode integration is not implemented; preservation cannot be demonstrated by the control-handler fallback test")
}
