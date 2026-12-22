package adminapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/cloud"
)

func TestGamingChangeRequiresExplicitFields(t *testing.T) {
	s := &Server{Cloud: &cloud.Service{}}
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"missing both", `{"actor":1}`, http.StatusBadRequest},
		{"missing enabled", `{"actor":1,"expected_generation":0}`, http.StatusBadRequest},
		{"missing generation", `{"actor":1,"enabled":false}`, http.StatusBadRequest},
		{"null enabled", `{"actor":1,"enabled":null,"expected_generation":0}`, http.StatusBadRequest},
		{"null generation", `{"actor":1,"enabled":false,"expected_generation":null}`, http.StatusBadRequest},
		{"negative generation", `{"actor":1,"enabled":false,"expected_generation":-1}`, http.StatusBadRequest},
		{"wrong enabled type", `{"actor":1,"enabled":0,"expected_generation":0}`, http.StatusBadRequest},
		{"wrong generation type", `{"actor":1,"enabled":false,"expected_generation":"0"}`, http.StatusBadRequest},
		{"explicit zero false", `{"actor":1,"enabled":false,"expected_generation":0}`, http.StatusServiceUnavailable},
		{"explicit positive true", `{"actor":1,"enabled":true,"expected_generation":4}`, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodPost, "/v1/cloud/locations/test/gaming", strings.NewReader(tc.body))
			s.handleGamingLocationChange(w, r)
			if w.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", w.Code, tc.status, w.Body)
			}
		})
	}
}
