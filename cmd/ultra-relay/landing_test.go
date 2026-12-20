package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLandingFallbackNormalizesMethodsAndPaths(t *testing.T) {
	server := httptest.NewServer(landingHandler())
	defer server.Close()
	var baseline []byte
	for i, test := range []struct{ method, path string }{
		{http.MethodGet, "/"},
		{http.MethodPost, "/auth"},
		{http.MethodGet, "/unknown/path?probe=1"},
		{http.MethodHead, "/"},
	} {
		request, err := http.NewRequest(test.method, server.URL+test.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusOK || response.Header.Get("Content-Type") != "text/html; charset=utf-8" ||
			response.Header.Get("Server") != "nginx" {
			t.Fatalf("fallback response %s %s: status=%d headers=%v", test.method, test.path, response.StatusCode, response.Header)
		}
		if test.method == http.MethodHead {
			continue
		}
		if i == 0 {
			baseline = body
		} else if string(body) != string(baseline) {
			t.Fatalf("fallback body differs for %s %s", test.method, test.path)
		}
	}
}
