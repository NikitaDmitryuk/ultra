package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestMeasurementDetectsTruncation(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "65536")
		_, _ = w.Write([]byte(strings.Repeat("x", 16384)))
	}))
	defer server.Close()
	var total atomic.Int64
	s := measure(context.Background(), server.Client(), server.URL, &total)
	if s.Error == "" || s.Bytes != 16384 || total.Load() != 16384 {
		t.Fatal(s)
	}
	if percentile(nil, .95) != nil || percentile([]int64{5, 1, 4, 2, 3}, .5) != int64(3) {
		t.Fatal("bad percentiles")
	}
}

func TestSummaryEmitsThroughputPercentilesAsJSON(t *testing.T) {
	got := summarize("fixture", []sample{
		{Bytes: 125_000, TotalMS: 1000},
		{Bytes: 200_000, TotalMS: 1000},
		{Bytes: 500_000, TotalMS: 0}, // invalid duration is excluded
		{Error: "timeout"},
	})
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["throughput_p50_mbps"] != float64(1) || decoded["throughput_p95_mbps"] != float64(1.6) ||
		decoded["requests"] != float64(4) || decoded["error_fraction"] != float64(.25) {
		t.Fatalf("summary JSON %s", encoded)
	}
}
