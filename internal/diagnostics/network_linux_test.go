package diagnostics

import (
	"bytes"
	"encoding/json"
	"net"
	"testing"
	"time"
)

func TestLoopbackNetworkProfileCapturesAggregateTraffic(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	listener, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	conn, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	window, err := startNetwork("lo")
	if err != nil {
		t.Fatal(err)
	}
	const payload = "regression-check datagram payload"
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err := listener.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var packet [256]byte
	if _, _, err := listener.ReadFromUDP(packet[:]); err != nil {
		t.Fatal(err)
	}

	var output bytes.Buffer
	if err := window.record(t.Context(), &output, time.Now().Add(15*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Scope   string          `json:"scope"`
		Samples []networkSample `json:"samples"`
	}
	if err := json.Unmarshal(output.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Scope != "aggregate_host_interface" || len(report.Samples) != 2 ||
		bytes.Contains(output.Bytes(), []byte(payload)) {
		t.Fatalf("unexpected report: %s", output.Bytes())
	}
	final := report.Samples[1]
	if final.RXDelta == nil || *final.RXDelta < uint64(len(payload)) ||
		final.TXDelta == nil || *final.TXDelta < uint64(len(payload)) ||
		!final.At.After(report.Samples[0].At) {
		t.Fatalf("expected positive sampled deltas: %s", output.Bytes())
	}
}

func TestNetworkProfileReportsCounterReset(t *testing.T) {
	window := networkWindow{
		name:    "lo",
		initial: networkSample{At: time.Now().UTC(), networkCounters: networkCounters{RX: 8, TX: 10}},
		read:    func() (networkCounters, error) { return networkCounters{RX: 3, TX: 14}, nil },
	}
	var output bytes.Buffer
	if err := window.record(t.Context(), &output, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(output.Bytes(), []byte(`"counter_reset":true`)) ||
		bytes.Contains(output.Bytes(), []byte(`"rx_delta_bytes"`)) ||
		!bytes.Contains(output.Bytes(), []byte(`"tx_delta_bytes":4`)) {
		t.Fatalf("unexpected reset encoding: %s", output.Bytes())
	}
}
