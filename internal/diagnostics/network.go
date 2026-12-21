package diagnostics

import (
	"context"
	"encoding/json"
	"io"
	"time"
)

type Interface struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

type networkCounters struct {
	RX uint64 `json:"rx_bytes"`
	TX uint64 `json:"tx_bytes"`
}

type networkSample struct {
	At time.Time `json:"sampled_at"`
	networkCounters
	RXDelta      *uint64 `json:"rx_delta_bytes,omitempty"`
	TXDelta      *uint64 `json:"tx_delta_bytes,omitempty"`
	CounterReset bool    `json:"counter_reset,omitempty"`
}

func counterDelta(now, previous uint64) *uint64 {
	if now < previous {
		return nil
	}
	delta := now - previous
	return &delta
}

type networkWindow struct {
	name    string
	initial networkSample
	read    func() (networkCounters, error)
}

func (n networkWindow) record(ctx context.Context, w io.Writer, deadline time.Time) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	data := struct {
		Scope         string          `json:"scope"`
		InterfaceName string          `json:"interface_name"`
		Samples       []networkSample `json:"samples"`
	}{
		Scope:         "aggregate_host_interface",
		InterfaceName: n.name,
		Samples:       []networkSample{n.initial},
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		case <-ticker.C:
		}
		now := time.Now()
		counts, err := n.read()
		if err != nil {
			return err
		}
		previous := data.Samples[len(data.Samples)-1]
		rx, tx := counterDelta(counts.RX, previous.RX), counterDelta(counts.TX, previous.TX)
		data.Samples = append(data.Samples, networkSample{
			At: now.UTC(), networkCounters: counts, RXDelta: rx, TXDelta: tx,
			CounterReset: rx == nil || tx == nil,
		})
		if !now.Before(deadline) {
			return json.NewEncoder(w).Encode(data)
		}
	}
}
