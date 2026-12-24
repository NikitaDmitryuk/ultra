package runtimestate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestSampleLegacyJSONRoundTripPreservesDigest(t *testing.T) {
	const legacy = `{"account_id":"11111111-1111-1111-1111-111111111111","exit_id":"exit","exit_tag":"to-exit-exit","period":"2026-10","uplink_bytes":100,"downlink_bytes":200,"charge_total_bytes":300}`
	const wantDigest = "5c5fb2c4606254c147cd74c51b7ef7e3f58839e0485bb67222359216a27cf25b"
	var sample Sample
	if err := json.Unmarshal([]byte(legacy), &sample); err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != legacy {
		t.Fatalf("round trip changed legacy JSON: %s", got)
	}
	digest := sha256.Sum256(got)
	if hex.EncodeToString(digest[:]) != wantDigest {
		t.Fatalf("digest %x, want %s", digest, wantDigest)
	}
}

func TestSampleAdmissionTimeIsNestedAndDeterministic(t *testing.T) {
	at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	batch := TrafficBatch{
		Version: TrafficBatchV2, NodeID: "node", BatchID: "batch", CollectedAt: at.Add(time.Hour),
		Samples: []Sample{{AccountID: "account", ExitID: "exit", Period: "2026-12", CollectedAt: at, UplinkBytes: 1}},
	}
	raw, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	var decoded TrafficBatch
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.Samples[0].CollectedAt.Equal(at) {
		t.Fatalf("admission time = %v, want %v", decoded.Samples[0].CollectedAt, at)
	}
	roundTrip, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if string(roundTrip) != string(raw) {
		t.Fatalf("nested round trip changed JSON:\n%s\n%s", raw, roundTrip)
	}
}

func TestTrafficBatchLegacyJSONRoundTripPreservesDigest(t *testing.T) {
	const legacy = `{"version":1,"node_id":"11111111-1111-1111-1111-111111111111","batch_id":"22222222-2222-2222-2222-222222222222","collected_at":"2026-10-12T12:00:00Z","samples":[{"account_id":"33333333-3333-3333-3333-333333333333","exit_id":"exit","exit_tag":"to-exit-exit","period":"2026-10","uplink_bytes":100,"downlink_bytes":200,"charge_total_bytes":300}]}`
	const wantDigest = "4d79a15c4a93adc8e15e4fc2f5347177dd399f81ed99f6eff38ca545d9ed8f76"
	var batch TrafficBatch
	if err := json.Unmarshal([]byte(legacy), &batch); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != legacy {
		t.Fatalf("batch round trip changed legacy JSON: %s", raw)
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != wantDigest {
		t.Fatalf("digest %x, want %s", digest, wantDigest)
	}
}

func TestTrafficBatchRoundTripPreservesNilAndEmptySamples(t *testing.T) {
	base := TrafficBatch{Version: 1, NodeID: "node", BatchID: "batch", CollectedAt: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)}
	for name, batch := range map[string]TrafficBatch{
		"nil":   base,
		"empty": func() TrafficBatch { b := base; b.Samples = []Sample{}; return b }(),
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(batch)
			if err != nil {
				t.Fatal(err)
			}
			var decoded TrafficBatch
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Fatal(err)
			}
			roundTrip, err := json.Marshal(decoded)
			if err != nil {
				t.Fatal(err)
			}
			if string(roundTrip) != string(raw) {
				t.Fatalf("round trip changed %s samples: %s -> %s", name, raw, roundTrip)
			}
		})
	}
}

func TestSampleAdmissionTimeOffsetRoundTripIsStable(t *testing.T) {
	sample := Sample{
		AccountID:   "account",
		ExitID:      "exit",
		Period:      "2026-12",
		CollectedAt: time.Date(2026, 12, 22, 13, 0, 0, 0, time.FixedZone("UTC+3", 3*60*60)),
	}
	raw, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Sample
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	roundTrip, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if string(roundTrip) != string(raw) {
		t.Fatalf("offset round trip changed JSON: %s -> %s", raw, roundTrip)
	}
}

func TestSampleExplicitZeroAdmissionTimeRemainsPresent(t *testing.T) {
	const raw = `{"account_id":"account","exit_id":"exit","exit_tag":"","period":"2026-12","uplink_bytes":1,"downlink_bytes":0,"charge_total_bytes":0,"collected_at":"0001-01-01T00:00:00Z"}`
	var sample Sample
	if err := json.Unmarshal([]byte(raw), &sample); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != raw {
		t.Fatalf("explicit zero field was dropped: %s", encoded)
	}
}

func TestSampleExplicitNullAdmissionTimeRemainsPresent(t *testing.T) {
	const raw = `{"account_id":"account","exit_id":"exit","exit_tag":"","period":"2026-12","uplink_bytes":1,"downlink_bytes":0,"charge_total_bytes":0,"collected_at":null}`
	var sample Sample
	if err := json.Unmarshal([]byte(raw), &sample); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != raw {
		t.Fatalf("explicit null field was dropped: %s", encoded)
	}
}

func TestJournalBatchVersionsFailClosed(t *testing.T) {
	at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name      string
		version   int
		field     string
		period    string
		up        int64
		wantValid bool
	}{
		{"legacy", 1, "", "2026-11", 1, true},
		{"legacy-time", 1, `,"collected_at":"2026-12-22T10:00:00Z"`, "2026-12", 1, false},
		{"legacy-null", 1, `,"collected_at":null`, "2026-12", 1, false},
		{"unknown", 3, "", "2026-12", 1, false},
		{"missing-version", 0, "", "2026-12", 1, false},
		{"admission", 2, `,"collected_at":"2026-12-22T10:00:00Z"`, "2026-12", 1, true},
		{"wrong-period", 2, `,"collected_at":"2026-12-22T10:00:00Z"`, "2026-11", 1, false},
		{"missing-time", 2, "", "2026-12", 1, false},
		{"explicit-zero", 2, `,"collected_at":"0001-01-01T00:00:00Z"`, "2026-12", 1, false},
		{"charge-only", 2, "", "2026-11", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.db")
			s, err := Open(path)
			if err != nil {
				t.Fatal(err)
			}
			b := TrafficBatch{Version: tc.version, NodeID: s.NodeID(), BatchID: "batch", CollectedAt: at,
				Samples: []Sample{{AccountID: "account", ExitID: "exit", Period: tc.period, UplinkBytes: tc.up, ChargeTotalBytes: 1}}}
			raw, err := json.Marshal(b)
			if err != nil {
				t.Fatal(err)
			}
			raw = []byte(strings.Replace(string(raw), `"charge_total_bytes":1}`, `"charge_total_bytes":1`+tc.field+`}`, 1))
			if err := s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(batchBucket).Put([]byte(b.BatchID), raw) }); err != nil {
				t.Fatal(err)
			}
			if pending, err := s.PendingBatches(0); (err == nil) != tc.wantValid || (!tc.wantValid && pending != nil) {
				t.Fatalf("unexpected queue read: %v %v", pending, err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			opened, err := Open(path)
			if opened != nil {
				defer func() { _ = opened.Close() }()
			}
			if (err == nil) != tc.wantValid {
				t.Fatalf("unexpected reopen: %v", err)
			}
		})
	}
}
