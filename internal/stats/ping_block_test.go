package stats

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"
	"github.com/google/uuid"
)

func TestPingBlockCheckpoint(t *testing.T) {
	for _, bucketed := range []bool{false, true} {
		t.Run(map[bool]string{false: "legacy", true: "bucketed"}[bucketed], func(t *testing.T) {
			state, err := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := state.Close(); err != nil {
					t.Error(err)
				}
			})
			account := uuid.NewString()
			var meter XrayInstance = &measuredStub{next: map[string]map[string][2]int64{account: {"exit-ping-block": {1, 2}}}}
			if bucketed {
				meter = &bucketMeasuredStub{
					values: map[string]map[string]map[time.Time][2]int64{
						account: {"exit-ping-block": {time.Now().UTC().Truncate(time.Hour): {1, 2}}},
					},
				}
			}
			if err := NewDurable(meter, nil, state, nil).Checkpoint(context.Background()); err != nil {
				t.Fatal(err)
			}
			batches, err := state.PendingBatches(0)
			if err != nil || len(batches) != 1 || len(batches[0].Samples) != 1 {
				t.Fatalf("batches: %+v %v", batches, err)
			}
			s := batches[0].Samples[0]
			if s.ExitID != "block" || s.ExitTag != "exit-ping-block" || s.ChargeTotalBytes != 0 {
				t.Fatalf("sample: %+v", s)
			}
		})
	}
	if got := exitIDFromOutboundTag("exit-ping-block-other"); got != "exit-ping-block-other" {
		t.Fatal(got)
	}
}
