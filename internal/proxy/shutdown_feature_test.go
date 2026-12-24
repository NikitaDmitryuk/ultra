package proxy

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/core"
)

type blockingShutdownFeature struct{ entered, release chan struct{} }

func (*blockingShutdownFeature) Type() interface{} { return (*blockingShutdownFeature)(nil) }
func (*blockingShutdownFeature) Start() error      { return nil }
func (f *blockingShutdownFeature) Close() error {
	close(f.entered)
	<-f.release
	return nil
}

func TestRunnerCloseWaitsForXrayFeature(t *testing.T) {
	inst, err := core.New(&core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	f := &blockingShutdownFeature{make(chan struct{}), make(chan struct{})}
	defer func() {
		select {
		case <-f.release:
		default:
			close(f.release)
		}
	}()
	if err := inst.AddFeature(f); err != nil {
		t.Fatal(err)
	}
	r := &Runner{inst: inst}
	done := make(chan error, 1)
	go func() { done <- r.Close() }()
	select {
	case <-f.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("feature close did not start")
	}
	select {
	case err := <-done:
		t.Fatalf("runner returned before feature close: %v", err)
	default:
	}
	close(f.release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runner did not finish")
	}
	if r.Instance() != nil {
		t.Fatal("closed instance retained")
	}
}
