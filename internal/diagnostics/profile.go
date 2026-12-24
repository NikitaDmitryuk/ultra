package diagnostics

import (
	"context"
	"runtime/pprof"
	"runtime/trace"
	"time"
)

func recordProfile(ctx context.Context, kind string, writer *limitedWriter, deadline time.Time) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	start, stop := pprof.StartCPUProfile, pprof.StopCPUProfile
	if kind == "trace" {
		start, stop = trace.Start, trace.Stop
	}
	if err := start(writer); err != nil {
		return err
	}
	defer stop()
	return waitCapture(ctx, writer, deadline)
}

func waitCapture(ctx context.Context, writer *limitedWriter, deadline time.Time) error {
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-writer.failed:
		return ErrUnavailable
	case <-timer.C:
		return nil
	}
}
