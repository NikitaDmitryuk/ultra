package diagnostics

import (
	"archive/zip"
	"context"
	"runtime"
	"runtime/pprof"
	"sync"
	"time"
)

func recordSynchronization(ctx context.Context, kind string, writer *limitedWriter, deadline time.Time) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	bundle := zip.NewWriter(writer)
	profile := pprof.Lookup(kind)
	baseline, err := bundle.CreateHeader(&zip.FileHeader{Name: "before.pprof", Method: zip.Store})
	if err != nil {
		return err
	}
	if err := profile.WriteTo(baseline, 0); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	restore := sync.OnceFunc(enableSynchronization(kind))
	defer restore()
	if err := waitCapture(ctx, writer, deadline); err != nil {
		return err
	}
	restore() // Stop sampling before encoding the final runtime snapshot.
	final, err := bundle.CreateHeader(&zip.FileHeader{Name: "after.pprof", Method: zip.Store})
	if err != nil {
		return err
	}
	if err := profile.WriteTo(final, 0); err != nil {
		return err
	}
	return bundle.Close()
}

func enableSynchronization(kind string) func() {
	if kind == "mutex" {
		previous := runtime.SetMutexProfileFraction(10)
		return func() { runtime.SetMutexProfileFraction(previous) }
	}
	// This manager is the process's sole owner of the Go block profile rate.
	// Go has no getter, and the runtime starts with block profiling disabled.
	runtime.SetBlockProfileRate(int(time.Millisecond))
	return func() { runtime.SetBlockProfileRate(0) }
}
