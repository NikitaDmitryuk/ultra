package diagnostics

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestGoToolAcceptsDiagnosticArtifacts(t *testing.T) {
	goCommand := "go"
	if runtime.GOOS == "windows" {
		goCommand += ".exe"
	}
	for _, test := range []struct {
		kind string
		tool []string
	}{
		{kind: "cpu", tool: []string{"tool", "pprof", "-top"}},
		{kind: "trace", tool: []string{"tool", "trace", "-d=parsed"}},
	} {
		t.Run(test.kind, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), test.kind)
			f, err := os.Create(file)
			if err != nil {
				t.Fatal(err)
			}
			writer := &limitedWriter{dst: f, limit: MaxArtifactBytes, failed: make(chan struct{})}
			deadline := time.Now().Add(350 * time.Millisecond)
			if test.kind == "cpu" {
				busy := make(chan struct{})
				go func() {
					defer close(busy)
					for time.Now().Before(deadline) {
						// Keep the runtime CPU sampler busy during the short test window.
					}
				}()
				defer func() { <-busy }()
			}
			recordErr := recordProfile(context.Background(), test.kind, writer, deadline)
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if recordErr != nil {
				t.Fatal(recordErr)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, goCommand, append(test.tool, file)...).CombinedOutput()
			if err != nil || len(out) == 0 {
				t.Fatalf("analyzer rejected artifact: %v\n%s", err, out)
			}
		})
	}
}

type rejectWrites struct{}

func (rejectWrites) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestSynchronizationRestoresMutexRate(t *testing.T) {
	restoreOriginal := runtime.SetMutexProfileFraction(47)
	t.Cleanup(func() { runtime.SetMutexProfileFraction(restoreOriginal) })

	var output bytes.Buffer
	writer := &limitedWriter{dst: &output, limit: MaxArtifactBytes, failed: make(chan struct{})}
	if err := recordSynchronization(t.Context(), "mutex", writer, time.Now()); err != nil {
		t.Fatal(err)
	}
	z, err := zip.NewReader(bytes.NewReader(output.Bytes()), int64(output.Len()))
	if err != nil || len(z.File) != 2 || z.File[0].Name != "before.pprof" || z.File[1].Name != "after.pprof" {
		t.Fatalf("unexpected bundle: %+v, %v", z, err)
	}
	if got := runtime.SetMutexProfileFraction(-1); got != 47 {
		t.Fatalf("completed capture left mutex fraction = %d", got)
	}

	ctx, cancel := context.WithCancel(t.Context())
	output.Reset()
	writer = &limitedWriter{dst: &output, limit: MaxArtifactBytes, failed: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- recordSynchronization(ctx, "mutex", writer, time.Now().Add(time.Second)) }()
	deadline := time.Now().Add(time.Second)
	for runtime.SetMutexProfileFraction(-1) != 10 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("capture did not cancel: %v", err)
	}
	if got := runtime.SetMutexProfileFraction(-1); got != 47 {
		t.Fatalf("cancelled capture left mutex fraction = %d", got)
	}

	writer = &limitedWriter{dst: rejectWrites{}, limit: MaxArtifactBytes, failed: make(chan struct{})}
	err = recordSynchronization(t.Context(), "mutex", writer, time.Now())
	if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("capture did not report write failure: %v", err)
	}
	if got := runtime.SetMutexProfileFraction(-1); got != 47 {
		t.Fatalf("failed capture left mutex fraction = %d", got)
	}
}
