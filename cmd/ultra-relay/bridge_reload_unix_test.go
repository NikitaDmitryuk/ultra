//go:build unix

package main

import (
	"context"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestSplitRoutingReloadShutdownWaitsForActiveReload(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	signals := make(chan os.Signal, 2)
	started, release, stopped := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	startSplitRoutingReload(ctx, &wg, signals, func() {
		close(started)
		<-release
	}, func() { close(stopped) })
	signals <- syscall.SIGUSR1
	<-started
	cancel()
	signals <- syscall.SIGUSR1
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
		t.Fatal("shutdown passed an active reload")
	default:
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("reload did not stop")
	}
	select {
	case <-stopped:
	default:
		t.Fatal("signal registration not stopped before shutdown")
	}
}

func TestSplitRoutingReloadCanceledWhileWaitingForApply(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &bridgeRuntime{}
	r.applyMu.Lock()
	done := make(chan struct{})
	go func() { r.reloadSplitRouting(ctx); close(done) }()
	cancel()
	r.applyMu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("canceled reload did not return")
	}
}
