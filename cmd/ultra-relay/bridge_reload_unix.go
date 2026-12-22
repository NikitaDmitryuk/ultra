//go:build unix

package main

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"
)

func registerSplitRoutingUSR1(ctx context.Context, wg *sync.WaitGroup, reload func()) {
	if ctx.Err() != nil {
		return
	}
	sigReload := make(chan os.Signal, 1)
	signal.Notify(sigReload, syscall.SIGUSR1)
	startSplitRoutingReload(ctx, wg, sigReload, reload, func() { signal.Stop(sigReload) })
}

func startSplitRoutingReload(ctx context.Context, wg *sync.WaitGroup, signals <-chan os.Signal, reload, stop func()) {
	wg.Go(func() {
		defer stop()
		watchSplitRoutingReload(ctx, signals, reload)
	})
}

func watchSplitRoutingReload(ctx context.Context, signals <-chan os.Signal, reload func()) {
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-signals:
			if !ok {
				return
			}
			if ctx.Err() != nil {
				return
			}
			reload()
		}
	}
}
