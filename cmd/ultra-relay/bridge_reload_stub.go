//go:build !unix

package main

import (
	"context"
	"sync"
)

func registerSplitRoutingUSR1(_ context.Context, _ *sync.WaitGroup, _ func()) {
	// ultra-relay is intended for Linux servers; non-Unix builds omit SIGUSR1 reload.
}
