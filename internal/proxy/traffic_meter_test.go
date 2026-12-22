package proxy

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
)

type fakeMeasuredHandler struct {
	outbound.Handler
	tag string
	t   *testing.T
}

type delayedWriter struct {
	started, interrupted, release chan struct{}
	once                          sync.Once
}

func (w *delayedWriter) WriteMultiBuffer(b buf.MultiBuffer) error {
	close(w.started)
	<-w.interrupted
	<-w.release
	buf.ReleaseMulti(b)
	return context.Canceled
}
func (w *delayedWriter) Interrupt() { w.once.Do(func() { close(w.interrupted) }) }

type earlyReturnHandler struct {
	outbound.Handler
	done chan struct{}
}

func (h *earlyReturnHandler) Tag() string  { return "direct" }
func (h *earlyReturnHandler) Close() error { return nil }
func (h *earlyReturnHandler) Dispatch(ctx context.Context, link *transport.Link) {
	go func() {
		defer close(h.done)
		b := buf.New()
		_, _ = b.Write([]byte("reply"))
		_ = link.Writer.WriteMultiBuffer(buf.MultiBuffer{b})
	}()
	<-ctx.Done()
}

func TestCloseWaitsForDirectWriteAfterDispatchCancellation(t *testing.T) {
	store, err := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	now := time.Now()
	period := now.UTC().Format("2006-01")
	limits := []runtimestate.QuotaLimit{
		{AccountID: "owner", ExitID: "exit", Period: period, LimitBytes: 100, ExpiresAt: now.Add(time.Hour)},
		{ExitID: "exit", Period: period, LimitBytes: 100, ExpiresAt: now.Add(time.Hour)},
	}
	if err := store.SaveSnapshot(runtimestate.Snapshot{ConfirmedAt: now, Payload: []byte(`{}`)}, limits); err != nil {
		t.Fatal(err)
	}
	user := "2784871e-d8a9-4e1f-b831-3d86aa8653ee"
	meter := &routeMeter{}
	if err := meter.configure(store, []auth.User{{UUID: user, AccountID: "owner"}}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	handler := &earlyReturnHandler{done: make(chan struct{})}
	hctx, hcancel := context.WithCancel(context.Background())
	h := &measuredOutbound{Handler: handler, meter: meter, ctx: hctx, cancel: hcancel}
	w := &delayedWriter{started: make(chan struct{}), interrupted: make(chan struct{}), release: make(chan struct{})}
	dispatched := make(chan struct{})
	go func() {
		defer close(dispatched)
		h.Dispatch(session.ContextWithInbound(ctx, &session.Inbound{User: &protocol.MemoryUser{Email: user}}), &transport.Link{Reader: buf.NewReader(bytes.NewReader(nil)), Writer: w})
	}()
	<-w.started
	cancel()
	<-dispatched
	closed := make(chan error, 1)
	go func() { closed <- h.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("close returned before writer finished: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(w.release)
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	<-handler.done
	if got := meter.drain()["owner"]["direct"]; got != [2]int64{0, 5} {
		t.Fatalf("direct traffic = %v", got)
	}
	if got := meter.drain(); len(got) != 0 {
		t.Fatalf("duplicate traffic: %v", got)
	}
}

type partialErrorWriter struct{ delivered int }

func (w *partialErrorWriter) WriteMultiBuffer(b buf.MultiBuffer) error {
	w.delivered = 2
	buf.ReleaseMulti(b)
	return errors.New("partial write")
}

func TestLimitedWriterChargesAmbiguousPartialWrite(t *testing.T) {
	s, err := runtimestate.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	now := time.Now()
	period := now.UTC().Format("2006-01")
	limits := []runtimestate.QuotaLimit{
		{AccountID: "owner", ExitID: "exit", Period: period, LimitBytes: 100, ExpiresAt: now.Add(time.Hour)},
		{ExitID: "exit", Period: period, LimitBytes: 100, ExpiresAt: now.Add(time.Hour)},
	}
	if err := s.SaveSnapshot(runtimestate.Snapshot{ConfirmedAt: now, Payload: []byte(`{}`)}, limits); err != nil {
		t.Fatal(err)
	}
	var counter atomic.Int64
	dest := &partialErrorWriter{}
	w := limitedWriter{Writer: dest, counter: &counter, store: s, account: "owner", exit: "exit"}
	b := buf.New()
	_, _ = b.Write([]byte("hello"))
	if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err == nil {
		t.Fatal("expected error")
	}
	left, err := s.Remaining("owner", "exit")
	if err != nil || left != 95 || counter.Load() != 5 || dest.delivered != 2 {
		t.Fatalf("remaining=%d err=%v counter=%d delivered=%d", left, err, counter.Load(), dest.delivered)
	}
}

func (h fakeMeasuredHandler) Tag() string { return h.tag }
func (h fakeMeasuredHandler) Dispatch(_ context.Context, link *transport.Link) {
	if _, ok := link.Writer.(*dispatcher.SizeStatWriter); !ok {
		h.t.Fatal("Vision-compatible writer lost")
	}
	b, e := link.Reader.ReadMultiBuffer()
	if e != nil {
		h.t.Fatal(e)
	}
	buf.ReleaseMulti(b)
	value := buf.New()
	_, _ = value.Write([]byte("reply"))
	if e = link.Writer.WriteMultiBuffer(buf.MultiBuffer{value}); e != nil {
		h.t.Fatal(e)
	}
}
func TestMeterUsesActualOutboundAndKeepsUserCounter(t *testing.T) {
	meter := &routeMeter{}
	user := "2784871e-d8a9-4e1f-b831-3d86aa8653ee"
	ctx := session.ContextWithInbound(context.Background(), &session.Inbound{User: &protocol.MemoryUser{Email: user}})
	var original atomic.Int64
	for _, tag := range []string{"to-exit-a", "direct"} {
		var output bytes.Buffer
		h := measuredOutbound{Handler: fakeMeasuredHandler{tag: tag, t: t}, meter: meter}
		h.Dispatch(
			ctx,
			&transport.Link{
				Reader: buf.NewReader(bytes.NewBufferString("request")),
				Writer: &dispatcher.SizeStatWriter{Writer: buf.NewWriter(&output), Counter: atomicCounter{&original}},
			},
		)
		if output.String() != "reply" {
			t.Fatal("payload changed")
		}
	}
	values := meter.drain()
	for _, tag := range []string{"to-exit-a", "direct"} {
		if values[user][tag] != [2]int64{7, 5} {
			t.Fatal("wrong route attribution", values)
		}
	}
	if original.Load() != 10 || len(meter.drain()) != 0 {
		t.Fatal("counter lost or double drained")
	}
}
