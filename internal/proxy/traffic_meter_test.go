package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"

	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
)

func TestAccountingRejectsUntaggedOutboundWithoutDisturbingRunningCore(t *testing.T) {
	const untagged = `{"outbounds":[{"protocol":"freedom"}]}`
	const tagged = `{"outbounds":[{"tag":"direct","protocol":"freedom"}]}`
	var r Runner
	if err := r.StartJSON([]byte(untagged)); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	if err := r.ConfigureAccounting(nil, nil); err == nil {
		t.Fatal("enabled accounting with an untagged active outbound")
	}
	if err := r.Reload([]byte(tagged)); err != nil {
		t.Fatal(err)
	}
	if err := r.ConfigureAccounting(nil, nil); err != nil {
		t.Fatal(err)
	}
	previous := r.inst
	if err := r.ValidateJSON([]byte(untagged)); err == nil {
		t.Fatal("validated untagged accounting candidate")
	}
	if err := r.Reload([]byte(untagged)); err == nil {
		t.Fatal("accepted untagged accounting candidate")
	}
	if r.inst != previous {
		t.Fatal("rejected candidate replaced active core")
	}
}

func TestAttachRouteMeterRequiresManager(t *testing.T) {
	if err := attachRouteMeter(&core.Instance{}, &routeMeter{}); err == nil {
		t.Fatal("accepted missing outbound manager")
	}
}

type failingOutboundManager struct {
	outbound.Manager
	removeErr, addErr error
}

func (m *failingOutboundManager) RemoveHandler(ctx context.Context, tag string) error {
	if m.removeErr != nil {
		return m.removeErr
	}
	return m.Manager.RemoveHandler(ctx, tag)
}

func (m *failingOutboundManager) AddHandler(ctx context.Context, h outbound.Handler) error {
	if m.addErr != nil {
		return m.addErr
	}
	return m.Manager.AddHandler(ctx, h)
}

func TestAttachRouteMeterPropagatesManagerErrors(t *testing.T) {
	for _, operation := range []string{"remove", "add"} {
		t.Run(operation, func(t *testing.T) {
			cfg, err := loadCoreConfig(
				[]byte(`{"outbounds":[{"tag":"first","protocol":"blackhole"},{"tag":"second","protocol":"blackhole"}]}`),
			)
			if err != nil {
				t.Fatal(err)
			}
			original, err := core.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = original.Close() }()
			manager := &failingOutboundManager{Manager: original.GetFeature(outbound.ManagerType()).(outbound.Manager)}
			want := errors.New(operation + " failed")
			if operation == "remove" {
				manager.removeErr = want
			} else {
				manager.addErr = want
			}
			inst := &core.Instance{}
			if err := inst.AddFeature(manager); err != nil {
				t.Fatal(err)
			}
			if err := attachRouteMeter(inst, &routeMeter{configured: true}); !errors.Is(err, want) {
				t.Fatalf("error = %v, want %v", err, want)
			}
		})
	}
}

func TestAttachRouteMeterPreservesDefaultForUnmatchedRoute(t *testing.T) {
	const config = `{"outbounds":[{"tag":"first","protocol":"blackhole"},{"tag":"second","protocol":"blackhole"},{"tag":"third","protocol":"blackhole"}],"routing":{"rules":[{"type":"field","network":"udp","outboundTag":"second"}]}}`
	for i := 0; i < 50; i++ {
		cfg, err := loadCoreConfig([]byte(config))
		if err != nil {
			t.Fatal(err)
		}
		inst, err := core.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		meter := &routeMeter{configured: true}
		if err := attachRouteMeter(inst, meter); err != nil {
			t.Fatal(err)
		}
		manager := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
		if h, ok := manager.GetDefaultHandler().(*measuredOutbound); !ok || h.Tag() != "first" {
			t.Fatalf("default outbound = %v", manager.GetDefaultHandler())
		}
		for _, tag := range []string{"first", "second", "third"} {
			if _, ok := manager.GetHandler(tag).(*measuredOutbound); !ok {
				t.Fatalf("outbound %s not wrapped", tag)
			}
		}
		ob := &session.Outbound{}
		ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{ob})
		d := inst.GetFeature(routing.DispatcherType()).(routing.Dispatcher)
		err = d.DispatchLink(
			ctx,
			xnet.TCPDestination(xnet.DomainAddress("example.com"), 443),
			&transport.Link{Reader: buf.NewReader(bytes.NewReader(nil)), Writer: buf.NewWriter(&bytes.Buffer{})},
		)
		if err != nil {
			t.Fatal(err)
		}
		if ob.Tag != "first" {
			t.Fatalf("unmatched route selected %q", ob.Tag)
		}
		if err := inst.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSealedGateRejectsLateWriteAndCounter(t *testing.T) {
	meter := &routeMeter{}
	count := meter.acquire("owner", "direct")
	h := &measuredOutbound{meter: meter}
	gate := &operationGate{h: h, meter: meter, count: count}
	var output bytes.Buffer
	var original atomic.Int64
	counter := dualCounter{Counter: atomicCounter{&original}, extra: &count.down, meter: meter, count: count}
	writer := &dispatcher.SizeStatWriter{
		Writer:  &guardedWriter{Writer: buf.NewWriter(&output), gate: gate, counter: counter},
		Counter: passiveCounter{Counter: counter},
	}
	gate.seal()
	b := buf.New()
	_, _ = b.Write([]byte("late"))
	if err := writer.WriteMultiBuffer(buf.MultiBuffer{b}); !errors.Is(err, context.Canceled) {
		t.Fatalf("late write error = %v", err)
	}
	if output.Len() != 0 || original.Load() != 0 || len(meter.drain()) != 0 {
		t.Fatal("late write or counter escaped sealed gate")
	}
}

func TestStoppedAdmissionRejectsUnrestrictedWriteBeforeSeal(t *testing.T) {
	for _, originalStats := range []bool{false, true} {
		t.Run(fmt.Sprint(originalStats), func(t *testing.T) {
			meter := &routeMeter{}
			count := meter.acquire("owner", "direct")
			h := &measuredOutbound{meter: meter}
			gate := &operationGate{h: h, meter: meter, count: count}
			var output bytes.Buffer
			var original atomic.Int64
			var counter stats.Counter = guardedCounter{counter: atomicCounter{&count.down}, meter: meter, count: count}
			if originalStats {
				counter = dualCounter{Counter: atomicCounter{&original}, extra: &count.down, meter: meter, count: count}
			}
			writer := &dispatcher.SizeStatWriter{
				Writer:  &guardedWriter{Writer: buf.NewWriter(&output), gate: gate, counter: counter},
				Counter: passiveCounter{Counter: counter},
			}
			h.stopAdmission()
			b := buf.New()
			_, _ = b.Write([]byte("late"))
			if err := writer.WriteMultiBuffer(buf.MultiBuffer{b}); !errors.Is(err, context.Canceled) {
				t.Fatalf("write error = %v", err)
			}
			if output.Len() != 0 || original.Load() != 0 || count.down.Load() != 0 || len(meter.drain()) != 0 {
				t.Fatal("rejected write was delivered or counted")
			}
		})
	}
}

func TestUnrestrictedWriterChargesAmbiguousError(t *testing.T) {
	meter := &routeMeter{}
	count := meter.acquire("owner", "direct")
	h := &measuredOutbound{meter: meter}
	gate := &operationGate{h: h, meter: meter, count: count}
	var original atomic.Int64
	counter := dualCounter{Counter: atomicCounter{&original}, extra: &count.down, meter: meter, count: count}
	dest := &partialErrorWriter{}
	w := &dispatcher.SizeStatWriter{
		Writer:  &guardedWriter{Writer: dest, gate: gate, counter: counter},
		Counter: passiveCounter{Counter: counter},
	}
	b := buf.New()
	_, _ = b.Write([]byte("hello"))
	if err := w.WriteMultiBuffer(buf.MultiBuffer{b}); err == nil {
		t.Fatal("expected error")
	}
	if got := meter.drain()["owner"]["direct"]; got != [2]int64{0, 5} || original.Load() != 5 || dest.delivered != 2 {
		t.Fatalf("traffic=%v original=%d delivered=%d", got, original.Load(), dest.delivered)
	}
}

func TestUnrestrictedAdmittedWriteRemainsActiveDuringStop(t *testing.T) {
	meter := &routeMeter{}
	count := meter.acquire("owner", "direct")
	h := &measuredOutbound{meter: meter}
	gate := &operationGate{h: h, meter: meter, count: count}
	dest := &delayedWriter{started: make(chan struct{}), interrupted: make(chan struct{}), release: make(chan struct{})}
	counter := guardedCounter{counter: atomicCounter{&count.down}, meter: meter, count: count}
	w := &dispatcher.SizeStatWriter{
		Writer:  &guardedWriter{Writer: dest, gate: gate, counter: counter},
		Counter: passiveCounter{Counter: counter},
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := buf.New()
		_, _ = b.Write([]byte("hello"))
		_ = w.WriteMultiBuffer(buf.MultiBuffer{b})
	}()
	<-dest.started
	h.stopAdmission()
	gate.seal()
	waited := make(chan struct{})
	go func() { h.active.Wait(); close(waited) }()
	select {
	case <-waited:
		t.Fatal("admitted write not tracked")
	default:
	}
	dest.Interrupt()
	close(dest.release)
	<-done
	<-waited
	if got := meter.drain()["owner"]["direct"]; got != [2]int64{0, 5} {
		t.Fatalf("traffic = %v", got)
	}
}

type fakeMeasuredHandler struct {
	outbound.Handler
	tag string
	t   *testing.T
}

type blockingCloseHandler struct {
	outbound.Handler
	started chan struct{}
	release chan struct{}
	err     error
	calls   atomic.Int32
}

func (h *blockingCloseHandler) Close() error {
	h.calls.Add(1)
	close(h.started)
	<-h.release
	return h.err
}

func TestDrainOutboundsWaitsForRealCompletion(t *testing.T) {
	want := errors.New("close failure")
	var handlers []*measuredOutbound
	var underlying []*blockingCloseHandler
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		base := &blockingCloseHandler{started: make(chan struct{}), release: make(chan struct{})}
		if i == 0 {
			base.err = want
		}
		underlying = append(underlying, base)
		handlers = append(handlers, &measuredOutbound{Handler: base, ctx: ctx, cancel: cancel})
	}
	done := make(chan error, 1)
	go func() { done <- drainOutbounds(handlers) }()
	for i, h := range underlying {
		select {
		case <-h.started:
		case <-time.After(time.Second):
			t.Fatal("close did not start concurrently")
		}
		select {
		case <-handlers[i].ctx.Done():
		default:
			t.Fatal("admission was not cancelled")
		}
	}
	select {
	case err := <-done:
		t.Fatalf("returned while handlers still running: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	for _, h := range underlying {
		close(h.release)
	}
	err := <-done
	if !errors.Is(err, want) {
		t.Fatalf("missing close error: %v", err)
	}
	for i, h := range handlers {
		if err := h.Close(); !errors.Is(err, underlying[i].err) {
			t.Fatalf("repeat close: %v", err)
		}
		if underlying[i].calls.Load() != 1 {
			t.Fatal("underlying close repeated")
		}
	}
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
		h.Dispatch(
			session.ContextWithInbound(ctx, &session.Inbound{User: &protocol.MemoryUser{Email: user}}),
			&transport.Link{Reader: buf.NewReader(bytes.NewReader(nil)), Writer: w},
		)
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

func TestRouteMeterKeepsAdmissionHourAcrossDrain(t *testing.T) {
	meter := &routeMeter{}
	count := meter.acquire("owner", "to-exit-exit")
	at := time.Date(2026, 12, 22, 10, 47, 0, 0, time.FixedZone("test", 3*60*60))
	meter.add(count, at, true, 7)
	meter.add(count, at.Add(10*time.Minute), false, 11)
	meter.add(count, at.Add(5*time.Minute), true, 2)
	meter.add(count, at.Add(time.Hour), true, 4)
	got := meter.drainBuckets()
	latest := at.Add(10 * time.Minute).UTC()
	if len(got["owner"]["to-exit-exit"]) != 2 || got["owner"]["to-exit-exit"][latest] != [2]int64{9, 11} ||
		got["owner"]["to-exit-exit"][at.Add(time.Hour).UTC()] != [2]int64{4, 0} {
		t.Fatalf("bucket = %#v", got)
	}
	if len(count.buckets) != 0 {
		t.Fatalf("drained buckets retained: %d", len(count.buckets))
	}
	meter.add(count, at, true, 3)
	if got := meter.drainBuckets()["owner"]["to-exit-exit"][at.UTC()]; got != [2]int64{3, 0} {
		t.Fatalf("recreated bucket = %v", got)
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
func (h fakeMeasuredHandler) Dispatch(ctx context.Context, link *transport.Link) {
	if in := session.InboundFromContext(ctx); in == nil || in.Conn != nil || in.CanSpliceCopy != 3 {
		h.t.Fatal("unrestricted flow can bypass writer admission via splice")
	}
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
