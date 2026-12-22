package proxy

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/auth"
	"github.com/NikitaDmitryuk/ultra/internal/runtimestate"

	"github.com/google/uuid"
	"github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/features/stats"
	"github.com/xtls/xray-core/transport"
)

type routeMeter struct {
	sync.Mutex
	values   map[[2]string]*routeCount
	store    *runtimestate.Store
	accounts map[string]string
}
type routeCount struct {
	up, down atomic.Int64
	refs     int
}
type meteredContext struct{}
type measuredOutbound struct {
	outbound.Handler
	meter     *routeMeter
	lifecycle sync.Mutex
	closing   bool
	active    sync.WaitGroup
	ctx       context.Context
	cancel    context.CancelFunc
}

const outboundDrainTimeout = 5 * time.Second

type operationGate struct {
	mu     sync.Mutex
	sealed bool
	h      *measuredOutbound
	meter  *routeMeter
	count  *routeCount
}

func (g *operationGate) begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.sealed {
		return false
	}
	g.h.lifecycle.Lock()
	defer g.h.lifecycle.Unlock()
	if g.h.closing {
		return false
	}
	g.h.active.Add(1)
	g.meter.Lock()
	g.count.refs++
	g.meter.Unlock()
	return true
}

func (g *operationGate) end() {
	g.meter.Lock()
	g.count.refs--
	g.meter.Unlock()
	g.h.active.Done()
}

func (g *operationGate) seal() { g.mu.Lock(); g.sealed = true; g.mu.Unlock() }

func (m *routeMeter) acquire(user, tag string) *routeCount {
	m.Lock()
	defer m.Unlock()
	if m.values == nil {
		m.values = map[[2]string]*routeCount{}
	}
	key := [2]string{user, tag}
	v := m.values[key]
	if v == nil {
		v = &routeCount{}
		m.values[key] = v
	}
	v.refs++
	return v
}
func (m *routeMeter) drain() map[string]map[string][2]int64 {
	m.Lock()
	defer m.Unlock()
	out := map[string]map[string][2]int64{}
	for key, v := range m.values {
		up, down := v.up.Swap(0), v.down.Swap(0)
		if up != 0 || down != 0 {
			if out[key[0]] == nil {
				out[key[0]] = map[string][2]int64{}
			}
			out[key[0]][key[1]] = [2]int64{up, down}
		}
		if v.refs == 0 {
			delete(m.values, key)
		}
	}
	return out
}

// Close terminates streams owned by this instance, not just listening sockets.
func (h *measuredOutbound) Close() error {
	h.lifecycle.Lock()
	h.closing = true
	if h.cancel != nil {
		h.cancel()
	}
	h.lifecycle.Unlock()
	err := h.Handler.Close()
	done := make(chan struct{})
	go func() { h.active.Wait(); close(done) }()
	select {
	case <-done:
		return err
	case <-time.After(outboundDrainTimeout):
		return errors.Join(err, errors.New("outbound operations did not stop before timeout; traffic may be lost"))
	}
}
func (h *measuredOutbound) Dispatch(ctx context.Context, link *transport.Link) {
	h.lifecycle.Lock()
	if h.closing {
		h.lifecycle.Unlock()
		_ = common.Interrupt(link.Reader)
		_ = common.Interrupt(link.Writer)
		return
	}
	h.active.Add(1)
	h.lifecycle.Unlock()
	defer h.active.Done()
	if h.ctx != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		stop := context.AfterFunc(h.ctx, func() { cancel(); _ = common.Interrupt(link.Reader); _ = common.Interrupt(link.Writer) })
		defer stop()
		defer cancel()
	}
	defer func() {
		if ctx.Err() != nil {
			_ = common.Interrupt(link.Reader)
			_ = common.Interrupt(link.Writer)
		}
	}()

	in := session.InboundFromContext(ctx)
	if ctx.Value(meteredContext{}) != nil || in == nil || in.User == nil {
		h.Handler.Dispatch(ctx, link)
		return
	}
	if _, e := uuid.Parse(in.User.Email); e != nil {
		h.Handler.Dispatch(ctx, link)
		return
	}
	h.meter.Lock()
	account := h.meter.accounts[in.User.Email]
	store := h.meter.store
	h.meter.Unlock()
	owner := in.User.Email
	if store != nil {
		if account == "" {
			_ = common.Interrupt(link.Reader)
			_ = common.Interrupt(link.Writer)
			return
		}
		owner = account
	}
	leaseStore := store
	tag := h.Tag()
	exitID := strings.TrimPrefix(tag, "to-exit-")
	if exitID == tag {
		exitID = strings.TrimPrefix(tag, "gaming-to-exit-")
	}
	if exitID == tag {
		store = nil
	}
	count := h.meter.acquire(owner, h.Tag())
	defer func() { h.meter.Lock(); count.refs--; h.meter.Unlock() }()
	gate := &operationGate{h: h, meter: h.meter, count: count}
	defer gate.seal()
	reader := &measuredReader{Reader: link.Reader, ctx: ctx, counter: &count.up, store: store, leaseStore: leaseStore, account: account, exit: exitID, gate: gate}
	measured := &transport.Link{Reader: reader, Writer: link.Writer}
	if timed, ok := link.Reader.(buf.TimeoutReader); ok {
		measured.Reader = &measuredTimeoutReader{measuredReader: reader, timed: timed}
	}
	// Limited flows hide the raw inbound connection from Xray. Its Linux
	// splice can bypass buf.Writer entirely, even when the writer is wrapped.
	if leaseStore != nil {
		ctx = withoutSplice(ctx)
	}
	// Preserve the concrete stats writer only for unrestricted flows.
	if leaseStore != nil {
		measured.Writer = &limitedWriter{
			Writer:     link.Writer,
			gate:       gate,
			ctx:        ctx,
			counter:    &count.down,
			store:      store,
			leaseStore: leaseStore,
			account:    account,
			exit:       exitID,
		}
	} else if writer, ok := link.Writer.(*dispatcher.SizeStatWriter); ok {
		measured.Writer = &dispatcher.SizeStatWriter{Writer: &guardedWriter{Writer: writer.Writer, gate: gate}, Counter: dualCounter{Counter: writer.Counter, extra: &count.down, gate: gate}}
	} else {
		measured.Writer = &dispatcher.SizeStatWriter{Writer: &guardedWriter{Writer: link.Writer, gate: gate}, Counter: guardedCounter{counter: atomicCounter{&count.down}, gate: gate}}
	}
	h.Handler.Dispatch(context.WithValue(ctx, meteredContext{}, true), measured)
}

type measuredReader struct {
	buf.Reader
	ctx           context.Context
	counter       *atomic.Int64
	store         *runtimestate.Store
	leaseStore    *runtimestate.Store
	account, exit string
	gate          *operationGate
}

func (r *measuredReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.gate != nil {
		if !r.gate.begin() {
			return nil, context.Canceled
		}
		defer r.gate.end()
	}
	b, e := r.Reader.ReadMultiBuffer()
	return r.recordRead(b, e)
}

// A returned buffer has been handed to Xray's outbound copy loop. The
// Reader interface does not expose a downstream socket acknowledgement.
func (r *measuredReader) recordRead(b buf.MultiBuffer, readErr error) (buf.MultiBuffer, error) {
	n := int64(b.Len())
	transfer, err := beginFlowTransfer(r.ctx, r.store, r.leaseStore, r.account, r.exit, n)
	if err != nil {
		buf.ReleaseMulti(b)
		return nil, err
	}
	transfer.Complete(true)
	r.counter.Add(n)
	return b, readErr
}
func (r *measuredReader) Interrupt()   { _ = common.Interrupt(r.Reader) }
func (r *measuredReader) Close() error { return common.Close(r.Reader) }

type measuredTimeoutReader struct {
	*measuredReader
	timed buf.TimeoutReader
}

func (r *measuredTimeoutReader) ReadMultiBufferTimeout(t time.Duration) (buf.MultiBuffer, error) {
	if r.gate != nil {
		if !r.gate.begin() {
			return nil, context.Canceled
		}
		defer r.gate.end()
	}
	b, e := r.timed.ReadMultiBufferTimeout(t)
	return r.recordRead(b, e)
}

type atomicCounter struct{ n *atomic.Int64 }

func (c atomicCounter) Value() int64      { return c.n.Load() }
func (c atomicCounter) Set(v int64) int64 { return c.n.Swap(v) }
func (c atomicCounter) Add(v int64) int64 { return c.n.Add(v) - v }

type dualCounter struct {
	stats.Counter
	extra *atomic.Int64
	gate  *operationGate
}

func (c dualCounter) Add(v int64) int64 {
	c.gate.mu.Lock()
	defer c.gate.mu.Unlock()
	if c.gate.sealed {
		return c.Counter.Value()
	}
	c.extra.Add(v)
	return c.Counter.Add(v)
}

type guardedCounter struct {
	counter atomicCounter
	gate    *operationGate
}

func (c guardedCounter) Value() int64      { return c.counter.Value() }
func (c guardedCounter) Set(v int64) int64 { return c.counter.Set(v) }
func (c guardedCounter) Add(v int64) int64 {
	c.gate.mu.Lock()
	defer c.gate.mu.Unlock()
	if c.gate.sealed {
		return c.counter.Value()
	}
	return c.counter.Add(v)
}

type guardedWriter struct {
	buf.Writer
	gate *operationGate
}

func (w *guardedWriter) WriteMultiBuffer(b buf.MultiBuffer) error {
	if !w.gate.begin() {
		buf.ReleaseMulti(b)
		return context.Canceled
	}
	defer w.gate.end()
	return w.Writer.WriteMultiBuffer(b)
}
func (w *guardedWriter) Interrupt()   { _ = common.Interrupt(w.Writer) }
func (w *guardedWriter) Close() error { return common.Close(w.Writer) }
func attachRouteMeter(inst *core.Instance, meter *routeMeter) error {
	manager, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok {
		return nil
	}
	handlers := manager.ListHandlers(context.Background())
	// RemoveHandler does not close the handler in the pinned Xray. Replace before Start.
	for _, h := range handlers {
		if h.Tag() == "" {
			continue
		}
		if e := manager.RemoveHandler(context.Background(), h.Tag()); e != nil {
			return e
		}
		ctx, cancel := context.WithCancel(context.Background())
		if e := manager.AddHandler(context.Background(), &measuredOutbound{Handler: h, meter: meter, ctx: ctx, cancel: cancel}); e != nil {
			cancel()
			return e
		}
	}
	return nil
}

// DrainRouteTraffic survives core reloads; only byte deltas, never destination addresses.
func (r *Runner) DrainRouteTraffic() map[string]map[string][2]int64 {
	r.mu.Lock()
	m := r.meter
	r.mu.Unlock()
	if m == nil {
		return nil
	}
	return m.drain()
}

// configure is called before loading a new core; active streams retain their stable owner.
func (m *routeMeter) configure(store *runtimestate.Store, users []auth.User) error {
	accounts := map[string]string{}
	for _, u := range users {
		if u.AccountID == "" {
			return errors.New("missing accounting identity")
		}
		accounts[u.UUID] = u.AccountID
		for _, v := range u.Routes {
			accounts[v.UUID] = u.AccountID
		}
	}
	m.Lock()
	m.store = store
	m.accounts = accounts
	m.Unlock()
	return nil
}

type limitedWriter struct {
	buf.Writer
	gate          *operationGate
	ctx           context.Context
	counter       *atomic.Int64
	store         *runtimestate.Store
	leaseStore    *runtimestate.Store
	account, exit string
}

func (w *limitedWriter) WriteMultiBuffer(b buf.MultiBuffer) error {
	if w.gate != nil {
		if !w.gate.begin() {
			buf.ReleaseMulti(b)
			return context.Canceled
		}
		defer w.gate.end()
	}
	n := int64(b.Len())
	transfer, err := beginFlowTransfer(w.ctx, w.store, w.leaseStore, w.account, w.exit, n)
	if err != nil {
		buf.ReleaseMulti(b)
		return err
	}
	// An error can follow a partial write; without a byte count, charge the
	// entire handed-off buffer conservatively, including in route statistics.
	err = w.Writer.WriteMultiBuffer(b)
	transfer.Complete(true)
	w.counter.Add(n)
	return err
}
func (w *limitedWriter) Interrupt()   { _ = common.Interrupt(w.Writer) }
func (w *limitedWriter) Close() error { return common.Close(w.Writer) }

func withoutSplice(ctx context.Context) context.Context {
	if in := session.InboundFromContext(ctx); in != nil {
		copy := *in
		copy.Conn = nil
		copy.CanSpliceCopy = 3
		return session.ContextWithInbound(ctx, &copy)
	}
	return ctx
}

func beginFlowTransfer(ctx context.Context, store, leaseStore *runtimestate.Store, account, exit string, n int64) (runtimestate.Transfer, error) {
	if n == 0 {
		return runtimestate.Transfer{}, nil
	}
	if store == nil {
		if leaseStore != nil {
			return runtimestate.Transfer{}, leaseStore.ValidateTransferAuthorization(account)
		}
		return runtimestate.Transfer{}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return store.BeginTransfer(ctx, account, exit, n)
}

// DrainAccountTraffic uses immutable owner identifiers, including streams whose
// credentials were rotated or deleted after their outbound was opened.
func (r *Runner) DrainAccountTraffic() map[string]map[string][2]int64 {
	r.mu.Lock()
	m := r.meter
	r.mu.Unlock()
	if m == nil {
		return nil
	}
	m.Lock()
	configured := m.store != nil
	m.Unlock()
	if !configured {
		return nil
	}
	return m.drain()
}
