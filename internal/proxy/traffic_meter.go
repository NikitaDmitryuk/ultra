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
	values     map[[2]string]*routeCount
	store      *runtimestate.Store
	accounts   map[string]string
	configured bool
}
type routeCount struct {
	up, down atomic.Int64
	refs     int
	buckets  map[time.Time]*routeBucket
}
type routeBucket struct {
	up, down atomic.Int64
	latest   time.Time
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
	closeOnce sync.Once
	closeDone chan struct{}
	closeErr  error
}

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
		v = &routeCount{buckets: map[time.Time]*routeBucket{}}
		m.values[key] = v
	}
	v.refs++
	return v
}
func (m *routeMeter) add(count *routeCount, at time.Time, uplink bool, n int64) {
	if m == nil || count == nil || n == 0 {
		return
	}
	if at.IsZero() {
		at = time.Now().UTC()
	}
	at = at.UTC()
	hour := at.Truncate(time.Hour)
	m.Lock()
	if count.buckets == nil {
		count.buckets = map[time.Time]*routeBucket{}
	}
	b := count.buckets[hour]
	if b == nil {
		b = &routeBucket{}
		count.buckets[hour] = b
	}
	if at.After(b.latest) {
		b.latest = at
	}
	if uplink {
		b.up.Add(n)
		count.up.Add(n)
	} else {
		b.down.Add(n)
		count.down.Add(n)
	}
	m.Unlock()
}
func (m *routeMeter) drainBuckets() map[string]map[string]map[time.Time][2]int64 {
	m.Lock()
	defer m.Unlock()
	out := map[string]map[string]map[time.Time][2]int64{}
	for key, v := range m.values {
		for at, b := range v.buckets {
			up, down := b.up.Swap(0), b.down.Swap(0)
			delete(v.buckets, at)
			if up == 0 && down == 0 {
				continue
			}
			if out[key[0]] == nil {
				out[key[0]] = map[string]map[time.Time][2]int64{}
			}
			if out[key[0]][key[1]] == nil {
				out[key[0]][key[1]] = map[time.Time][2]int64{}
			}
			out[key[0]][key[1]][b.latest] = [2]int64{up, down}
		}
		if v.refs == 0 {
			delete(m.values, key)
		}
	}
	return out
}
func (m *routeMeter) drain() map[string]map[string][2]int64 {
	buckets := m.drainBuckets()
	out := map[string]map[string][2]int64{}
	for account, tags := range buckets {
		if out[account] == nil {
			out[account] = map[string][2]int64{}
		}
		for tag, byTime := range tags {
			for _, n := range byTime {
				out[account][tag] = [2]int64{out[account][tag][0] + n[0], out[account][tag][1] + n[1]}
			}
		}
	}
	return out
}

// Close terminates streams owned by this instance, not just listening sockets.
func (h *measuredOutbound) stopAdmission() {
	h.lifecycle.Lock()
	h.closing = true
	if h.cancel != nil {
		h.cancel()
	}
	h.lifecycle.Unlock()
}

func (h *measuredOutbound) Close() error {
	h.stopAdmission()
	h.closeOnce.Do(func() {
		h.closeDone = make(chan struct{})
		h.closeErr = h.Handler.Close()
		h.active.Wait()
		close(h.closeDone)
	})
	<-h.closeDone
	return h.closeErr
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
	reader := &measuredReader{
		Reader:     link.Reader,
		ctx:        ctx,
		counter:    &count.up,
		meter:      h.meter,
		count:      count,
		store:      store,
		leaseStore: leaseStore,
		account:    account,
		exit:       exitID,
		gate:       gate,
	}
	measured := &transport.Link{Reader: reader, Writer: link.Writer}
	if timed, ok := link.Reader.(buf.TimeoutReader); ok {
		measured.Reader = &measuredTimeoutReader{measuredReader: reader, timed: timed}
	}
	// Xray splice bypasses the writer and its admission gate.
	ctx = withoutSplice(ctx)
	// Preserve the concrete stats writer only for unrestricted flows.
	if leaseStore != nil {
		measured.Writer = &limitedWriter{
			Writer:     link.Writer,
			meter:      h.meter,
			count:      count,
			gate:       gate,
			ctx:        ctx,
			counter:    &count.down,
			store:      store,
			leaseStore: leaseStore,
			account:    account,
			exit:       exitID,
		}
	} else if writer, ok := link.Writer.(*dispatcher.SizeStatWriter); ok {
		counter := dualCounter{Counter: writer.Counter, extra: &count.down, meter: h.meter, count: count}
		measured.Writer = &dispatcher.SizeStatWriter{Writer: &guardedWriter{Writer: writer.Writer, gate: gate, counter: counter}, Counter: passiveCounter{Counter: counter}}
	} else {
		counter := guardedCounter{counter: atomicCounter{&count.down}, meter: h.meter, count: count}
		measured.Writer = &dispatcher.SizeStatWriter{Writer: &guardedWriter{Writer: link.Writer, gate: gate, counter: counter}, Counter: passiveCounter{Counter: counter}}
	}
	h.Handler.Dispatch(context.WithValue(ctx, meteredContext{}, true), measured)
}

type measuredReader struct {
	buf.Reader
	ctx           context.Context
	counter       *atomic.Int64
	meter         *routeMeter
	count         *routeCount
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
	transfer, admittedAt, err := beginFlowTransfer(r.ctx, r.store, r.leaseStore, r.account, r.exit, n)
	if err != nil {
		buf.ReleaseMulti(b)
		return nil, err
	}
	transfer.Complete(true)
	r.counter.Add(n)
	r.meter.add(r.count, admittedAt, true, n)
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
	meter *routeMeter
	count *routeCount
}

func (c dualCounter) Add(v int64) int64 {
	c.extra.Add(v)
	if c.meter != nil {
		c.meter.add(c.count, time.Now().UTC(), false, v)
	}
	return c.Counter.Add(v)
}

type guardedCounter struct {
	counter atomicCounter
	meter   *routeMeter
	count   *routeCount
}

func (c guardedCounter) Value() int64      { return c.counter.Value() }
func (c guardedCounter) Set(v int64) int64 { return c.counter.Set(v) }
func (c guardedCounter) Add(v int64) int64 {
	result := c.counter.Add(v)
	if c.meter != nil {
		c.meter.add(c.count, time.Now().UTC(), false, v)
	}
	return result
}

type guardedWriter struct {
	buf.Writer
	gate    *operationGate
	counter stats.Counter
}

type passiveCounter struct{ stats.Counter }

func (c passiveCounter) Add(int64) int64 { return c.Value() }

func (w *guardedWriter) WriteMultiBuffer(b buf.MultiBuffer) error {
	if !w.gate.begin() {
		buf.ReleaseMulti(b)
		return context.Canceled
	}
	defer w.gate.end()
	w.counter.Add(int64(b.Len()))
	return w.Writer.WriteMultiBuffer(b)
}
func (w *guardedWriter) Interrupt()   { _ = common.Interrupt(w.Writer) }
func (w *guardedWriter) Close() error { return common.Close(w.Writer) }
func attachRouteMeter(inst *core.Instance, meter *routeMeter) error {
	manager, ok := inst.GetFeature(outbound.ManagerType()).(outbound.Manager)
	if !ok || manager == nil {
		return errors.New("missing outbound manager")
	}
	handlers := manager.ListHandlers(context.Background())
	meter.Lock()
	configured := meter.configured
	meter.Unlock()
	if configured {
		if err := requireTaggedOutbounds(manager); err != nil {
			return err
		}
	}
	// Xray clears the default on removal and assigns the next added handler.
	// ListHandlers iterates a map, so replace the original default first.
	defaultHandler := manager.GetDefaultHandler()
	if defaultHandler == nil && len(handlers) != 0 {
		return errors.New("missing default outbound handler")
	}
	if defaultHandler != nil && defaultHandler.Tag() != "" {
		found := false
		for i, h := range handlers {
			if h.Tag() == defaultHandler.Tag() {
				handlers[0], handlers[i] = handlers[i], handlers[0]
				found = true
				break
			}
		}
		if !found {
			return errors.New("default outbound handler not listed")
		}
	}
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

func requireTaggedOutbounds(manager outbound.Manager) error {
	for _, h := range manager.ListHandlers(context.Background()) {
		if h.Tag() == "" {
			return errors.New("accounting requires tagged outbounds")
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
	m.configured = true
	m.Unlock()
	return nil
}

type limitedWriter struct {
	buf.Writer
	meter         *routeMeter
	count         *routeCount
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
	transfer, admittedAt, err := beginFlowTransfer(w.ctx, w.store, w.leaseStore, w.account, w.exit, n)
	if err != nil {
		buf.ReleaseMulti(b)
		return err
	}
	// An error can follow a partial write; without a byte count, charge the
	// entire handed-off buffer conservatively, including in route statistics.
	err = w.Writer.WriteMultiBuffer(b)
	transfer.Complete(true)
	w.counter.Add(n)
	w.meter.add(w.count, admittedAt, false, n)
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

func beginFlowTransfer(
	ctx context.Context,
	store, leaseStore *runtimestate.Store,
	account, exit string,
	n int64,
) (runtimestate.Transfer, time.Time, error) {
	if n == 0 {
		return runtimestate.Transfer{}, time.Time{}, nil
	}
	if store == nil {
		if leaseStore != nil {
			at, err := leaseStore.ValidateTransferAuthorizationAt(account)
			return runtimestate.Transfer{}, at, err
		}
		return runtimestate.Transfer{}, time.Time{}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	transfer, err := store.BeginTransfer(ctx, account, exit, n)
	return transfer, transfer.AdmissionTime(), err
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

// DrainAccountTrafficBuckets groups by UTC admission hour, keyed by the latest
// admission in each bucket. The aggregate drain remains for older collectors.
func (r *Runner) DrainAccountTrafficBuckets() map[string]map[string]map[time.Time][2]int64 {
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
	return m.drainBuckets()
}
