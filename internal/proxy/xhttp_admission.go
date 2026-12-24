package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

const defaultAbandonedSessionTimeout = 10 * time.Second

// NewXHTTPAdmissionUpstream proxies admitted requests to the loopback Xray h2c listener.
func NewXHTTPAdmissionUpstream(upstreamURL *url.URL) *httputil.ReverseProxy {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return &httputil.ReverseProxy{
		Transport:  &http.Transport{Protocols: protocols, DialContext: dialer.DialContext},
		BufferPool: &xhttpCopyBufferPool{},
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(upstreamURL)
			request.Out.Host = request.In.Host
			request.Out.Header.Del("X-Ultra-Proxy")
			// Nginx overwrites these headers, and this server listens only on
			// loopback. Rewrite strips forwarding headers before this callback.
			if request.In.Header.Get("X-Ultra-Proxy") == "1" {
				if address := request.In.Header.Get("X-Forwarded-For"); net.ParseIP(address) != nil {
					request.Out.Header.Set("X-Forwarded-For", address)
					request.Out.Header.Set("X-Ultra-Proxy", "1")
				}
			}
		},
		FlushInterval: -1,
	}
}

const xhttpCopyBufferSize = 32 << 10 // Match httputil.ReverseProxy's default copy buffer.

type xhttpCopyBufferPool struct {
	pool sync.Pool
}

func (p *xhttpCopyBufferPool) Get() []byte {
	if buf := p.pool.Get(); buf != nil {
		return buf.(*[xhttpCopyBufferSize]byte)[:]
	}
	return make([]byte, xhttpCopyBufferSize)
}

func (p *xhttpCopyBufferPool) Put(buf []byte) {
	p.pool.Put((*[xhttpCopyBufferSize]byte)(buf))
}

// XHTTPAdmission is a stream-up admission proof of concept. It must sit before
// Xray, with the same credential snapshot. Admission requires read deadlines;
// cancellation interrupts blocked I/O only when the ResponseWriter supports
// the corresponding read and write deadlines. It does not replace Xray's VLESS
// authorization or accounting.
type XHTTPAdmission struct {
	upstream, website http.Handler
	path              string
	bodyDrainTimeout  time.Duration
	abandonedTimeout  time.Duration
	limit             int
	allowed           atomic.Pointer[map[[16]byte]struct{}]
	mu                sync.Mutex
	sessions          map[string]*admissionSession
	active            map[[16]byte]map[*admissionRequest]struct{}
}
type admissionRequest struct {
	cancel context.CancelFunc
}
type admissionSession struct {
	done       chan struct{}
	accepted   bool
	credential atomic.Pointer[[16]byte]
	get, post  bool
	refs       int
	expiresAt  time.Time
	timer      *time.Timer
}

func NewXHTTPAdmission(path string, bodyDrainTimeout time.Duration, limit int, upstream, website http.Handler) *XHTTPAdmission {
	return newXHTTPAdmission(path, bodyDrainTimeout, defaultAbandonedSessionTimeout, limit, upstream, website)
}

func newXHTTPAdmission(
	path string,
	bodyDrainTimeout, abandonedTimeout time.Duration,
	limit int,
	upstream, website http.Handler,
) *XHTTPAdmission {
	if bodyDrainTimeout <= 0 || abandonedTimeout <= 0 || limit <= 0 || upstream == nil || website == nil {
		panic("invalid admission configuration")
	}
	a := &XHTTPAdmission{
		path:             strings.TrimRight(path, "/") + "/",
		bodyDrainTimeout: bodyDrainTimeout,
		abandonedTimeout: abandonedTimeout,
		limit:            limit,
		upstream:         upstream,
		website:          website,
		sessions:         make(map[string]*admissionSession),
		active:           make(map[[16]byte]map[*admissionRequest]struct{}),
	}
	a.ReplaceCredentials(nil)
	return a
}

// ReplaceCredentials copies the source, so callers cannot mutate active policy.
// Call it only after the runtime confirms the matching Xray snapshot transition.
// Removing a credential cancels every handler already admitted for it.
func (a *XHTTPAdmission) ReplaceCredentials(ids []string) {
	snapshot := make(map[[16]byte]struct{}, len(ids))
	for _, s := range ids {
		if id, err := uuid.Parse(s); err == nil {
			snapshot[[16]byte(id)] = struct{}{}
		}
	}
	a.mu.Lock()
	a.allowed.Store(&snapshot)
	var revoked []context.CancelFunc
	for credential, requests := range a.active {
		if _, allowed := snapshot[credential]; allowed {
			continue
		}
		for request := range requests {
			revoked = append(revoked, request.cancel)
		}
		delete(a.active, credential)
	}
	a.mu.Unlock()
	for _, cancel := range revoked {
		cancel()
	}
}

func (a *XHTTPAdmission) resolve(s *admissionSession, accepted bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	select {
	case <-s.done:
		return
	default:
	}
	s.accepted = accepted
	if s.timer != nil {
		s.timer.Stop()
	}
	close(s.done)
}

func (a *XHTTPAdmission) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, a.path)
	if !strings.HasPrefix(r.URL.Path, a.path) || !validAdmissionSessionID(id) || (r.Method != "GET" && r.Method != "POST") {
		a.serveWebsite(w, r)
		return
	}
	a.mu.Lock()
	s := a.sessions[id]
	if s == nil {
		if len(a.sessions) >= a.limit {
			a.mu.Unlock()
			a.serveWebsite(w, r)
			return
		}
		s = &admissionSession{done: make(chan struct{}), expiresAt: time.Now().Add(a.abandonedTimeout)}
		a.sessions[id] = s
		s.timer = time.AfterFunc(a.abandonedTimeout, func() { a.resolve(s, false) })
	}
	duplicate := (r.Method == "GET" && s.get) || (r.Method == "POST" && s.post)
	if duplicate {
		a.mu.Unlock()
		a.serveWebsite(w, r)
		return
	}
	if r.Method == "GET" {
		s.get = true
	} else {
		s.post = true
	}
	s.refs++
	a.mu.Unlock()
	var prefix []byte
	defer func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		s.refs--
		if s.refs == 0 {
			if s.timer != nil {
				s.timer.Stop()
			}
			delete(a.sessions, id)
		}
	}()
	if r.Method == "POST" {
		controller := http.NewResponseController(w)
		if err := controller.SetReadDeadline(s.expiresAt); err != nil {
			a.resolve(s, false)
		} else {
			prefix = make([]byte, 17)
			_, err := io.ReadFull(r.Body, prefix)
			var credential [16]byte
			copy(credential[:], prefix[1:])
			_, allowed := (*a.allowed.Load())[credential]
			s.credential.Store(&credential)
			accepted := err == nil && prefix[0] == 0 && allowed
			if accepted && r.ProtoMajor == 1 {
				if err := controller.EnableFullDuplex(); err != nil {
					a.resolve(s, false)
					http.Error(w, "streaming unavailable", http.StatusServiceUnavailable)
					return
				}
			}
			a.resolve(s, accepted)
			// Clearing the deadline after authentication leaves the established
			// tunnel stream without an admission timer.
			if accepted {
				_ = controller.SetReadDeadline(time.Time{})
			}
			r.Body = &admissionBody{Reader: io.MultiReader(bytes.NewReader(prefix), r.Body), Closer: r.Body}
		}
	} else if r.Body != nil && r.Body != http.NoBody && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		// XHTTP GETs do not carry a body. Bound malformed/stalled bodies by the
		// same abandoned-session deadline as an incomplete pairing.
		controller := http.NewResponseController(w)
		if err := controller.SetReadDeadline(s.expiresAt); err != nil {
			a.resolve(s, false)
		} else if _, err := io.Copy(io.Discard, r.Body); err != nil {
			a.resolve(s, false)
		} else {
			_ = controller.SetReadDeadline(time.Time{})
		}
	}
	select {
	case <-s.done:
	case <-r.Context().Done():
		// A request-body read deadline also cancels the HTTP/1 request
		// context. If that read already rejected the session, still render
		// its website response rather than racing into an empty HTTP 200.
		select {
		case <-s.done:
		default:
			a.resolve(s, false)
			return
		}
	}
	if !s.accepted {
		a.serveWebsite(w, r)
		return
	}
	a.mu.Lock()
	credential := *s.credential.Load()
	if _, allowed := (*a.allowed.Load())[credential]; !allowed {
		a.mu.Unlock()
		a.serveWebsite(w, r)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	active := &admissionRequest{cancel: cancel}
	if a.active[credential] == nil {
		a.active[credential] = make(map[*admissionRequest]struct{})
	}
	a.active[credential][active] = struct{}{}
	a.mu.Unlock()
	defer func() {
		cancel()
		a.mu.Lock()
		defer a.mu.Unlock()
		delete(a.active[credential], active)
		if len(a.active[credential]) == 0 {
			delete(a.active, credential)
		}
	}()
	stopReadInterrupt := make(chan struct{})
	readInterruptDone := make(chan struct{})
	defer func() { close(stopReadInterrupt); <-readInterruptDone }()
	go func() {
		defer close(readInterruptDone)
		select {
		case <-ctx.Done():
			controller := http.NewResponseController(w)
			// Best effort: wrappers without deadline support cannot interrupt
			// blocked I/O, though the upstream context is still canceled.
			_ = controller.SetReadDeadline(time.Now())
			_ = controller.SetWriteDeadline(time.Now())
		case <-stopReadInterrupt:
		}
	}()
	a.upstream.ServeHTTP(w, r.WithContext(ctx))
}

func validAdmissionSessionID(id string) bool {
	if len(id) == 36 {
		for i := 0; i < len(id); i++ {
			b := id[i]
			if i == 8 || i == 13 || i == 18 || i == 23 {
				if b != '-' {
					return false
				}
				continue
			}
			if (b < '0' || b > '9') && (b < 'a' || b > 'f') && (b < 'A' || b > 'F') {
				return false
			}
		}
		return true
	}
	if len(id) < 16 || len(id) > 32 {
		return false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		if (b < '0' || b > '9') && (b < 'A' || b > 'Z') && (b < 'a' || b > 'z') {
			return false
		}
	}
	return true
}

func (a *XHTTPAdmission) serveWebsite(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil && r.Body != http.NoBody && (r.ContentLength != 0 || len(r.TransferEncoding) > 0) {
		if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(a.bodyDrainTimeout)); err != nil {
			_ = r.Body.Close()
		}
	}
	// Make POST and orphan/invalid XHTTP paths render the same root website
	// representation as an ordinary visit, without forwarding stream metadata.
	websiteRequest := r.Clone(r.Context())
	websiteURL := *r.URL
	websiteURL.Path, websiteURL.RawPath, websiteURL.RawQuery = "/", "", ""
	websiteRequest.URL = &websiteURL
	websiteRequest.RequestURI = "/"
	websiteRequest.Method = http.MethodGet
	websiteRequest.Body = http.NoBody
	websiteRequest.ContentLength = 0
	websiteRequest.TransferEncoding = nil
	websiteRequest.Header = r.Header.Clone()
	for _, key := range []string{"Content-Type", "Content-Length", "Transfer-Encoding", "Expect", "Range"} {
		websiteRequest.Header.Del(key)
	}
	a.website.ServeHTTP(w, websiteRequest)
}

type admissionBody struct {
	io.Reader
	io.Closer
}
