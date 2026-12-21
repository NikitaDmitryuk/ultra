package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

const defaultAbandonedSessionTimeout = 10 * time.Second

// XHTTPAdmission is a stream-up admission proof of concept. It must sit before
// Xray, with the same credential snapshot and an HTTP server that supports read
// deadlines. It does not replace Xray's VLESS authorization or accounting.
type XHTTPAdmission struct {
	upstream, website http.Handler
	path              string
	bodyDrainTimeout  time.Duration
	abandonedTimeout  time.Duration
	limit             int
	allowed           atomic.Pointer[map[[16]byte]struct{}]
	spliceDial        func(context.Context) (net.Conn, error)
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

// SetSpliceDial enables a TCP fast path for HTTP/1.1 requests. The dialer must
// reach a raw upstream that accepts the request bytes verbatim, such as Xray's
// h2c/h1 listener on loopback. Without it, all requests use the ReverseProxy.
func (a *XHTTPAdmission) SetSpliceDial(dial func(context.Context) (net.Conn, error)) {
	a.spliceDial = dial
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
	if a.spliceDial != nil && r.ProtoMajor == 1 {
		if a.splice(w, r, ctx, prefix) {
			return
		}
	}
	a.upstream.ServeHTTP(w, r.WithContext(ctx))
}

// splice implements the TCP fast path for accepted HTTP/1.1 requests: it
// hijacks the client connection and bridges it byte-for-byte with the raw
// upstream, skipping the ReverseProxy hop. When the handler does not support
// hijacking it reports false and the caller falls back to the ReverseProxy.
// After a successful hijack every failure just closes the client connection:
// the website fallback can no longer be rendered, and the client retries.
func (a *XHTTPAdmission) splice(w http.ResponseWriter, r *http.Request, ctx context.Context, prefix []byte) bool {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		return false
	}
	client, readBuf, err := hijacker.Hijack()
	if err != nil {
		return false
	}
	upstream, err := a.spliceDial(ctx)
	if err != nil {
		_ = client.Close()
		return true
	}
	// The read deadline served the prefix validation; the copy loops below own
	// the connection lifetime from here.
	_ = client.SetReadDeadline(time.Time{})
	var closeOnce sync.Once
	closeBoth := func() { closeOnce.Do(func() { _ = client.Close(); _ = upstream.Close() }) }
	if err := a.writeSpliceHead(upstream, r); err != nil {
		closeBoth()
		return true
	}
	// Flush the prefix and the hijacked read buffer directly so the copy below
	// runs from the bare TCPConn and the kernel can splice(2) both directions.
	if len(prefix) > 0 {
		if _, err := upstream.Write(prefix); err != nil {
			closeBoth()
			return true
		}
	}
	if buffered := readBuf.Reader.Buffered(); buffered > 0 {
		chunk := make([]byte, buffered)
		if _, err := io.ReadFull(readBuf, chunk); err == nil {
			if _, err := upstream.Write(chunk); err != nil {
				closeBoth()
				return true
			}
		}
	}
	// Credential revocation cancels the request context; that must close the
	// spliced pair, since the hijacked connection no longer reacts to it.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			closeBoth()
		case <-done:
		}
	}()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, client)
		closeBoth()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		closeBoth()
	}()
	wg.Wait()
	return true
}

// writeSpliceHead serializes the request head downstream with the exact
// framing the client sent. Request.Write cannot be used: it derives
// Content-Length from the body (already consumed here) and would emit
// "Content-Length: 0" for bodiless POSTs. The server parser keeps
// Content-Length in the header map but removes Transfer-Encoding, so the
// chunked framing is restored before writing.
func (a *XHTTPAdmission) writeSpliceHead(upstream net.Conn, r *http.Request) error {
	head := r.Header.Clone()
	for _, encoding := range r.TransferEncoding {
		head.Add("Transfer-Encoding", encoding)
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\n", r.Method, r.RequestURI)
	fmt.Fprintf(&buf, "Host: %s\r\n", r.Host)
	if err := head.Write(&buf); err != nil {
		return err
	}
	buf.WriteString("\r\n")
	_, err := upstream.Write(buf.Bytes())
	return err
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
