package proxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
)

// XHTTPAdmission is a stream-up admission proof of concept. It must sit before
// Xray, with the same credential snapshot and an HTTP server that supports read
// deadlines. It does not replace Xray's VLESS authorization or accounting.
type XHTTPAdmission struct {
	upstream, website http.Handler
	path              string
	timeout           time.Duration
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
	timer      *time.Timer
}

func NewXHTTPAdmission(path string, timeout time.Duration, limit int, upstream, website http.Handler) *XHTTPAdmission {
	if timeout <= 0 || limit <= 0 || upstream == nil || website == nil {
		panic("invalid admission configuration")
	}
	a := &XHTTPAdmission{path: strings.TrimRight(path, "/") + "/", timeout: timeout, limit: limit, upstream: upstream, website: website, sessions: make(map[string]*admissionSession), active: make(map[[16]byte]map[*admissionRequest]struct{})}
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
		s = &admissionSession{done: make(chan struct{})}
		a.sessions[id] = s
		s.timer = time.AfterFunc(a.timeout, func() { a.resolve(s, false) })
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
	defer func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		s.refs--
		if s.refs == 0 {
			s.timer.Stop()
			delete(a.sessions, id)
		}
	}()
	if r.Method == "POST" {
		controller := http.NewResponseController(w)
		if err := controller.SetReadDeadline(time.Now().Add(a.timeout)); err != nil {
			a.resolve(s, false)
		} else {
			prefix := make([]byte, 17)
			_, err := io.ReadFull(r.Body, prefix)
			var credential [16]byte
			copy(credential[:], prefix[1:])
			_, allowed := (*a.allowed.Load())[credential]
			s.credential.Store(&credential)
			accepted := err == nil && prefix[0] == 0 && allowed
			a.resolve(s, accepted)
			// Keep the read deadline on rejected requests. net/http may drain an
			// unread HTTP/1 request body before it writes the fallback response.
			// Clearing it here would let a client hold this handler and its slot
			// indefinitely by stalling after an invalid VLESS header.
			if accepted {
				_ = controller.SetReadDeadline(time.Time{})
			}
			r.Body = &admissionBody{Reader: io.MultiReader(bytes.NewReader(prefix), r.Body), Closer: r.Body}
		}
	}
	select {
	case <-s.done:
	case <-r.Context().Done():
		a.resolve(s, false)
		return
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
	a.upstream.ServeHTTP(w, r.WithContext(ctx))
}

func validAdmissionSessionID(id string) bool {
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
		if err := http.NewResponseController(w).SetReadDeadline(time.Now().Add(a.timeout)); err != nil {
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
