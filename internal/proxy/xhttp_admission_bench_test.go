package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// This opt-in benchmark compares direct HTTP/2 access to a local backend with
// access through XHTTP admission and its ReverseProxy. It isolates Go's
// admission/proxy cost; it does not model nginx, Xray, TLS, or network links.
// Run with: go test ./internal/proxy -run '^$' -bench '^BenchmarkXHTTPAdmissionUpload$' -benchmem
func BenchmarkXHTTPAdmissionUpload(b *testing.B) {
	for _, size := range []int{1 << 10, 1 << 20} {
		b.Run(fmt.Sprintf("size=%d", size), func(b *testing.B) {
			benchmarkAdmissionAtSize(b, size)
		})
	}
}

func benchmarkAdmissionAtSize(b *testing.B, payloadSize int) {

	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			b.Error(err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	backend.Config.Protocols = admissionBenchH2c()
	backend.Start()
	b.Cleanup(backend.Close)

	backendURL, err := url.Parse(backend.URL)
	if err != nil {
		b.Fatal(err)
	}
	upstreamTransport := &http.Transport{
		Protocols: admissionBenchH2c(),
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, backend.Listener.Addr().String())
		},
	}
	b.Cleanup(upstreamTransport.CloseIdleConnections)
	upstream := &httputil.ReverseProxy{
		Transport: upstreamTransport,
		Rewrite: func(req *httputil.ProxyRequest) {
			req.SetURL(backendURL)
			req.Out.Host = req.In.Host
		},
		FlushInterval: -1,
	}
	credential := uuid.New()
	admission := NewXHTTPAdmission("/connect", 700*time.Millisecond, 4096, upstream, http.NotFoundHandler())
	admission.ReplaceCredentials([]string{credential.String()})
	front := httptest.NewUnstartedServer(admission)
	front.Config.Protocols = admissionBenchH2c()
	front.Start()
	b.Cleanup(front.Close)

	b.Run("direct", func(b *testing.B) {
		benchAdmissionUpload(b, backend.URL, "", uuid.Nil, payloadSize, true)
	})
	// The h1 front models a proxy_pass-style fronting; the h2c front models
	// today's grpc_pass-style hop. Both isolate the ReverseProxy cost.
	h1Front := httptest.NewUnstartedServer(upstream)
	h1Front.Config.Protocols = admissionBenchH1()
	h1Front.Start()
	b.Cleanup(h1Front.Close)
	b.Run("proxy-only-h1", func(b *testing.B) {
		benchAdmissionUpload(b, h1Front.URL, "", uuid.Nil, payloadSize, false)
	})
	proxyFront := httptest.NewUnstartedServer(upstream)
	proxyFront.Config.Protocols = admissionBenchH2c()
	proxyFront.Start()
	b.Cleanup(proxyFront.Close)

	b.Run("proxy-only", func(b *testing.B) {
		benchAdmissionUpload(b, proxyFront.URL, "", uuid.Nil, payloadSize, true)
	})
	b.Run("admission", func(b *testing.B) {
		benchAdmissionUpload(b, front.URL, "/connect", credential, payloadSize, true)
	})
}

func benchAdmissionUpload(b *testing.B, baseURL, route string, credential uuid.UUID, payloadSize int, h2cOnly bool, disableKeepAlives ...bool) {
	clientTransport := &http.Transport{Protocols: admissionBenchProtocols(h2cOnly)}
	// A spliced connection is hijacked and closed after the response, so the
	// bench client must not expect keep-alive reuse.
	if len(disableKeepAlives) > 0 {
		clientTransport.DisableKeepAlives = disableKeepAlives[0]
	}
	client := &http.Client{Transport: clientTransport}
	b.Cleanup(clientTransport.CloseIdleConnections)
	payload := bytes.Repeat([]byte("x"), payloadSize)
	prefix := append([]byte{0}, credential[:]...)
	b.SetBytes(int64(payloadSize))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		session := strings.ReplaceAll(uuid.NewString(), "-", "")
		path := route + "/" + session
		getDone := make(chan error, 1)
		go func() {
			resp, requestErr := client.Get(baseURL + path)
			if requestErr == nil {
				requestErr = admissionBenchClose(resp)
			}
			getDone <- requestErr
		}()
		body := io.MultiReader(bytes.NewReader(prefix), bytes.NewReader(payload))
		post, requestErr := http.NewRequest(http.MethodPost, baseURL+path, io.NopCloser(body))
		if requestErr != nil {
			b.Fatal(requestErr)
		}
		post.ContentLength = int64(payloadSize + len(prefix))
		resp, requestErr := client.Do(post)
		if requestErr == nil {
			requestErr = admissionBenchClose(resp)
		}
		if requestErr != nil {
			b.Fatal(requestErr)
		}
		if requestErr = <-getDone; requestErr != nil {
			b.Fatal(requestErr)
		}
	}
}

func admissionBenchH2c() *http.Protocols {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return p
}

func admissionBenchH1() *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP1(true)
	return p
}

// admissionBenchProtocols matches the client framing to the target server:
// the direct backend is h2c-only, the proxy fronts speak both.
func admissionBenchProtocols(h2cOnly bool) *http.Protocols {
	p := new(http.Protocols)
	p.SetHTTP1(!h2cOnly)
	p.SetUnencryptedHTTP2(true)
	return p
}

func admissionBenchClose(resp *http.Response) error {
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected response status %s", resp.Status)
	}
	_, err := io.Copy(io.Discard, resp.Body)
	return err
}
