package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/config"
	"github.com/NikitaDmitryuk/ultra/internal/proxy"
)

func makeXHTTPAdmission(spec *config.Spec) (*proxy.XHTTPAdmission, *http.Server, net.Listener, error) {
	if spec == nil {
		return nil, nil, nil, nil
	}
	var path string
	var backendPort, admissionPort int
	if spec.Role == config.RoleExit {
		if spec.DevMode {
			return nil, nil, nil, nil
		}
		path = spec.SplithttpPath
		if path == "" {
			path = "/xhttp"
		}
		backendPort, admissionPort = spec.VLESSPort+1, spec.VLESSPort+3
	} else {
		if !spec.PrimaryXHTTPIsPublished() {
			return nil, nil, nil, nil
		}
		path = spec.PrimaryXHTTP.Path
		backendPort, admissionPort = spec.PrimaryXHTTP.BackendPort, spec.PrimaryXHTTP.BackendPort+1
	}
	if backendPort < 1 || backendPort > 65535 || admissionPort < 1 || admissionPort > 65535 {
		return nil, nil, nil, fmt.Errorf("invalid XHTTP admission listener port")
	}
	upstreamURL, _ := url.Parse("http://127.0.0.1:" + strconv.Itoa(backendPort))
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	transport := &http.Transport{
		Protocols: protocols,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
		},
	}
	upstream := &httputil.ReverseProxy{
		Transport: transport,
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
	website := landingHandler()
	admission := proxy.NewXHTTPAdmission(path, 700*time.Millisecond, 4096, upstream, website)
	// HTTP/1.1 requests skip the ReverseProxy hop via a raw TCP splice to the
	// same backend; h2 requests and masquerade still use the ReverseProxy.
	backendAddr := "127.0.0.1:" + strconv.Itoa(backendPort)
	admission.SetSpliceDial(func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", backendAddr)
	})
	if spec.Role == config.RoleExit {
		admission.ReplaceCredentials([]string{spec.Exit.TunnelUUID})
	}
	serverProtocols := new(http.Protocols)
	serverProtocols.SetHTTP1(true)
	serverProtocols.SetUnencryptedHTTP2(true)
	server := &http.Server{Handler: admission, Protocols: serverProtocols, ReadHeaderTimeout: 10 * time.Second}
	listener, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(admissionPort))
	if err != nil {
		return nil, nil, nil, err
	}
	return admission, server, listener, nil
}
