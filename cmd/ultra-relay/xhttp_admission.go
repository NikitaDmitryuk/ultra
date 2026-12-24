package main

import (
	"fmt"
	"net"
	"net/http"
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
	upstream := proxy.NewXHTTPAdmissionUpstream(upstreamURL)
	website := landingHandler()
	admission := proxy.NewXHTTPAdmission(path, 700*time.Millisecond, 4096, upstream, website)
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
