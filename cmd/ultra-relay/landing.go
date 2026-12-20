package main

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/NikitaDmitryuk/ultra/internal/config"
)

func landingHandler() http.Handler {
	body := []byte(config.LandingHTML())
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Server", "nginx")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

func makeLandingServer(port int) (*http.Server, net.Listener, error) {
	if port < 1 || port > 65535 {
		return nil, nil, fmt.Errorf("invalid landing listener port")
	}
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, nil, err
	}
	return &http.Server{Handler: landingHandler(), ReadHeaderTimeout: 5 * time.Second}, listener, nil
}
