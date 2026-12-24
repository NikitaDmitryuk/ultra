package config

import (
	_ "embed"
	"fmt"
)

// landingHTML is shared by the TCP website and Hysteria's HTTP/3 fallback.
//
//go:embed landing.html
var landingHTML string

func LandingHTML() string { return landingHTML }

func bridgeLandingPort(spec *Spec) int {
	if spec != nil && spec.PrimaryXHTTP != nil {
		return spec.PrimaryXHTTP.BackendPort + 2
	}
	return 0
}

func exitLandingPort(spec *Spec) int {
	if spec != nil && spec.VLESSPort > 0 {
		return spec.VLESSPort + 2
	}
	return 0
}

func hysteriaMasquerade(port int) map[string]any {
	return map[string]any{
		"type": "proxy",
		"url":  fmt.Sprintf("http://127.0.0.1:%d/", port),
	}
}
