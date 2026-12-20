package main

import (
	"testing"

	"github.com/NikitaDmitryuk/ultra/internal/proxy"
)

func TestHysteriaV2ClientConfigValidates(t *testing.T) {
	raw := []byte(`{
  "outbounds": [{
    "tag": "gaming-bridge",
    "protocol": "hysteria",
    "settings": {"address": "127.0.0.1", "port": 443, "version": 2},
    "streamSettings": {
      "network": "hysteria",
      "security": "tls",
      "tlsSettings": {"serverName": "example.com", "alpn": ["h3"]},
      "hysteriaSettings": {"version": 2, "auth": "fixture-credential"}
    }
  }]
}`)

	if err := (&proxy.Runner{}).ValidateJSON(raw); err != nil {
		t.Fatalf("validate Hysteria v2 outbound: %v", err)
	}
}
