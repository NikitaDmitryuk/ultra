//go:build linux

package main

import (
	"errors"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

type fakeRawConn struct{ controlErr error }

func (r fakeRawConn) Control(fn func(uintptr)) error {
	if r.controlErr != nil {
		return r.controlErr
	}
	fn(42)
	return nil
}
func (fakeRawConn) Read(func(uintptr) bool) error  { return nil }
func (fakeRawConn) Write(func(uintptr) bool) error { return nil }

func TestInterfaceControlBindsPhysicalSocketAndPropagatesFailure(t *testing.T) {
	want := errors.New("bind denied")
	called := 0
	control := interfaceSocketControl("physical-fixture", true, func(fd, level, option int, value string) error {
		called++
		if fd != 42 || level != unix.SOL_SOCKET || option != unix.SO_BINDTODEVICE || value != "physical-fixture" {
			t.Fatal("incorrect device binding", fd, level, option, value)
		}
		return want
	})
	if err := control("tcp4", "192.0.2.1:443", fakeRawConn{}); !errors.Is(err, want) || called != 1 {
		t.Fatal("bind failure was not propagated", err, called)
	}
	if err := control("tcp4", "127.0.0.1:10808", fakeRawConn{}); err != nil || called != 1 {
		t.Fatal("loopback proxy was bound to external interface", err, called)
	}
	if err := control("tcp6", "[::1]:10808", fakeRawConn{}); err != nil || called != 1 {
		t.Fatal("IPv6 loopback proxy was bound to external interface", err, called)
	}
	if err := control("tcp4", "192.0.2.1:443", fakeRawConn{controlErr: syscall.EBADF}); !errors.Is(err, syscall.EBADF) {
		t.Fatal("raw socket failure was ignored", err)
	}
}

func TestInterfaceDialerAlsoBindsDNS(t *testing.T) {
	dialer, err := interfaceDialer("lo", "")
	if err != nil {
		t.Fatal(err)
	}
	if dialer.Control == nil || dialer.Resolver == nil || dialer.Resolver.Dial == nil || !dialer.Resolver.PreferGo {
		t.Fatal("interface dialer or DNS socket control missing")
	}
	called := false
	control := interfaceSocketControl("lo", false, func(_, _, _ int, _ string) error { called = true; return nil })
	if err := control("udp4", "127.0.0.53:53", fakeRawConn{}); err != nil || !called {
		t.Fatal("local DNS stub could escape the selected interface", err)
	}
	if _, err := interfaceDialer("ultra-missing-interface", ""); err == nil {
		t.Fatal("missing interface accepted")
	}
}
