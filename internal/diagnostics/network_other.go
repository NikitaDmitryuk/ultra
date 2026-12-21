//go:build !linux

package diagnostics

func interfaces() []Interface { return []Interface{} }

func startNetwork(string) (networkWindow, error) { return networkWindow{}, ErrInterfaceUnavailable }
