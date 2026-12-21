package diagnostics

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

func validInterfaceName(name string) bool {
	if len(name) == 0 || len(name) > 15 || name == "." || name == ".." {
		return false
	}
	for _, ch := range name {
		if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') &&
			(ch < '0' || ch > '9') && !strings.ContainsRune("_.-", ch) {
			return false
		}
	}
	return true
}

func interfaces() []Interface {
	result := []Interface{}
	list, err := net.Interfaces()
	if err != nil {
		return result
	}
	for _, iface := range list {
		if !validInterfaceName(iface.Name) {
			continue
		}
		state := "unknown"
		raw, err := os.ReadFile(filepath.Join("/sys/class/net", iface.Name, "operstate"))
		if err == nil {
			switch value := strings.TrimSpace(string(raw)); value {
			case "up", "down", "dormant", "lowerlayerdown", "testing", "notpresent":
				state = value
			}
		}
		result = append(result, Interface{Name: iface.Name, State: state})
	}
	slices.SortFunc(result, func(a, b Interface) int { return strings.Compare(a.Name, b.Name) })
	return result
}

func startNetwork(name string) (networkWindow, error) {
	if !validInterfaceName(name) {
		return networkWindow{}, ErrInterfaceUnavailable
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return networkWindow{}, ErrInterfaceUnavailable
	}
	read := func() (networkCounters, error) {
		current, err := net.InterfaceByIndex(iface.Index)
		if err != nil || current.Name != name {
			return networkCounters{}, ErrInterfaceUnavailable
		}
		return readCounters(name)
	}
	first, err := read()
	if err != nil {
		return networkWindow{}, err
	}
	return networkWindow{
		name: name, read: read,
		initial: networkSample{At: time.Now().UTC(), networkCounters: first},
	}, nil
}

func readCounters(name string) (networkCounters, error) {
	file, err := os.Open("/proc/net/dev")
	if err != nil {
		return networkCounters{}, ErrInterfaceUnavailable
	}
	defer func() { _ = file.Close() }()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		iface, raw, found := strings.Cut(scanner.Text(), ":")
		if !found || strings.TrimSpace(iface) != name {
			continue
		}
		values := strings.Fields(raw)
		if len(values) < 16 {
			break
		}
		rx, rxErr := strconv.ParseUint(values[0], 10, 64)
		tx, txErr := strconv.ParseUint(values[8], 10, 64)
		if rxErr == nil && txErr == nil {
			return networkCounters{RX: rx, TX: tx}, nil
		}
		break
	}
	return networkCounters{}, ErrInterfaceUnavailable
}
