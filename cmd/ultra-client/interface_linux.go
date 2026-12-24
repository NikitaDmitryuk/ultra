//go:build linux

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// Xray's default dialer logs socket option failures and continues. For explicit
// interface mode use a dialer whose bind error aborts TCP/UDP creation instead.
func installInterfaceDialer(name, dnsServer string) error {
	if name == "" {
		if dnsServer != "" {
			return fmt.Errorf("explicit DNS server requires an outbound interface")
		}
		return nil
	}
	if _, err := net.InterfaceByName(name); err != nil {
		return fmt.Errorf("outbound interface is unavailable: %w", err)
	}
	if dnsServer != "" {
		if err := validateDNSServer(dnsServer); err != nil {
			return err
		}
	} else {
		var err error
		dnsServer, err = discoverBoundDNSServer("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf")
		if err != nil {
			return err
		}
	}
	// Xray's localhost DNS client calls net.LookupIP directly. Replace the
	// process resolver before starting the core so this path cannot escape via
	// the OS stub or cgo resolver either.
	dialer := &boundSystemDialer{name: name, dnsServer: dnsServer}
	net.DefaultResolver = dialer.resolver()
	internet.UseAlternativeSystemDialer(dialer)
	return nil
}

// discoverBoundDNSServer selects an upstream resolver for sockets bound to a
// physical interface. /etc/resolv.conf can point at a loopback stub such as
// systemd-resolved; that stub is unreachable when SO_BINDTODEVICE is set to a
// physical NIC. In that case, use systemd-resolved's upstream resolv.conf.
func discoverBoundDNSServer(resolvConf, systemdUpstream string) (string, error) {
	if servers, err := readNameServers(resolvConf); err == nil {
		for _, server := range servers {
			if ip := net.ParseIP(server); ip != nil && !ip.IsLoopback() {
				return net.JoinHostPort(ip.String(), "53"), nil
			}
		}
	}
	if servers, err := readNameServers(systemdUpstream); err == nil {
		for _, server := range servers {
			if ip := net.ParseIP(server); ip != nil && !ip.IsLoopback() {
				return net.JoinHostPort(ip.String(), "53"), nil
			}
		}
	}
	return "", fmt.Errorf("interface-bound client has no non-loopback DNS resolver; specify -dns-server IP:port")
}

func readNameServers(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var servers []string
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.SplitN(line, "#", 2)[0])
		if len(fields) == 2 && fields[0] == "nameserver" {
			servers = append(servers, fields[1])
		}
	}
	return servers, nil
}

type boundSystemDialer struct {
	name      string
	dnsServer string
}

func (d *boundSystemDialer) resolver() *net.Resolver {
	return newBoundResolver(d.name, d.dnsServer)
}

func (d *boundSystemDialer) DestIpAddress() xnet.IP { return nil }

func (d *boundSystemDialer) Dial(
	ctx context.Context,
	source xnet.Address,
	destination xnet.Destination,
	_ *internet.SocketConfig,
) (xnet.Conn, error) {
	control := boundSocketControl(d.name, unix.SetsockoptString)
	resolver := d.resolver()
	if destination.Network == xnet.Network_TCP {
		dialer := &net.Dialer{Timeout: 3 * time.Second, Control: control, Resolver: resolver}
		if source != nil && source != xnet.AnyIP {
			dialer.LocalAddr = &net.TCPAddr{IP: source.IP()}
		}
		return dialer.DialContext(ctx, "tcp", destination.NetAddr())
	}
	if destination.Network != xnet.Network_UDP {
		return nil, fmt.Errorf("interface mode supports only TCP and UDP sockets")
	}
	var address net.IP
	if destination.Address.Family().IsDomain() {
		addresses, err := resolver.LookupIPAddr(ctx, destination.Address.Domain())
		if err != nil {
			return nil, err
		}
		if len(addresses) == 0 {
			return nil, fmt.Errorf("outbound destination has no IP address")
		}
		address = addresses[0].IP
	} else {
		address = destination.Address.IP()
	}
	local := net.IPv4zero
	network := "udp4"
	if address.To4() == nil {
		local, network = net.IPv6zero, "udp6"
	}
	if source != nil && source != xnet.AnyIP {
		local = source.IP()
	}
	listen := &net.ListenConfig{Control: control}
	packet, err := listen.ListenPacket(ctx, network, (&net.UDPAddr{IP: local}).String())
	if err != nil {
		return nil, err
	}
	return &xnet.PacketConnWrapper{PacketConn: packet, Dest: &net.UDPAddr{IP: address, Port: int(destination.Port)}}, nil
}

func newBoundResolver(name, dnsServer string) *net.Resolver {
	dialer := &net.Dialer{Timeout: 3 * time.Second, Control: boundSocketControl(name, unix.SetsockoptString)}
	resolver := &net.Resolver{PreferGo: true, StrictErrors: true, Dial: dialer.DialContext}
	if dnsServer != "" {
		resolver.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, dnsServer)
		}
	}
	return resolver
}

func validateDNSServer(server string) error {
	host, port, err := net.SplitHostPort(server)
	if err != nil || net.ParseIP(host) == nil {
		return fmt.Errorf("DNS server must be a literal IP:port")
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return fmt.Errorf("DNS server port must be between 1 and 65535")
	}
	return nil
}

func boundSocketControl(name string, setOption func(int, int, int, string) error) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var bindErr error
		if err := raw.Control(func(fd uintptr) {
			bindErr = setOption(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, name)
		}); err != nil {
			return fmt.Errorf("cannot access outbound socket: %w", err)
		}
		if bindErr != nil {
			return fmt.Errorf("cannot bind outbound socket to interface: %w", bindErr)
		}
		return nil
	}
}
