package internal

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// ResolveEndpoint turns host:port into the ip:port form wireguard-go accepts.
// A hostname can resolve to several addresses, v6 sorts first and attempt
// picks the next one when the current address stops passing traffic.
func ResolveEndpoint(ctx context.Context, endpoint string, attempt uint32) (string, error) {
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", fmt.Errorf("invalid port in endpoint %q: %v", endpoint, err)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return netip.AddrPortFrom(ip.Unmap(), uint16(port)).String(), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return "", fmt.Errorf("resolving endpoint %q: %w", host, err)
	}
	var v6, v4 []netip.Addr
	for _, ip := range ips {
		ip = ip.Unmap()
		if !routable(ip, portStr) {
			continue
		}
		if ip.Is6() {
			v6 = append(v6, ip)
		} else {
			v4 = append(v4, ip)
		}
	}
	candidates := append(v6, v4...)
	if len(candidates) == 0 {
		return "", fmt.Errorf("no routable addresses for endpoint %q", host)
	}
	ip := candidates[attempt%uint32(len(candidates))]
	return netip.AddrPortFrom(ip, uint16(port)).String(), nil
}

// A udp dial sends no packets, it just asks the kernel for a route, so this
// weeds out v6 addresses on a v4 only network.
func routable(ip netip.Addr, port string) bool {
	c, err := net.DialTimeout("udp", net.JoinHostPort(ip.String(), port), time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}
