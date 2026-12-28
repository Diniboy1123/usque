package cmd

import (
	"net"
	"net/netip"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/tun/netstack"
)

// newTunnelNetstack builds a userspace WARP-like netstack with the given tunnel
// addresses and drains its TUN device so outbound packets do not block.
func newTunnelNetstack(t *testing.T, addrs ...string) *netstack.Net {
	t.Helper()
	var local []netip.Addr
	for _, a := range addrs {
		local = append(local, netip.MustParseAddr(a))
	}
	dev, tunNet, err := netstack.CreateNetTUN(local, []netip.Addr{netip.MustParseAddr("9.9.9.9")}, 1280)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		bufs := [][]byte{make([]byte, 4096)}
		sizes := make([]int, 1)
		for {
			if _, err := dev.Read(bufs, sizes, 0); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = dev.Close() })
	return tunNet
}

// The wildcard bind that listenUDP used by default fails on the netstack; binding
// the tunnel address must make sends succeed.
func TestListenTunnelUDPUsesTunnelAddress(t *testing.T) {
	tunNet := newTunnelNetstack(t, "172.16.0.2", "fd00::2")
	dst4 := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.1.1.1:53"))
	dst6 := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("[2606:4700:4700::1111]:53"))

	wild, err := tunNet.ListenUDPAddrPort(netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wild.WriteTo([]byte("x"), dst4); err == nil || !strings.Contains(err.Error(), "network is unreachable") {
		t.Fatalf("wildcard bind: WriteTo error = %v, want network is unreachable", err)
	}
	_ = wild.Close()

	for _, tc := range []struct {
		network string
		want    netip.Addr
		dst     *net.UDPAddr
	}{
		{"udp4", netip.MustParseAddr("172.16.0.2"), dst4},
		{"udp6", netip.MustParseAddr("fd00::2"), dst6},
	} {
		pc, err := listenTunnelUDP(tunNet, []netip.Addr{
			netip.MustParseAddr("172.16.0.2"), netip.MustParseAddr("fd00::2"),
		}, tc.network)
		if err != nil {
			t.Fatalf("%s: %v", tc.network, err)
		}
		local, ok := pc.LocalAddr().(*net.UDPAddr)
		if !ok || local.AddrPort().Addr().Unmap() != tc.want {
			t.Fatalf("%s: LocalAddr = %v, want address %v", tc.network, pc.LocalAddr(), tc.want)
		}
		if _, err := pc.WriteTo([]byte("x"), tc.dst); err != nil {
			t.Fatalf("%s: WriteTo error = %v", tc.network, err)
		}
		_ = pc.Close()
	}
}

// A disabled tunnel family must fail with a named error instead of a socket that
// cannot send.
func TestListenTunnelUDPNoAddressForFamily(t *testing.T) {
	tunNet := newTunnelNetstack(t, "172.16.0.2")
	pc, err := listenTunnelUDP(tunNet, []netip.Addr{netip.MustParseAddr("172.16.0.2")}, "udp6")
	if err == nil {
		_ = pc.Close()
		t.Fatal("udp6: got a socket, want an error")
	}
	if !strings.Contains(err.Error(), "no tunnel udp6 address") {
		t.Fatalf("udp6 error = %v", err)
	}
}
