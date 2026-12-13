package internal

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// trackedPC counts closes to assert upstream sockets are released.
type trackedPC struct {
	net.PacketConn
	closed *atomic.Int32
	once   sync.Once
}

func (t *trackedPC) Close() error {
	t.once.Do(func() { t.closed.Add(1) })
	return t.PacketConn.Close()
}

type proxyFixture struct {
	addr   string // host:port of the SOCKS5 listener
	opened atomic.Int32
	closed atomic.Int32
	srv    *SOCKS5Server
}

type proxyOpts struct {
	bind       string // default 127.0.0.1
	user, pass string
	udpTimeout time.Duration
	listenErr  func() error // injected ListenUDP failure
	resolver   *TunnelDNSResolver
}

func freePort(t *testing.T, bind string) string {
	t.Helper()
	l, err := net.Listen("tcp", net.JoinHostPort(bind, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", bind, err)
	}
	defer func() { _ = l.Close() }()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

func newProxy(t *testing.T, o proxyOpts) *proxyFixture {
	t.Helper()
	if o.bind == "" {
		o.bind = "127.0.0.1"
	}
	f := &proxyFixture{}
	f.addr = net.JoinHostPort(o.bind, freePort(t, o.bind))
	var d net.Dialer
	srv, err := NewSOCKS5Server(SOCKS5Config{
		Addr: f.addr, Username: o.user, Password: o.pass, UDPTimeout: o.udpTimeout,
		Resolver: o.resolver,
		DialTCP:  func(ctx context.Context, n, a string) (net.Conn, error) { return d.DialContext(ctx, n, a) },
		ListenUDP: func(ctx context.Context, network string) (net.PacketConn, error) {
			if o.listenErr != nil {
				if err := o.listenErr(); err != nil {
					return nil, err
				}
			}
			host := "127.0.0.1"
			if network == "udp6" {
				host = "::1"
			}
			pc, err := net.ListenPacket(network, net.JoinHostPort(host, "0"))
			if err != nil {
				return nil, err
			}
			f.opened.Add(1)
			return &trackedPC{PacketConn: pc, closed: &f.closed}, nil
		},
		Logger: log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	f.srv = srv
	go func() { _ = srv.Start() }() // Start lingers ~3s after Close (runnergroup); don't wait for it
	t.Cleanup(func() { _ = srv.Close() })
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.Dial("tcp", f.addr)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("proxy never came up: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return f
}

func (f *proxyFixture) registered() int {
	f.srv.udp.mu.Lock()
	defer f.srv.udp.mu.Unlock()
	n := 0
	for _, l := range f.srv.udp.byIP {
		n += len(l)
	}
	return n
}

// waitFor polls cond for up to 2s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type udpPeer struct {
	pc net.PacketConn
}

func newPeer(t *testing.T, network, host string, h func(pc net.PacketConn, b []byte, from net.Addr)) *udpPeer {
	t.Helper()
	pc, err := net.ListenPacket(network, net.JoinHostPort(host, "0"))
	if err != nil {
		t.Skipf("cannot listen %s on %s: %v", network, host, err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		b := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			h(pc, append([]byte(nil), b[:n]...), from)
		}
	}()
	return &udpPeer{pc: pc}
}

func echoPeer(t *testing.T) *udpPeer {
	return newPeer(t, "udp4", "127.0.0.1", func(pc net.PacketConn, b []byte, from net.Addr) { _, _ = pc.WriteTo(b, from) })
}

func (p *udpPeer) addr() string { return p.pc.LocalAddr().String() }

// Raw SOCKS5 client, independent of the code under test.

type socksClient struct {
	t   *testing.T
	tcp net.Conn
	udp *net.UDPConn
	bnd *net.UDPAddr
}

func encodeAddr(t *testing.T, hp string) []byte {
	t.Helper()
	h, p, err := net.SplitHostPort(hp)
	if err != nil {
		t.Fatal(err)
	}
	pn, _ := strconv.Atoi(p)
	var b []byte
	if ip := net.ParseIP(h); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			b = append([]byte{1}, v4...)
		} else {
			b = append([]byte{4}, ip.To16()...)
		}
	} else {
		b = append([]byte{3, byte(len(h))}, h...)
	}
	return binary.BigEndian.AppendUint16(b, uint16(pn))
}

func (f *proxyFixture) handshake(t *testing.T, user, pass string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", f.addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	method := byte(0)
	if user != "" {
		method = 2
	}
	_, _ = c.Write([]byte{5, 1, method})
	r := make([]byte, 2)
	if _, err := io.ReadFull(c, r); err != nil || r[1] != method {
		t.Fatalf("method negotiation: %v %v", r, err)
	}
	if user != "" {
		m := append([]byte{1, byte(len(user))}, user...)
		m = append(append(m, byte(len(pass))), pass...)
		_, _ = c.Write(m)
		_, _ = io.ReadFull(c, r)
		if r[1] != 0 {
			t.Fatalf("auth rejected")
		}
	}
	return c
}

type assocReply struct {
	rep byte
	bnd *net.UDPAddr
}

func readReply(t *testing.T, c net.Conn) assocReply {
	t.Helper()
	h := make([]byte, 4)
	if _, err := io.ReadFull(c, h); err != nil {
		t.Fatalf("read reply: %v", err)
	}
	var ip net.IP
	switch h[3] {
	case 1:
		ip = make(net.IP, 4)
	case 4:
		ip = make(net.IP, 16)
	default:
		t.Fatalf("reply ATYP %d", h[3])
	}
	_, _ = io.ReadFull(c, ip)
	p := make([]byte, 2)
	_, _ = io.ReadFull(c, p)
	return assocReply{h[1], &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(p))}}
}

// associate sends UDP ASSOCIATE declaring `declared`; local nil means a fresh loopback socket.
func (f *proxyFixture) associate(t *testing.T, declared string, local *net.UDPConn) *socksClient {
	t.Helper()
	return f.associateAuth(t, declared, local, "", "")
}

func (f *proxyFixture) associateAuth(t *testing.T, declared string, local *net.UDPConn, user, pass string) *socksClient {
	t.Helper()
	c := f.handshake(t, user, pass)
	_, _ = c.Write(append([]byte{5, 3, 0}, encodeAddr(t, declared)...))
	rep := readReply(t, c)
	if rep.rep != 0 {
		t.Fatalf("UDP ASSOCIATE refused: code %d", rep.rep)
	}
	if rep.bnd.IP.IsUnspecified() {
		h, _, _ := net.SplitHostPort(f.addr)
		rep.bnd.IP = net.ParseIP(h)
	}
	if local == nil {
		var err error
		local, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = local.Close() })
	return &socksClient{t: t, tcp: c, udp: local, bnd: rep.bnd}
}

func (c *socksClient) send(dst string, payload []byte) {
	c.sendFrag(dst, payload, 0)
}

func (c *socksClient) sendFrag(dst string, payload []byte, frag byte) {
	b := append([]byte{0, 0, frag}, encodeAddr(c.t, dst)...)
	if _, err := c.udp.WriteToUDP(append(b, payload...), c.bnd); err != nil {
		c.t.Fatalf("send: %v", err)
	}
}

type reply struct {
	src     string
	atyp    byte
	payload []byte
}

func (c *socksClient) recv(d time.Duration) (reply, bool) {
	_ = c.udp.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 70000)
	n, from, err := c.udp.ReadFromUDP(buf)
	if err != nil {
		return reply{}, false
	}
	if from.Port != c.bnd.Port {
		c.t.Errorf("reply came from %s, not the advertised BND.PORT %d", from, c.bnd.Port)
	}
	b := buf[:n]
	r := reply{atyp: b[3]}
	var off int
	switch b[3] {
	case 1:
		r.src, off = net.IP(b[4:8]).String(), 8
	case 4:
		r.src, off = net.IP(b[4:20]).String(), 20
	default:
		c.t.Fatalf("reply with ATYP %d; relays must report the peer's IP", b[3])
	}
	r.src = net.JoinHostPort(r.src, strconv.Itoa(int(binary.BigEndian.Uint16(b[off:]))))
	r.payload = b[off+2:]
	return r, true
}

func (c *socksClient) expectEcho(dst string, payload []byte) {
	c.t.Helper()
	c.send(dst, payload)
	r, ok := c.recv(2 * time.Second)
	if !ok {
		c.t.Fatalf("no reply from %s", dst)
	}
	if !bytes.Equal(r.payload, payload) {
		c.t.Fatalf("payload mismatch: got %d bytes want %d", len(r.payload), len(payload))
	}
}

func (c *socksClient) expectSilence(d time.Duration, why string) {
	c.t.Helper()
	if r, ok := c.recv(d); ok {
		c.t.Fatalf("unexpected datagram (%s): %q from %s", why, r.payload, r.src)
	}
}

// Clients declare all kinds of addresses in the request; none may break the association.
func TestUDPAssociate_DeclaredAddressVariants(t *testing.T) {
	cases := []struct {
		name     string
		declared func(local *net.UDPConn) string
	}{
		{"unspecified v4 port 0 (sing-box, mihomo, libtorrent)", func(*net.UDPConn) string { return "0.0.0.0:0" }},
		{"unspecified v6 port 0", func(*net.UDPConn) string { return "[::]:0" }},
		{"exact local UDP address (curl-style)", func(l *net.UDPConn) string { return l.LocalAddr().String() }},
		{"right port, wrong IP (client behind NAT/container)", func(l *net.UDPConn) string {
			return net.JoinHostPort("10.255.255.1", strconv.Itoa(l.LocalAddr().(*net.UDPAddr).Port))
		}},
		{"wrong port, right IP (port-translating NAT)", func(*net.UDPConn) string { return "127.0.0.1:9" }},
		{"domain with port 0", func(*net.UDPConn) string { return "client.invalid:0" }},
	}
	f := newProxy(t, proxyOpts{})
	peer := echoPeer(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			local, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			c := f.associate(t, tc.declared(local), local)
			c.expectEcho(peer.addr(), []byte("hello "+tc.name))
		})
	}
}

// The first datagram, sent right after the reply, must not be lost.
func TestUDPAssociate_FirstDatagramImmediatelyAfterReply(t *testing.T) {
	f := newProxy(t, proxyOpts{})
	peer := echoPeer(t)
	for i := 0; i < 100; i++ {
		c := f.associate(t, "0.0.0.0:0", nil)
		c.expectEcho(peer.addr(), fmt.Append(nil, "first-", i))
		_ = c.tcp.Close()
		_ = c.udp.Close()
	}
}

func TestUDPRelay_RepliesCarryPeerIPNotDomain(t *testing.T) {
	f := newProxy(t, proxyOpts{})
	peer := echoPeer(t)
	_, port, _ := net.SplitHostPort(peer.addr())
	c := f.associate(t, "0.0.0.0:0", nil)
	c.send("localhost:"+port, []byte("x"))
	r, ok := c.recv(2 * time.Second)
	if !ok {
		t.Fatal("no reply for domain destination")
	}
	if r.src != peer.addr() && r.src != "[::1]:"+port {
		t.Fatalf("reply source = %s, want the peer's IP:port (%s)", r.src, peer.addr())
	}
}

// A peer may reply from a different port than the one contacted.
func TestUDPRelay_FullCone(t *testing.T) {
	side, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = side.Close() }()
	front := newPeer(t, "udp4", "127.0.0.1", func(_ net.PacketConn, b []byte, from net.Addr) { _, _ = side.WriteTo(b, from) })
	f := newProxy(t, proxyOpts{})
	c := f.associate(t, "0.0.0.0:0", nil)
	c.send(front.addr(), []byte("cone"))
	r, ok := c.recv(2 * time.Second)
	if !ok {
		t.Fatal("reply from a different peer port was dropped")
	}
	if r.src != side.LocalAddr().String() || string(r.payload) != "cone" {
		t.Fatalf("got %q from %s, want cone from %s", r.payload, r.src, side.LocalAddr())
	}
}

// Many destinations share one upstream socket.
func TestUDPRelay_ManyDestinationsShareOneUpstreamSocket(t *testing.T) {
	const n = 700
	f := newProxy(t, proxyOpts{})
	var peers []string
	for i := 0; i < n; i++ {
		peers = append(peers, echoPeer(t).addr())
	}
	c := f.associate(t, "0.0.0.0:0", nil)
	got := map[string]bool{}
	for start := 0; start < n; start += 50 { // in batches so the test's receive buffer doesn't overflow
		for i := start; i < start+50; i++ {
			c.send(peers[i], []byte(peers[i]))
		}
		for range 50 {
			r, ok := c.recv(2 * time.Second)
			if !ok {
				t.Fatalf("lost reply after %d distinct destinations", len(got))
			}
			if string(r.payload) != r.src {
				t.Fatalf("reply %q attributed to %s", r.payload, r.src)
			}
			got[r.src] = true
		}
	}
	if len(got) != n {
		t.Fatalf("heard from %d/%d destinations", len(got), n)
	}
	if o := f.opened.Load(); o != 1 {
		t.Fatalf("opened %d upstream sockets for one association talking to IPv4 peers, want 1", o)
	}
}

func TestUDPRelay_SourcePortStablePerAssociation(t *testing.T) {
	seen := make(chan string, 8)
	p := newPeer(t, "udp4", "127.0.0.1", func(pc net.PacketConn, b []byte, from net.Addr) {
		seen <- from.String()
		_, _ = pc.WriteTo(b, from)
	})
	f := newProxy(t, proxyOpts{})
	c := f.associate(t, "0.0.0.0:0", nil)
	c.expectEcho(p.addr(), []byte("1"))
	c.expectEcho(p.addr(), []byte("2"))
	a, b := <-seen, <-seen
	if a != b {
		t.Fatalf("peer saw source %s then %s; NAT mapping must be stable (uTP/DHT depend on it)", a, b)
	}
	c2 := f.associate(t, "0.0.0.0:0", nil)
	c2.expectEcho(p.addr(), []byte("3"))
	if other := <-seen; other == a {
		t.Fatalf("two associations share upstream source %s", a)
	}
}

func TestUDPAssociate_TwoAssociationsFromOneHostAreIsolated(t *testing.T) {
	f := newProxy(t, proxyOpts{})
	peer := echoPeer(t)
	a := f.associate(t, "0.0.0.0:0", nil)
	b := f.associate(t, "0.0.0.0:0", nil)
	a.expectEcho(peer.addr(), []byte("from-A"))
	b.expectEcho(peer.addr(), []byte("from-B"))
	a.expectEcho(peer.addr(), []byte("from-A-again"))
	a.expectSilence(150*time.Millisecond, "A must not see B's traffic")
	b.expectSilence(150*time.Millisecond, "B must not see A's traffic")
}

func TestUDPAssociate_ClosingControlConnectionTearsEverythingDown(t *testing.T) {
	f := newProxy(t, proxyOpts{})
	peer := echoPeer(t)
	c := f.associate(t, "0.0.0.0:0", nil)
	c.expectEcho(peer.addr(), []byte("up"))
	if f.registered() != 1 {
		t.Fatalf("registered = %d, want 1", f.registered())
	}
	_ = c.tcp.Close()
	waitFor(t, "association removal", func() bool { return f.registered() == 0 })
	waitFor(t, "upstream socket release", func() bool { return f.closed.Load() == f.opened.Load() })
	c.send(peer.addr(), []byte("after close"))
	c.expectSilence(200*time.Millisecond, "relay must stop with the TCP connection")
}

func TestUDPRelay_UnassociatedSourceIsIgnored(t *testing.T) {
	f := newProxy(t, proxyOpts{})
	peer := echoPeer(t)
	live := f.associate(t, "0.0.0.0:0", nil)
	live.expectEcho(peer.addr(), []byte("bound"))

	stranger, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stranger.Close() }()
	intruder := &socksClient{t: t, udp: stranger, bnd: live.bnd}
	intruder.send(peer.addr(), []byte("let me in"))
	intruder.expectSilence(200*time.Millisecond, "second unbound source on a fully bound association")
	live.expectEcho(peer.addr(), []byte("still fine"))
	if o := f.opened.Load(); o != 1 {
		t.Fatalf("stranger caused an upstream socket (%d opened)", o)
	}
}

func TestUDPRelay_BadFramesDoNotDisturbTheRelay(t *testing.T) {
	f := newProxy(t, proxyOpts{})
	peer := echoPeer(t)
	c := f.associate(t, "0.0.0.0:0", nil)
	good := append([]byte{0, 0, 0}, encodeAddr(t, peer.addr())...)
	garbage := [][]byte{
		{},                              // empty
		{0, 0},                          // short header
		{0, 0, 0, 1, 127},               // truncated IPv4
		{0, 0, 0, 4, 1, 2, 3},           // truncated IPv6
		{0, 0, 0, 3},                    // domain without length
		{0, 0, 0, 3, 0, 0, 80},          // zero-length domain
		{0, 0, 0, 3, 200, 'a'},          // domain longer than frame
		{0, 0, 0, 9, 1, 2, 3, 4, 0, 80}, // unknown ATYP
		good[:len(good)-1],              // address missing last port byte
	}
	for _, g := range garbage {
		_, _ = c.udp.WriteToUDP(g, c.bnd)
	}
	c.expectSilence(150*time.Millisecond, "garbage must not be answered")
	c.expectEcho(peer.addr(), []byte("alive"))
}

func TestUDPRelay_FragmentedDatagramsAreDroppedNotForwarded(t *testing.T) {
	var hits atomic.Int32
	p := newPeer(t, "udp4", "127.0.0.1", func(pc net.PacketConn, b []byte, from net.Addr) {
		hits.Add(1)
		_, _ = pc.WriteTo(b, from)
	})
	f := newProxy(t, proxyOpts{})
	c := f.associate(t, "0.0.0.0:0", nil)
	c.sendFrag(p.addr(), []byte("frag"), 1)
	c.sendFrag(p.addr(), []byte("frag"), 0x80)
	c.expectSilence(200*time.Millisecond, "FRAG != 0")
	c.expectEcho(p.addr(), []byte("whole"))
	if hits.Load() != 1 {
		t.Fatalf("peer received %d datagrams, want only the unfragmented one", hits.Load())
	}
}

func TestUDPRelay_PayloadSizes(t *testing.T) {
	f := newProxy(t, proxyOpts{})
	peer := echoPeer(t)
	c := f.associate(t, "0.0.0.0:0", nil)
	for _, n := range []int{0, 1, 508, 1200, 1472, 8192, 60000} {
		p := bytes.Repeat([]byte{byte(n)}, n)
		c.send(peer.addr(), p)
		r, ok := c.recv(2 * time.Second)
		if !ok {
			t.Fatalf("size %d: no reply", n)
		}
		if !bytes.Equal(r.payload, p) {
			t.Fatalf("size %d: got %d bytes", n, len(r.payload))
		}
	}
}

func TestUDPRelay_IPv6Destination(t *testing.T) {
	p := newPeer(t, "udp6", "::1", func(pc net.PacketConn, b []byte, from net.Addr) { _, _ = pc.WriteTo(b, from) })
	f := newProxy(t, proxyOpts{})
	c := f.associate(t, "0.0.0.0:0", nil)
	c.expectEcho(p.addr(), []byte("v6"))
	if r := f.opened.Load(); r != 1 {
		t.Fatalf("opened %d sockets", r)
	}
	v4 := echoPeer(t)
	c.expectEcho(v4.addr(), []byte("v4"))
	c.expectEcho(p.addr(), []byte("v6 again"))
	if r := f.opened.Load(); r != 2 {
		t.Fatalf("opened %d sockets, want one per family", r)
	}
}

func TestUDPAssociate_UserPasswordAuth(t *testing.T) {
	f := newProxy(t, proxyOpts{user: "u", pass: "p"})
	peer := echoPeer(t)
	c := f.associateAuth(t, "0.0.0.0:0", nil, "u", "p")
	c.expectEcho(peer.addr(), []byte("authed"))

	bad, err := net.Dial("tcp", f.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bad.Close() }()
	_ = bad.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = bad.Write([]byte{5, 1, 2})
	_, _ = io.ReadFull(bad, make([]byte, 2))
	_, _ = bad.Write([]byte{1, 1, 'u', 1, 'x'})
	r := make([]byte, 2)
	_, _ = io.ReadFull(bad, r)
	if r[1] == 0 {
		t.Fatal("wrong password accepted")
	}
	if f.registered() != 1 {
		t.Fatalf("registered = %d", f.registered())
	}
}

// BND.ADDR is a plain IPv4 address on a dual-stack listener.
func TestUDPAssociate_DualStackListenerAdvertisesPlainIPv4(t *testing.T) {
	f := newProxy(t, proxyOpts{bind: "::"})
	if _, err := net.Dial("tcp4", "127.0.0.1:"+portOf(f.addr)); err != nil {
		t.Skip("listener is not dual-stack here")
	}
	peer := echoPeer(t)
	f.addr = "127.0.0.1:" + portOf(f.addr)
	c := f.handshake(t, "", "")
	_, _ = c.Write(append([]byte{5, 3, 0}, encodeAddr(t, "0.0.0.0:0")...))
	rep := readReply(t, c)
	if rep.bnd.IP.To4() == nil || len(rep.bnd.IP) != 4 {
		t.Fatalf("BND.ADDR = %v (%d bytes); want a 4-byte IPv4", rep.bnd.IP, len(rep.bnd.IP))
	}
	local, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	defer func() { _ = local.Close() }()
	cl := &socksClient{t: t, tcp: c, udp: local, bnd: rep.bnd}
	cl.expectEcho(peer.addr(), []byte("dual"))
}

func portOf(hp string) string { _, p, _ := net.SplitHostPort(hp); return p }

func TestUDPRelay_IdleUpstreamClosedAndRecreated(t *testing.T) {
	var gate atomic.Bool // peer goes quiet when true
	p := newPeer(t, "udp4", "127.0.0.1", func(pc net.PacketConn, b []byte, from net.Addr) {
		if !gate.Load() {
			_, _ = pc.WriteTo(b, from)
		}
	})
	f := newProxy(t, proxyOpts{udpTimeout: 300 * time.Millisecond})
	c := f.associate(t, "0.0.0.0:0", nil)
	c.expectEcho(p.addr(), []byte("one"))

	// Outbound-only traffic keeps the socket alive.
	gate.Store(true)
	for i := 0; i < 8; i++ {
		c.send(p.addr(), []byte("talking"))
		time.Sleep(100 * time.Millisecond)
	}
	if f.closed.Load() != 0 {
		t.Fatalf("upstream closed while client was actively sending")
	}
	gate.Store(false)

	// Truly idle: the socket closes, the association stays, the next datagram reopens it.
	waitFor(t, "idle upstream close", func() bool { return f.closed.Load() == 1 })
	if f.registered() != 1 {
		t.Fatal("association must outlive its idle upstream socket")
	}
	c.expectEcho(p.addr(), []byte("two"))
	if o := f.opened.Load(); o != 2 {
		t.Fatalf("opened = %d, want 2", o)
	}
}

func TestUDPRelay_UpstreamOpenFailureIsNotFatal(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	f := newProxy(t, proxyOpts{listenErr: func() error {
		if fail.Load() {
			return fmt.Errorf("tunnel down")
		}
		return nil
	}})
	peer := echoPeer(t)
	c := f.associate(t, "0.0.0.0:0", nil)
	c.send(peer.addr(), []byte("lost"))
	c.expectSilence(150*time.Millisecond, "tunnel down")
	fail.Store(false)
	c.expectEcho(peer.addr(), []byte("recovered"))
}

func TestUDPRelay_DomainDestinations(t *testing.T) {
	// No Resolver configured: falls back to the system resolver.
	f := newProxy(t, proxyOpts{})
	peer := echoPeer(t)
	_, port, _ := net.SplitHostPort(peer.addr())
	c := f.associate(t, "0.0.0.0:0", nil)
	c.expectEcho("localhost:"+port, []byte("by name"))
	c.expectEcho("localhost:"+port, []byte("by name, cached"))

	c.send("does-not-exist.invalid:"+port, []byte("nx"))
	c.expectSilence(150*time.Millisecond, "NXDOMAIN")
	c.expectEcho(peer.addr(), []byte("still alive"))
}

func TestUDPRelay_ConcurrentAssociationsUnderLoad(t *testing.T) {
	f := newProxy(t, proxyOpts{})
	peer := echoPeer(t)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		c := f.associate(t, "0.0.0.0:0", nil)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				want := fmt.Appendf(nil, "%p-%d", c, j)
				c.send(peer.addr(), want)
				r, ok := c.recv(2 * time.Second)
				if !ok || !bytes.Equal(r.payload, want) {
					errs <- fmt.Errorf("assoc %p round %d: ok=%v got %q want %q", c, j, ok, r.payload, want)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestParseUDPFrame(t *testing.T) {
	ok := []struct {
		name    string
		frame   []byte
		ip      string
		domain  string
		port    uint16
		payload string
	}{
		{"ipv4", []byte{0, 0, 0, 1, 1, 2, 3, 4, 0x1f, 0x90, 'h', 'i'}, "1.2.3.4", "", 8080, "hi"},
		{"ipv6", append(append([]byte{0, 0, 0, 4}, net.ParseIP("2001:db8::1").To16()...), 0, 53, 'x'), "2001:db8::1", "", 53, "x"},
		{"v4-mapped v6 is unmapped", append(append([]byte{0, 0, 0, 4}, net.ParseIP("::ffff:9.9.9.9").To16()...), 0, 53), "9.9.9.9", "", 53, ""},
		{"domain", append(append([]byte{0, 0, 0, 3, 3}, "a.b"...), 0, 80, 'z'), "", "a.b", 80, "z"},
		{"empty payload", []byte{0, 0, 0, 1, 1, 1, 1, 1, 0, 1}, "1.1.1.1", "", 1, ""},
	}
	for _, tc := range ok {
		t.Run(tc.name, func(t *testing.T) {
			d, err := parseUDPFrame(tc.frame)
			if err != nil {
				t.Fatal(err)
			}
			if tc.ip != "" && d.ip != netip.MustParseAddr(tc.ip) || d.domain != tc.domain || d.port != tc.port || string(d.payload) != tc.payload {
				t.Fatalf("got %+v", d)
			}
		})
	}
	t.Run("every truncation of every valid frame is rejected without panic", func(t *testing.T) {
		for _, tc := range ok {
			hdrLen := len(tc.frame) - len(tc.payload)
			for n := 0; n < hdrLen; n++ {
				if _, err := parseUDPFrame(tc.frame[:n]); err == nil {
					t.Errorf("%s truncated to %d bytes accepted", tc.name, n)
				}
			}
		}
	})
	if _, err := parseUDPFrame([]byte{0, 0, 1, 1, 1, 2, 3, 4, 0, 80}); err != errFragment {
		t.Fatalf("FRAG=1: err=%v, want errFragment", err)
	}
}

func TestFrameHeaderRoundTrip(t *testing.T) {
	for _, s := range []string{"1.2.3.4:5", "[2001:db8::7]:65535", "[::ffff:10.0.0.1]:80"} {
		src := netip.MustParseAddrPort(s)
		buf := make([]byte, udpFrameHdrMax+3)
		copy(buf[udpFrameHdrMax:], "abc")
		start := frameHeader(buf, src, udpFrameHdrMax)
		d, err := parseUDPFrame(buf[start:])
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		want := netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		if netip.AddrPortFrom(d.ip, d.port) != want || string(d.payload) != "abc" {
			t.Fatalf("%s: round trip gave %v %q", s, netip.AddrPortFrom(d.ip, d.port), d.payload)
		}
	}
}

func TestRegistryLookup(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.7")
	mk := func(declared uint16) *udpAssoc { return &udpAssoc{peerIP: ip, declaredPort: declared} }
	ap := func(p uint16) netip.AddrPort { return netip.AddrPortFrom(ip, p) }

	t.Run("exact learned source wins over unbound ones", func(t *testing.T) {
		var r udpRegistry
		a, b := mk(0), mk(0)
		r.add(a)
		r.add(b)
		if r.lookup(ap(1000)) != a || r.lookup(ap(2000)) != b {
			t.Fatal("unbound associations should be claimed oldest first")
		}
		if r.lookup(ap(2000)) != b || r.lookup(ap(1000)) != a {
			t.Fatal("learned sources must stay attached")
		}
		if r.lookup(ap(3000)) != nil {
			t.Fatal("third source must not hijack a bound association")
		}
	})
	t.Run("declared port is preferred over age", func(t *testing.T) {
		var r udpRegistry
		a, b := mk(0), mk(5000)
		r.add(a)
		r.add(b)
		if r.lookup(ap(5000)) != b {
			t.Fatal("declared port ignored")
		}
	})
	t.Run("other IPs never match", func(t *testing.T) {
		var r udpRegistry
		r.add(mk(0))
		if r.lookup(netip.MustParseAddrPort("192.0.2.8:1")) != nil {
			t.Fatal("matched foreign IP")
		}
	})
	t.Run("v4-mapped source matches", func(t *testing.T) {
		var r udpRegistry
		a := mk(0)
		r.add(a)
		if r.lookup(netip.MustParseAddrPort("[::ffff:192.0.2.7]:1")) != a {
			t.Fatal("mapped address not unmapped")
		}
	})
	t.Run("remove frees the slot", func(t *testing.T) {
		var r udpRegistry
		a := mk(0)
		r.add(a)
		r.remove(a)
		if r.lookup(ap(1)) != nil || len(r.byIP) != 0 {
			t.Fatal("stale entry")
		}
	})
}

// Closed associations leave no goroutines, sockets or memory behind.
func TestUDPAssociate_NoLeaksAcrossManyAssociations(t *testing.T) {
	f := newProxy(t, proxyOpts{}) // no idle timeout, only closing the TCP connection cleans up
	v4 := echoPeer(t)
	_, port, _ := net.SplitHostPort(v4.addr())
	v6 := newPeer(t, "udp6", "::1", func(pc net.PacketConn, b []byte, from net.Addr) { _, _ = pc.WriteTo(b, from) })

	settle := func() (int, uint64) {
		for i := 0; i < 5; i++ {
			runtime.GC()
			time.Sleep(20 * time.Millisecond)
		}
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return runtime.NumGoroutine(), m.HeapInuse
	}
	round := func(n int) {
		for i := 0; i < n; i++ {
			c := f.associate(t, "0.0.0.0:0", nil)
			c.expectEcho(v4.addr(), []byte("a"))
			c.expectEcho("localhost:"+port, []byte("b"))
			c.expectEcho(v6.addr(), []byte("c"))
			_ = c.tcp.Close()
			_ = c.udp.Close()
		}
	}
	round(20) // warm pools, resolver, runtime
	waitFor(t, "warmup teardown", func() bool { return f.registered() == 0 })
	g0, h0 := settle()

	round(300)
	waitFor(t, "association teardown", func() bool { return f.registered() == 0 })
	waitFor(t, "upstream sockets closed", func() bool { return f.opened.Load() == f.closed.Load() })
	waitFor(t, "goroutines back to baseline", func() bool { g, _ := settle(); return g <= g0+2 })
	_, h1 := settle()
	if h1 > h0+8<<20 { // a leak of 300 associations would be ~40 MiB
		t.Fatalf("heap grew %d KiB across 300 closed associations", (h1-h0)>>10)
	}
}
