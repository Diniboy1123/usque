package internal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/txthinking/socks5"
)

const (
	// size of the largest SOCKS5 UDP header (IPv6 destination)
	udpFrameHdrMax = 22
	udpMaxDatagram = 65507

	udpResolveTTL      = 60 * time.Second
	udpResolveCacheMax = 512
)

// udpResolveSem limits concurrent domain lookups; datagrams are dropped when it is full.
const maxConcurrentUDPResolves = 64

var udpResolveSem = make(chan struct{}, maxConcurrentUDPResolves)

var udpBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, udpFrameHdrMax+udpMaxDatagram)
		return &b
	},
}

type udpRegistry struct {
	mu   sync.Mutex
	byIP map[netip.Addr][]*udpAssoc
}

func (r *udpRegistry) add(a *udpAssoc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.byIP == nil {
		r.byIP = make(map[netip.Addr][]*udpAssoc)
	}
	r.byIP[a.peerIP] = append(r.byIP[a.peerIP], a)
}

func (r *udpRegistry) remove(a *udpAssoc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.byIP[a.peerIP]
	for i, x := range l {
		if x == a {
			l = append(l[:i], l[i+1:]...)
			break
		}
	}
	if len(l) == 0 {
		delete(r.byIP, a.peerIP)
	} else {
		r.byIP[a.peerIP] = l
	}
}

// lookup returns the association a client datagram belongs to. Clients usually declare
// 0.0.0.0:0, so the UDP source port is learned from the first datagram.
func (r *udpRegistry) lookup(src netip.AddrPort) *udpAssoc {
	ip := src.Addr().Unmap()
	src = netip.AddrPortFrom(ip, src.Port())
	r.mu.Lock()
	defer r.mu.Unlock()
	l := r.byIP[ip]
	for _, a := range l {
		if a.client == src {
			return a
		}
	}
	for _, a := range l {
		if !a.client.IsValid() && a.declaredPort != 0 && a.declaredPort == src.Port() {
			a.client = src
			return a
		}
	}
	for _, a := range l {
		if !a.client.IsValid() {
			a.client = src
			return a
		}
	}
	return nil
}

type udpUpstream struct {
	pc       net.PacketConn
	lastUnix atomic.Int64 // UnixNano of the last datagram in either direction
}

type resolved struct {
	ip  netip.Addr
	exp time.Time
}

type udpAssoc struct {
	s            *SOCKS5Server
	peerIP       netip.Addr
	declaredPort uint16
	client       netip.AddrPort // guarded by udpRegistry.mu

	mu       sync.Mutex
	closed   bool
	up       [2]*udpUpstream // 0: udp4, 1: udp6
	resolved map[string]resolved
}

func (a *udpAssoc) close() {
	a.s.udp.remove(a)
	a.mu.Lock()
	a.closed = true
	ups := a.up
	a.up = [2]*udpUpstream{}
	a.mu.Unlock()
	for _, u := range ups {
		if u != nil {
			_ = u.pc.Close()
		}
	}
}

func (a *udpAssoc) upstream(v6 bool) (*udpUpstream, error) {
	i, network := 0, "udp4"
	if v6 {
		i, network = 1, "udp6"
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil, net.ErrClosed
	}
	if u := a.up[i]; u != nil {
		return u, nil
	}
	pc, err := a.s.listenUDP(context.Background(), network)
	if err != nil {
		return nil, err
	}
	u := &udpUpstream{pc: pc}
	u.lastUnix.Store(time.Now().UnixNano())
	a.up[i] = u
	go a.readUpstream(i, u)
	return u, nil
}

// readUpstream forwards datagrams from the peer to the client.
func (a *udpAssoc) readUpstream(i int, u *udpUpstream) {
	bp := udpBufPool.Get().(*[]byte)
	defer udpBufPool.Put(bp)
	buf := *bp
	timeout := a.s.cfg.UDPTimeout
	defer func() {
		a.mu.Lock()
		if a.up[i] == u {
			a.up[i] = nil
		}
		a.mu.Unlock()
		_ = u.pc.Close()
	}()
	for {
		if timeout > 0 {
			if err := u.pc.SetReadDeadline(time.Now().Add(timeout)); err != nil {
				return
			}
		}
		n, from, err := u.pc.ReadFrom(buf[udpFrameHdrMax:])
		if err != nil {
			var ne net.Error
			if timeout > 0 && errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, u.lastUnix.Load())) < timeout {
				continue // not idle, the client is still sending
			}
			return
		}
		u.lastUnix.Store(time.Now().UnixNano())
		src, ok := addrPortOf(from)
		if !ok {
			continue
		}
		a.s.udp.mu.Lock()
		client := a.client
		a.s.udp.mu.Unlock()
		if !client.IsValid() {
			continue
		}
		start := frameHeader(buf, src, udpFrameHdrMax)
		if _, err := a.s.udpConn.WriteToUDPAddrPort(buf[start:udpFrameHdrMax+n], client); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			a.s.cfg.Logger.Printf("udp reply to %s: %v", client, err)
		}
	}
}

// frameHeader writes a SOCKS5 UDP header for src ending at buf[end] and returns where it starts.
func frameHeader(buf []byte, src netip.AddrPort, end int) int {
	ip := src.Addr().Unmap()
	n := 3 + 1 + ip.BitLen()/8 + 2
	start := end - n
	h := buf[start:end]
	h[0], h[1], h[2] = 0, 0, 0
	if ip.Is4() {
		h[3] = socks5.ATYPIPv4
	} else {
		h[3] = socks5.ATYPIPv6
	}
	b := ip.AsSlice()
	copy(h[4:], b)
	p := src.Port()
	h[4+len(b)], h[5+len(b)] = byte(p>>8), byte(p)
	return start
}

func addrPortOf(a net.Addr) (netip.AddrPort, bool) {
	if u, ok := a.(*net.UDPAddr); ok {
		ap := u.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ap.IsValid()
	}
	ap, err := netip.ParseAddrPort(a.String())
	return ap, err == nil
}

type parsedDatagram struct {
	ip      netip.Addr // set when the destination is an IP
	domain  string
	port    uint16
	payload []byte
}

func parseUDPFrame(b []byte) (d parsedDatagram, err error) {
	if len(b) < 4 {
		return d, errors.New("short datagram")
	}
	if b[2] != 0 {
		return d, errFragment
	}
	off := 4
	switch b[3] {
	case socks5.ATYPIPv4:
		if len(b) < off+4+2 {
			return d, errors.New("short datagram")
		}
		d.ip = netip.AddrFrom4([4]byte(b[off : off+4]))
		off += 4
	case socks5.ATYPIPv6:
		if len(b) < off+16+2 {
			return d, errors.New("short datagram")
		}
		d.ip = netip.AddrFrom16([16]byte(b[off : off+16])).Unmap()
		off += 16
	case socks5.ATYPDomain:
		if len(b) < off+1 {
			return d, errors.New("short datagram")
		}
		l := int(b[off])
		off++
		if l == 0 || len(b) < off+l+2 {
			return d, errors.New("short datagram")
		}
		d.domain = string(b[off : off+l])
		off += l
	default:
		return d, fmt.Errorf("unsupported ATYP %d", b[3])
	}
	d.port = uint16(b[off])<<8 | uint16(b[off+1])
	d.payload = b[off+2:]
	return d, nil
}

var errFragment = errors.New("fragmented datagram")

func (a *udpAssoc) resolve(ctx context.Context, host string) (netip.Addr, error) {
	a.mu.Lock()
	if r, ok := a.resolved[host]; ok && time.Now().Before(r.exp) {
		a.mu.Unlock()
		return r.ip, nil
	}
	a.mu.Unlock()

	var ip net.IP
	custom, err := a.s.cfg.InternalDNS.resolveHost(ctx, host)
	if err != nil {
		return netip.Addr{}, err
	}
	if custom.IsValid() {
		ip = custom.AsSlice()
	} else if r := a.s.cfg.Resolver; r != nil {
		ip, err = r.Resolve(ctx, host)
	} else {
		var ips []net.IP
		ips, err = net.DefaultResolver.LookupIP(ctx, "ip", host)
		for _, c := range ips { // prefer IPv4
			if ip == nil || (ip.To4() == nil && c.To4() != nil) {
				ip = c
			}
		}
	}
	if err != nil {
		return netip.Addr{}, err
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, fmt.Errorf("resolve %q: no address", host)
	}
	addr = addr.Unmap()
	a.mu.Lock()
	if a.resolved == nil || len(a.resolved) >= udpResolveCacheMax {
		a.resolved = make(map[string]resolved)
	}
	a.resolved[host] = resolved{addr, time.Now().Add(udpResolveTTL)}
	a.mu.Unlock()
	return addr, nil
}

func (a *udpAssoc) send(dst netip.AddrPort, payload []byte) error {
	u, err := a.upstream(!dst.Addr().Is4())
	if err != nil {
		return err
	}
	u.lastUnix.Store(time.Now().UnixNano())
	_, err = u.pc.WriteTo(payload, net.UDPAddrFromAddrPort(dst))
	return err
}

func (s *SOCKS5Server) listenUDP(ctx context.Context, network string) (net.PacketConn, error) {
	if s.cfg.ListenUDP != nil {
		return s.cfg.ListenUDP(ctx, network)
	}
	ap := netip.AddrPortFrom(netip.IPv4Unspecified(), 0)
	if network == "udp6" {
		ap = netip.AddrPortFrom(netip.IPv6Unspecified(), 0)
	}
	pc, err := s.cfg.TunNet.ListenUDPAddrPort(ap)
	if err != nil {
		return nil, err
	}
	return pc, nil
}

func (s *SOCKS5Server) serveUDP(conn *net.UDPConn) error {
	for {
		bp := udpBufPool.Get().(*[]byte)
		n, src, err := conn.ReadFromUDPAddrPort((*bp)[:udpMaxDatagram])
		if err != nil {
			udpBufPool.Put(bp)
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			s.cfg.Logger.Printf("udp read: %v", err)
			continue
		}
		s.handleClientDatagram(bp, (*bp)[:n], src)
	}
}

// handleClientDatagram relays one client datagram and releases bp when done.
func (s *SOCKS5Server) handleClientDatagram(bp *[]byte, frame []byte, src netip.AddrPort) {
	release := func() { udpBufPool.Put(bp) }
	d, err := parseUDPFrame(frame)
	if err != nil {
		release()
		if !errors.Is(err, errFragment) { // fragments are dropped without logging
			s.cfg.Logger.Printf("udp from %s: %v", src, err)
		}
		return
	}
	a := s.udp.lookup(src)
	if a == nil {
		release()
		s.cfg.Logger.Printf("udp from %s: no association for this source", src)
		return
	}
	if d.domain == "" {
		if err := a.send(netip.AddrPortFrom(d.ip, d.port), d.payload); err != nil {
			s.cfg.Logger.Printf("udp to %s: %v", netip.AddrPortFrom(d.ip, d.port), err)
		}
		release()
		return
	}
	select {
	case udpResolveSem <- struct{}{}:
	default:
		release()
		return
	}
	go func() {
		defer func() { <-udpResolveSem; release() }()
		timeout := 5 * time.Second
		if r := s.cfg.Resolver; r != nil && r.Timeout > 0 {
			timeout = r.Timeout + time.Second
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		ip, err := a.resolve(ctx, d.domain)
		if err != nil {
			s.cfg.Logger.Printf("udp resolve %q: %v", d.domain, err)
			return
		}
		if err := a.send(netip.AddrPortFrom(ip, d.port), d.payload); err != nil {
			s.cfg.Logger.Printf("udp to %s: %v", netip.AddrPortFrom(ip, d.port), err)
		}
	}()
}

func (s *SOCKS5Server) handleUDPAssociate(c *net.TCPConn, r *socks5.Request) error {
	peer, ok := addrPortOf(c.RemoteAddr())
	if !ok {
		return fmt.Errorf("udp associate: bad peer %s", c.RemoteAddr())
	}
	a := &udpAssoc{s: s, peerIP: peer.Addr()}
	a.declaredPort = uint16(r.DstPort[0])<<8 | uint16(r.DstPort[1])

	bnd, ok := addrPortOf(c.LocalAddr())
	if !ok {
		return fmt.Errorf("udp associate: bad local addr %s", c.LocalAddr())
	}
	if la, ok := s.udpConn.LocalAddr().(*net.UDPAddr); ok {
		bnd = netip.AddrPortFrom(bnd.Addr(), uint16(la.Port))
	}

	// register before replying, the client may send right after the reply
	s.udp.add(a)
	defer a.close()

	atyp := byte(socks5.ATYPIPv4)
	if !bnd.Addr().Is4() {
		atyp = socks5.ATYPIPv6
	}
	port := []byte{byte(bnd.Port() >> 8), byte(bnd.Port())}
	if _, err := socks5.NewReply(socks5.RepSuccess, atyp, bnd.Addr().AsSlice(), port).WriteTo(c); err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, c)
	return nil
}
