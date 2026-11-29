package internal

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"time"

	"github.com/txthinking/runnergroup"
	"github.com/txthinking/socks5"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// SOCKS5Config holds listen address, auth, tunnel dialers, and timeouts for [SOCKS5Server].
type SOCKS5Config struct {
	Addr        string
	Username    string
	Password    string
	Resolver    *TunnelDNSResolver
	InternalDNS *InternalDNS
	TunNet      *netstack.Net
	DialTCP     func(ctx context.Context, network, address string) (net.Conn, error)
	// ListenUDP opens an upstream UDP socket for network "udp4" or "udp6". Defaults to TunNet.
	ListenUDP  func(ctx context.Context, network string) (net.PacketConn, error)
	TCPOnly    bool
	TCPTimeout time.Duration // 0 = no deadline on TCP CONNECT relay
	UDPTimeout time.Duration // idle time after which an upstream UDP socket is closed; 0 = never
	Logger     *log.Logger
}

// SOCKS5Server wraps txthinking/socks5 for negotiation and CONNECT; UDP ASSOCIATE is in socks5_udp.go.
// DialTCP is a package global (last NewSOCKS5Server wins).
type SOCKS5Server struct {
	cfg     SOCKS5Config
	server  *socks5.Server
	udp     udpRegistry
	udpConn *net.UDPConn

	lnMu sync.Mutex
	tcp  net.Listener
}

func NewSOCKS5Server(cfg SOCKS5Config) (*SOCKS5Server, error) {
	if cfg.DialTCP == nil && cfg.Resolver == nil {
		return nil, errors.New("socks5: Resolver is required")
	}
	if (cfg.DialTCP == nil || (!cfg.TCPOnly && cfg.ListenUDP == nil)) && cfg.TunNet == nil {
		return nil, errors.New("socks5: TunNet is required")
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}

	srv, err := socks5.NewClassicServer(
		cfg.Addr,
		"",
		cfg.Username,
		cfg.Password,
		int(cfg.TCPTimeout/time.Second),
		int(cfg.UDPTimeout/time.Second),
	)
	if err != nil {
		return nil, err
	}

	s := &SOCKS5Server{cfg: cfg, server: srv}
	if cfg.TCPOnly {
		srv.SupportedCommands = []byte{socks5.CmdConnect}
	}
	socks5.DialTCP = s.dialTCP
	return s, nil
}

var tcpRelayBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 32*1024)
		return &b
	},
}

// Close closes the listeners so Start returns. RunnerGroup.Done is avoided: it sleeps 3s first.
func (s *SOCKS5Server) Close() error {
	s.lnMu.Lock()
	defer s.lnMu.Unlock()
	if s.tcp != nil {
		_ = s.tcp.Close()
	}
	if s.udpConn != nil {
		_ = s.udpConn.Close()
	}
	return nil
}

func (s *SOCKS5Server) Start() error {
	return s.listenAndServe()
}

// listenAndServe mirrors socks5.Server.ListenAndServe with the UDP relay from socks5_udp.go.
func (s *SOCKS5Server) listenAndServe() error {
	srv := s.server
	addr, err := net.ResolveTCPAddr("tcp", srv.Addr)
	if err != nil {
		return err
	}
	l, err := net.ListenTCP("tcp", addr)
	if err != nil {
		return err
	}
	s.lnMu.Lock()
	s.tcp = l
	s.lnMu.Unlock()
	srv.RunnerGroup.Add(&runnergroup.Runner{
		Start: func() error {
			for {
				c, err := l.AcceptTCP()
				if err != nil {
					return err
				}
				go func(c *net.TCPConn) {
					defer func() { _ = c.Close() }()
					if err := srv.Negotiate(c); err != nil {
						logSOCKSError("negotiation", c.RemoteAddr(), err)
						return
					}
					r, err := srv.GetRequest(c)
					if err != nil {
						logSOCKSError("request parsing", c.RemoteAddr(), err)
						return
					}
					if err := s.TCPHandle(srv, c, r); err != nil {
						log.Printf("SOCKS TCP handle from %s failed: %v", c.RemoteAddr(), err)
					}
				}(c)
			}
		},
		Stop: func() error {
			return l.Close()
		},
	})
	if s.cfg.TCPOnly {
		return srv.RunnerGroup.Wait()
	}

	addr1, err := net.ResolveUDPAddr("udp", srv.Addr)
	if err != nil {
		_ = l.Close()
		return err
	}
	srv.UDPConn, err = net.ListenUDP("udp", addr1)
	if err != nil {
		_ = l.Close()
		return err
	}
	s.lnMu.Lock()
	s.udpConn = srv.UDPConn
	s.lnMu.Unlock()
	srv.RunnerGroup.Add(&runnergroup.Runner{
		Start: func() error { return s.serveUDP(srv.UDPConn) },
		Stop: func() error {
			return srv.UDPConn.Close()
		},
	})
	return srv.RunnerGroup.Wait()
}

func logSOCKSError(stage string, addr net.Addr, err error) {
	if errors.Is(err, io.EOF) {
		log.Printf("SOCKS client %s closed during %s", addr, stage)
		return
	}
	if errors.Is(err, io.ErrUnexpectedEOF) {
		log.Printf("SOCKS client %s disconnected during %s: unexpected EOF", addr, stage)
		return
	}
	log.Printf("SOCKS client %s failed during %s: %v", addr, stage, err)
}

func (s *SOCKS5Server) dialTCP(network, _, raddr string) (net.Conn, error) {
	if s.cfg.DialTCP != nil {
		return s.cfg.DialTCP(context.Background(), network, raddr)
	}
	if s.cfg.InternalDNS != nil {
		resolved, err := s.cfg.InternalDNS.ResolveAddress(context.Background(), raddr)
		if err != nil {
			return nil, err
		}
		raddr = resolved
	}
	// Default (tunnel DNS): one netstack lookup + dial, same as the old things-go WithDial path.
	if s.cfg.Resolver.TunNet != nil {
		return s.cfg.TunNet.DialContext(context.Background(), network, raddr)
	}
	host, port, err := net.SplitHostPort(raddr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		addr, err := net.ResolveTCPAddr(network, raddr)
		if err != nil {
			return nil, err
		}
		return s.cfg.TunNet.DialContextTCP(context.Background(), addr)
	}
	resIP, err := s.cfg.Resolver.Resolve(context.Background(), host)
	if err != nil {
		return nil, err
	}
	addr, err := net.ResolveTCPAddr(network, net.JoinHostPort(resIP.String(), port))
	if err != nil {
		return nil, err
	}
	return s.cfg.TunNet.DialContextTCP(context.Background(), addr)
}

func (s *SOCKS5Server) TCPHandle(srv *socks5.Server, c *net.TCPConn, r *socks5.Request) error {
	switch r.Cmd {
	case socks5.CmdConnect:
		rc, err := r.Connect(c)
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()
		s.relayTCP(c, rc, time.Duration(srv.TCPTimeout)*time.Second)
		return nil

	case socks5.CmdUDP:
		return s.handleUDPAssociate(c, r)
	}

	return socks5.ErrUnsupportCmd
}

type closeWriter interface {
	CloseWrite() error
}

func (s *SOCKS5Server) relayTCP(a, b net.Conn, timeout time.Duration) {
	var wg sync.WaitGroup
	wg.Add(2)
	relay := func(dst, src net.Conn) {
		defer wg.Done()
		bp := tcpRelayBufPool.Get().(*[]byte)
		buf := *bp
		defer tcpRelayBufPool.Put(bp)
		for {
			if timeout > 0 {
				if err := src.SetReadDeadline(time.Now().Add(timeout)); err != nil {
					return
				}
			}
			n, err := src.Read(buf)
			if n > 0 {
				if _, writeErr := dst.Write(buf[:n]); writeErr != nil {
					return
				}
			}
			if err != nil {
				if cw, ok := dst.(closeWriter); ok {
					_ = cw.CloseWrite()
				}
				return
			}
		}
	}
	go relay(a, b)
	go relay(b, a)
	wg.Wait()
}
