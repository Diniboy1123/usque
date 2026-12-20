package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sync"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/Diniboy1123/usque/internal"
	"github.com/songgao/water"
	"golang.zx2c4.com/wireguard/tun"
)

// NetBuffer is a pool of byte slices with a fixed capacity.
// Helps to reduce memory allocations and improve performance.
// It uses a sync.Pool to manage the byte slices.
// The capacity of the byte slices is set when the pool is created.
type NetBuffer struct {
	capacity int
	buf      sync.Pool
}

// Get returns a byte slice from the pool.
func (n *NetBuffer) Get() []byte {
	return *(n.buf.Get().(*[]byte))
}

// Put places a byte slice back into the pool.
// It checks if the capacity of the byte slice matches the pool's capacity.
// If it doesn't match, the byte slice is not returned to the pool.
func (n *NetBuffer) Put(buf []byte) {
	if cap(buf) != n.capacity {
		return
	}
	n.buf.Put(&buf)
}

// NewNetBuffer creates a new NetBuffer with the specified capacity.
// The capacity must be greater than 0.
func NewNetBuffer(capacity int) *NetBuffer {
	if capacity <= 0 {
		panic("capacity must be greater than 0")
	}
	return &NetBuffer{
		capacity: capacity,
		buf: sync.Pool{
			New: func() interface{} {
				b := make([]byte, capacity)
				return &b
			},
		},
	}
}

// TunnelDevice abstracts a TUN device so that we can use the same tunnel-maintenance code
// regardless of the underlying implementation.
type TunnelDevice interface {
	// ReadPacket reads a packet from the device (using the given mtu) and returns its contents.
	ReadPacket(buf []byte) (int, error)
	// WritePacket writes a packet to the device.
	WritePacket(pkt []byte) error
}

// NetstackAdapter wraps a tun.Device (e.g. from netstack) to satisfy TunnelDevice.
type NetstackAdapter struct {
	dev             tun.Device
	tunnelBufPool   sync.Pool
	tunnelSizesPool sync.Pool
}

func (n *NetstackAdapter) ReadPacket(buf []byte) (int, error) {
	packetBufsPtr := n.tunnelBufPool.Get().(*[][]byte)
	sizesPtr := n.tunnelSizesPool.Get().(*[]int)

	defer func() {
		(*packetBufsPtr)[0] = nil
		n.tunnelBufPool.Put(packetBufsPtr)
		n.tunnelSizesPool.Put(sizesPtr)
	}()

	(*packetBufsPtr)[0] = buf
	(*sizesPtr)[0] = 0

	_, err := n.dev.Read(*packetBufsPtr, *sizesPtr, 0)
	if err != nil {
		return 0, err
	}

	return (*sizesPtr)[0], nil
}

func (n *NetstackAdapter) WritePacket(pkt []byte) error {
	packetBufsPtr := n.tunnelBufPool.Get().(*[][]byte)
	defer func() {
		(*packetBufsPtr)[0] = nil
		n.tunnelBufPool.Put(packetBufsPtr)
	}()

	(*packetBufsPtr)[0] = pkt
	_, err := n.dev.Write(*packetBufsPtr, 0)
	return err
}

// NewNetstackAdapter creates a new NetstackAdapter.
func NewNetstackAdapter(dev tun.Device) TunnelDevice {
	return &NetstackAdapter{
		dev: dev,
		tunnelBufPool: sync.Pool{
			New: func() interface{} {
				buf := make([][]byte, 1)
				return &buf
			},
		},
		tunnelSizesPool: sync.Pool{
			New: func() interface{} {
				sizes := make([]int, 1)
				return &sizes
			},
		},
	}
}

// WaterAdapter wraps a *water.Interface so it satisfies TunnelDevice.
type WaterAdapter struct {
	iface *water.Interface
}

func (w *WaterAdapter) ReadPacket(buf []byte) (int, error) {
	n, err := w.iface.Read(buf)
	if err != nil {
		return 0, err
	}

	return n, nil
}

func (w *WaterAdapter) WritePacket(pkt []byte) error {
	_, err := w.iface.Write(pkt)
	return err
}

// NewWaterAdapter creates a new WaterAdapter.
func NewWaterAdapter(iface *water.Interface) TunnelDevice {
	return &WaterAdapter{iface: iface}
}

// CONNECT-IP context ID 0 is encoded as a one-byte QUIC varint. Reserving this
// byte before packets lets connect-ip-go send outbound datagrams in place.
const datagramContextIDHeadroom = 1

// MaintainTunnelConfig contains runtime settings for tunnel maintenance.
type MaintainTunnelConfig struct {
	TLSConfig         *tls.Config
	KeepalivePeriod   time.Duration
	InitialPacketSize uint16
	Endpoint          net.Addr
	Device            TunnelDevice
	MTU               int
	ReconnectDelay    time.Duration
	AlwaysReconnect   bool
	UseHTTP2          bool
	// OnConnect is a path to an executable run after every successful tunnel
	// connect. It is exec'd directly (no shell, no args) and runs fire-and-forget.
	OnConnect string
	// OnDisconnect is a path to an executable run after every tunnel loss.
	// It is exec'd directly (no shell, no args) and runs fire-and-forget.
	OnDisconnect string
	// HookEnv is a set of USQUE_* environment variables layered on top of the
	// parent process env for OnConnect / OnDisconnect invocations. USQUE_EVENT
	// and USQUE_ENDPOINT are set by MaintainTunnel itself.
	HookEnv map[string]string
}

// cloneHookEnv returns a shallow copy of src so concurrent hook invocations
// do not share a map.
func cloneHookEnv(src map[string]string) map[string]string {
	out := make(map[string]string, len(src)+2)
	for k, v := range src {
		out[k] = v
	}
	return out
}

// sleepCtx sleeps for d or until ctx is cancelled, whichever comes first.
// Returns ctx.Err() on cancellation and nil on normal completion.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// MaintainTunnel continuously connects to the MASQUE server and forwards packets
// in both directions. ICMP feedback is delivered separately so sending to the
// tunnel never depends on writing into the device. The forwarding goroutines
// stop before reconnecting. One device reader spans all connections.
//
// Parameters:
//   - ctx: context.Context - The context for the connection.
//   - cfg: MaintainTunnelConfig - Tunnel maintenance runtime configuration.
func MaintainTunnel(ctx context.Context, cfg MaintainTunnelConfig) {
	if cfg.UseHTTP2 {
		if _, ok := cfg.Endpoint.(*net.TCPAddr); !ok {
			log.Fatalf("MaintainTunnel: HTTP/2 mode requires a *net.TCPAddr endpoint, got %T", cfg.Endpoint)
		}
	} else {
		if _, ok := cfg.Endpoint.(*net.UDPAddr); !ok {
			log.Fatalf("MaintainTunnel: HTTP/3 mode requires a *net.UDPAddr endpoint, got %T", cfg.Endpoint)
		}
	}

	packetBufferPool := NewNetBuffer(cfg.MTU + datagramContextIDHeadroom)
	// Teardown must be able to drain device output even after ctx is cancelled.
	readerCtx, stopReader := context.WithCancel(context.Background())
	defer stopReader()
	outgoing := readDevicePackets(readerCtx, cfg.Device, packetBufferPool)

	for {
		if ctx.Err() != nil {
			return
		}

		if !cfg.AlwaysReconnect {
			log.Println("Tunnel idle. Waiting for outbound activity before reconnecting...")
			var first devicePacket
			select {
			case <-ctx.Done():
				return
			case first = <-outgoing:
			}
			packetBufferPool.Put(first.buf)
			if first.err != nil {
				log.Printf("Failed to read from TUN device while waiting for activity: %v", first.err)
				if sleepErr := sleepCtx(ctx, cfg.ReconnectDelay); sleepErr != nil {
					return
				}
				continue
			}
			log.Printf("Detected outbound activity (%d bytes). Reconnecting...", first.size)
		}

		log.Printf("Establishing MASQUE connection to %s", cfg.Endpoint)
		closeConn, ipConn, rsp, err := ConnectTunnel(
			ctx,
			cfg.TLSConfig,
			internal.DefaultQuicConfig(cfg.KeepalivePeriod, cfg.InitialPacketSize),
			internal.ConnectURI,
			cfg.Endpoint,
			cfg.UseHTTP2,
		)
		if err != nil {
			log.Printf("Failed to connect tunnel: %v", err)
			if ipConn != nil {
				_ = ipConn.Close()
			}
			if closeConn != nil {
				closeConn()
			}
			if sleepErr := sleepCtx(ctx, cfg.ReconnectDelay); sleepErr != nil {
				return
			}
			continue
		}
		if rsp.StatusCode != 200 {
			log.Printf("Tunnel connection failed: %s", rsp.Status)
			_ = ipConn.Close()
			if closeConn != nil {
				closeConn()
			}
			if sleepErr := sleepCtx(ctx, cfg.ReconnectDelay); sleepErr != nil {
				return
			}
			continue
		}

		log.Println("Connected to MASQUE server")

		if cfg.OnConnect != "" {
			env := cloneHookEnv(cfg.HookEnv)
			env["USQUE_EVENT"] = "connect"
			env["USQUE_ENDPOINT"] = cfg.Endpoint.String()
			RunHook(cfg.OnConnect, env)
		}

		pumpCtx, cancelPumps := context.WithCancel(ctx)
		feedback := make(chan []byte, 1)
		pumpResults := make(chan error, 3)
		go func() {
			pumpResults <- forwardToTunnel(pumpCtx, ipConn, outgoing, packetBufferPool, feedback)
		}()
		go func() {
			pumpResults <- forwardToDevice(pumpCtx, cfg.Device, ipConn, cfg.UseHTTP2)
		}()
		go func() {
			pumpResults <- injectICMPFeedback(pumpCtx, cfg.Device, feedback)
		}()

		pendingPumps := cap(pumpResults)
		select {
		case err = <-pumpResults:
			pendingPumps--
		case <-ctx.Done():
			err = ctx.Err()
		}
		log.Printf("Tunnel connection lost: %v. Reconnecting...", err)

		if cfg.OnDisconnect != "" {
			env := cloneHookEnv(cfg.HookEnv)
			env["USQUE_EVENT"] = "disconnect"
			env["USQUE_ENDPOINT"] = cfg.Endpoint.String()
			RunHook(cfg.OnDisconnect, env)
		}

		cancelPumps()
		_ = ipConn.Close()
		closeConn()

		// Injecting a packet into the user-space stack can synchronously
		// produce an outgoing reply. Keep draining while the old pumps
		// finish so those device writes can return without a live tunnel.
		for pendingPumps > 0 {
			select {
			case <-pumpResults:
				pendingPumps--
			case packet := <-outgoing:
				packetBufferPool.Put(packet.buf)
			}
		}
		if sleepErr := sleepCtx(ctx, cfg.ReconnectDelay); sleepErr != nil {
			return
		}
	}
}

type devicePacket struct {
	buf  []byte
	size int
	err  error
}

// A device read can block until a packet is available or the device is closed.
// Keep it outside the lifetime of any particular connection. The device owner
// remains responsible for closing it to release a pending read on shutdown.
func readDevicePackets(ctx context.Context, device TunnelDevice, pool *NetBuffer) <-chan devicePacket {
	packets := make(chan devicePacket, 1)
	go func() {
		for ctx.Err() == nil {
			buf := pool.Get()
			size, err := device.ReadPacket(buf[datagramContextIDHeadroom:])
			select {
			case packets <- devicePacket{buf: buf, size: size, err: err}:
			case <-ctx.Done():
				pool.Put(buf)
				return
			}
		}
	}()
	return packets
}

func forwardToTunnel(ctx context.Context, conn *connectip.Conn, outgoing <-chan devicePacket, pool *NetBuffer, feedback chan<- []byte) error {
	for {
		var packet devicePacket
		select {
		case <-ctx.Done():
			return ctx.Err()
		case packet = <-outgoing:
		}

		if err := ctx.Err(); err != nil {
			pool.Put(packet.buf)
			return err
		}
		if packet.err != nil {
			pool.Put(packet.buf)
			return fmt.Errorf("failed to read from TUN device: %w", packet.err)
		}

		icmp, err := conn.WritePacketBuffer(packet.buf, datagramContextIDHeadroom, packet.size)
		pool.Put(packet.buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return fmt.Errorf("connection closed while writing to IP connection: %w", err)
			}
			log.Printf("Error writing to IP connection: %v, continuing...", err)
			continue
		}
		if len(icmp) > 0 {
			// A device write can synchronously produce outbound packets.
			// Keep draining them even when the feedback writer is busy.
			select {
			case feedback <- icmp:
			default:
				// Best-effort feedback must not block the transmit path.
			}
		}
	}
}

func injectICMPFeedback(ctx context.Context, device TunnelDevice, feedback <-chan []byte) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case packet := <-feedback:
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := device.WritePacket(packet); err != nil {
				log.Printf("Error writing ICMP to TUN device: %v, continuing...", err)
			}
		}
	}
}

func forwardToDevice(ctx context.Context, device TunnelDevice, conn *connectip.Conn, useHTTP2 bool) error {
	for ctx.Err() == nil {
		packet, err := conn.ReadPacketZeroCopy()
		if ctx.Err() != nil {
			break
		}
		if err != nil {
			if useHTTP2 || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) || errors.As(err, new(*connectip.CloseError)) {
				return fmt.Errorf("connection closed while reading from IP connection: %w", err)
			}
			log.Printf("Error reading from IP connection: %v, continuing...", err)
			continue
		}
		if err := device.WritePacket(packet); err != nil {
			return fmt.Errorf("failed to write to TUN device: %w", err)
		}
	}
	return ctx.Err()
}
