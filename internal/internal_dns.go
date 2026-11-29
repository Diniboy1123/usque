package internal

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type internalDNSConfig struct {
	Endpoint string   `json:"endpoint"`
	Address  string   `json:"address"`
	Domains  []string `json:"domains"`
	Suffixes []string `json:"suffixes"`
}

// InternalDNS resolves SOCKS destinations through a configured DNS server in the tunnel.
type InternalDNS struct {
	config  internalDNSConfig
	timeout time.Duration
	lookup  func(context.Context, string) (netip.Addr, error)
}

func NewInternalDNS(path, server string, tunnel *netstack.Net, timeout time.Duration, ipv4, ipv6 bool) (*InternalDNS, error) {
	var config internalDNSConfig
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &config); err != nil {
			return nil, err
		}
		if len(config.Domains)+len(config.Suffixes) == 0 {
			return nil, fmt.Errorf("no domain rules configured")
		}
	}
	if server != "" {
		config.Endpoint = server
	}

	r := &InternalDNS{config: config, timeout: timeout}
	if strings.Contains(config.Endpoint, "://") {
		endpoint, err := url.Parse(config.Endpoint)
		if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Fragment != "" {
			return nil, fmt.Errorf("DNS server URL must use HTTPS and include a host")
		}
		if endpoint.Path == "" {
			endpoint.Path = "/dns-query"
		}
		dial := tunnel.DialContext
		if config.Address != "" {
			address, err := netip.ParseAddr(config.Address)
			if err != nil {
				return nil, fmt.Errorf("invalid DoH connection IP: %w", err)
			}
			port := endpoint.Port()
			if port == "" {
				port = "443"
			}
			dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return tunnel.DialContext(ctx, network, net.JoinHostPort(address.String(), port))
			}
		}
		client := &http.Client{
			Transport: &http.Transport{
				DialContext:       dial,
				ForceAttemptHTTP2: true,
				IdleConnTimeout:   30 * time.Second,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		var types []dnsmessage.Type
		if ipv4 {
			types = append(types, dnsmessage.TypeA)
		}
		if ipv6 {
			types = append(types, dnsmessage.TypeAAAA)
		}
		r.lookup = func(ctx context.Context, host string) (netip.Addr, error) {
			return lookupDoH(ctx, client, endpoint.String(), host, types)
		}
		return r, nil
	}

	if config.Address != "" {
		return nil, fmt.Errorf("connection IP applies only to an HTTPS DNS server")
	}
	address, err := plainDNSServerAddress(config.Endpoint)
	if err != nil {
		return nil, err
	}
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return tunnel.DialContext(ctx, network, address)
		},
	}
	network := "ip"
	if !ipv6 {
		network = "ip4"
	} else if !ipv4 {
		network = "ip6"
	}
	r.lookup = func(ctx context.Context, host string) (netip.Addr, error) {
		ips, err := resolver.LookupNetIP(ctx, network, host+".")
		if err != nil {
			return netip.Addr{}, err
		}
		if len(ips) == 0 {
			return netip.Addr{}, fmt.Errorf("no IP address")
		}
		return ips[0], nil
	}
	return r, nil
}

func plainDNSServerAddress(server string) (string, error) {
	host, port := server, "53"
	if _, err := netip.ParseAddr(server); err != nil && strings.Contains(server, ":") {
		var splitErr error
		host, port, splitErr = net.SplitHostPort(server)
		if splitErr != nil {
			return "", fmt.Errorf("invalid DNS server address: %w", splitErr)
		}
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if host == "" || strings.ContainsAny(host, " /?#@\t\r\n") || err != nil || number == 0 {
		return "", fmt.Errorf("DNS server must be an IP or hostname with an optional port")
	}
	return net.JoinHostPort(host, port), nil
}

func (r *InternalDNS) matches(host string) bool {
	if len(r.config.Domains)+len(r.config.Suffixes) == 0 {
		return true
	}
	for _, domain := range r.config.Domains {
		if host == domain {
			return true
		}
	}
	for _, suffix := range r.config.Suffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

func (r *InternalDNS) ResolveAddress(ctx context.Context, address string) (string, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", err
	}
	ip, err := r.resolveHost(ctx, host)
	if err != nil {
		return "", err
	}
	if !ip.IsValid() {
		return address, nil
	}
	return net.JoinHostPort(ip.String(), port), nil
}

// resolveHost returns a zero address when the default resolver should handle the name.
func (r *InternalDNS) resolveHost(ctx context.Context, host string) (netip.Addr, error) {
	if r == nil {
		return netip.Addr{}, nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if _, err := netip.ParseAddr(host); err == nil || !r.matches(host) {
		return netip.Addr{}, nil
	}
	if r.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, r.timeout)
		defer cancel()
	}
	ip, err := r.lookup(ctx, host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("configured DNS for %s: %w", host, err)
	}
	return ip, nil
}

func lookupDoH(ctx context.Context, client *http.Client, endpoint, host string, types []dnsmessage.Type) (netip.Addr, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return netip.Addr{}, err
	}
	for _, qType := range types {
		answer, err := queryDoH(ctx, client, endpoint, dnsmessage.Question{
			Name: name, Type: qType, Class: dnsmessage.ClassINET,
		})
		if err != nil {
			return netip.Addr{}, err
		}
		for _, resource := range answer.Answers {
			switch record := resource.Body.(type) {
			case *dnsmessage.AResource:
				if qType == dnsmessage.TypeA {
					return netip.AddrFrom4(record.A), nil
				}
			case *dnsmessage.AAAAResource:
				if qType == dnsmessage.TypeAAAA {
					return netip.AddrFrom16(record.AAAA), nil
				}
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("no IP address")
}

func queryDoH(ctx context.Context, client *http.Client, endpoint string, question dnsmessage.Question) (dnsmessage.Message, error) {
	var answer dnsmessage.Message
	query := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{question},
	}
	wire, err := query.Pack()
	if err != nil {
		return answer, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(wire))
	if err != nil {
		return answer, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return answer, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return answer, fmt.Errorf("resolver HTTP status %d", resp.StatusCode)
	}
	wire, err = io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return answer, err
	}
	if err := answer.Unpack(wire); err != nil {
		return answer, err
	}
	if !answer.Response || answer.Truncated || len(answer.Questions) != 1 || answer.Questions[0] != question {
		return answer, fmt.Errorf("invalid DNS response")
	}
	if answer.RCode != dnsmessage.RCodeSuccess {
		return answer, fmt.Errorf("DNS status %s", answer.RCode)
	}
	return answer, nil
}
