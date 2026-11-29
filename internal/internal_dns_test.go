package internal

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestPlainDNSServerAddress(t *testing.T) {
	cases := map[string]string{
		"9.9.9.9":              "9.9.9.9:53",
		"dns.google":           "dns.google:53",
		"dns.example.com:1053": "dns.example.com:1053",
		"2001:4860:4860::8888": "[2001:4860:4860::8888]:53",
		"[2001:db8::1]:1053":   "[2001:db8::1]:1053",
	}
	for input, expected := range cases {
		got, err := plainDNSServerAddress(input)
		if err != nil || got != expected {
			t.Errorf("plainDNSServerAddress(%q) = %q, %v; want %q", input, got, err, expected)
		}
	}
	for _, invalid := range []string{"", "dns.google/path", "dns.google:0", "dns.google:named"} {
		if _, err := plainDNSServerAddress(invalid); err == nil {
			t.Errorf("accepted invalid DNS server %q", invalid)
		}
	}
}

func TestScopedDNSResolveAddress(t *testing.T) {
	dns := &InternalDNS{
		config: internalDNSConfig{Domains: []string{"exact.example"}, Suffixes: []string{"corp.test"}},
		lookup: func(_ context.Context, host string) (netip.Addr, error) {
			if host != "git.corp.test" && host != "corp.test" && host != "exact.example" {
				return netip.Addr{}, fmt.Errorf("unexpected lookup: %s", host)
			}
			return netip.MustParseAddr("192.0.2.1"), nil
		},
	}
	for input, expected := range map[string]string{
		"Git.Corp.Test.:443":   "192.0.2.1:443",
		"corp.test:443":        "192.0.2.1:443",
		"exact.example:443":    "192.0.2.1:443",
		"notcorp.test:443":     "notcorp.test:443",
		"sub.exact.example:80": "sub.exact.example:80",
		"1.1.1.1:443":          "1.1.1.1:443",
	} {
		got, err := dns.ResolveAddress(context.Background(), input)
		if err != nil || got != expected {
			t.Errorf("ResolveAddress(%q) = %q, %v; want %q", input, got, err, expected)
		}
	}
}

func TestLookupDoH(t *testing.T) {
	queries := make(chan dnsmessage.Type, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost || req.URL.Path != "/dns-query" || req.Header.Get("Content-Type") != "application/dns-message" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		data, err := io.ReadAll(req.Body)
		var msg dnsmessage.Message
		if err != nil || msg.Unpack(data) != nil || len(msg.Questions) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		q := msg.Questions[0]
		if q.Name.String() != "host.example." {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		queries <- q.Type
		msg.Response = true
		if q.Type == dnsmessage.TypeAAAA {
			msg.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Class: q.Class, TTL: 60},
				Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::1").As16()},
			}}
		}
		wire, err := msg.Pack()
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer server.Close()
	got, err := lookupDoH(context.Background(), server.Client(), server.URL+"/dns-query", "host.example",
		[]dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA})
	if err != nil || got.String() != "2001:db8::1" {
		t.Fatalf("lookupDoH = %v, %v; want 2001:db8::1", got, err)
	}
	if len(queries) != 2 {
		t.Fatalf("DoH query count = %d; want 2", len(queries))
	}
	if first, second := <-queries, <-queries; first != dnsmessage.TypeA || second != dnsmessage.TypeAAAA {
		t.Errorf("DoH query types = %v, %v; want A and AAAA", first, second)
	}
}

func TestUDPConfiguredDNS(t *testing.T) {
	want := netip.MustParseAddr("192.0.2.42")
	dns := &InternalDNS{
		lookup: func(_ context.Context, host string) (netip.Addr, error) {
			if host == "service.example" {
				return want, nil
			}
			return netip.Addr{}, fmt.Errorf("lookup failed")
		},
	}
	assoc := &udpAssoc{s: &SOCKS5Server{cfg: SOCKS5Config{InternalDNS: dns}}}
	got, err := assoc.resolve(context.Background(), "SERVICE.example.")
	if err != nil || got != want {
		t.Fatalf("resolve = %v, %v; want %v", got, err, want)
	}
	if _, err := assoc.resolve(context.Background(), "missing.example"); err == nil {
		t.Fatal("expected configured DNS failure")
	}
}
