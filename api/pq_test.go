package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// handshake runs a client against a server limited to serverCurves and returns the client state.
func handshake(t *testing.T, clientCurves, serverCurves []tls.CurveID) (tls.ConnectionState, error) {
	t.Helper()
	// A real loopback socket, not net.Pipe: the pipe is unbuffered and
	// deadlocks when both TLS sides write at once (e.g. after a HelloRetryRequest).
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen on loopback: %v", err)
	}
	defer func() { _ = l.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	go func() {
		s, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = s.Close() }()
		_ = s.SetDeadline(deadline)
		srv := tls.Server(s, &tls.Config{Certificates: []tls.Certificate{testCert(t)}, CurvePreferences: serverCurves, MinVersion: tls.VersionTLS13})
		_ = srv.Handshake()
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(deadline)
	cli := tls.Client(c, &tls.Config{InsecureSkipVerify: true, CurvePreferences: clientCurves, MinVersion: tls.VersionTLS13})
	err = cli.Handshake()
	return cli.ConnectionState(), err
}

func TestCheckKeyExchange(t *testing.T) {
	defer func(v bool) { RequirePQ = v }(RequirePQ)

	for _, tc := range []struct {
		name    string
		server  []tls.CurveID
		strict  bool
		wantErr bool
	}{
		{"pq server, default", nil, false, false},
		{"pq server, strict", nil, true, false},
		{"classical server, default", []tls.CurveID{tls.CurveP256}, false, false},
		{"classical server, strict", []tls.CurveID{tls.CurveP256}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			RequirePQ = tc.strict
			client := defaultCurves
			if tc.strict {
				client = defaultCurves // post-check must still reject even if classical got offered
			}
			state, err := handshake(t, client, tc.server)
			if err != nil {
				t.Fatal(err)
			}
			err = checkKeyExchange("test", state)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v curve=%v", err, tc.wantErr, state.CurveID)
			}
			if err != nil && !strings.Contains(err.Error(), "--require-pq") {
				t.Fatalf("unexpected error text: %v", err)
			}
		})
	}
}

func TestStrictOffersOnlyPQ(t *testing.T) {
	if _, err := handshake(t, pqCurves, []tls.CurveID{tls.CurveP256}); err == nil {
		t.Fatal("PQ-only client must fail against a classical-only server")
	}
	for _, c := range pqCurves {
		if !IsPQCurve(c) {
			t.Fatalf("%v in pqCurves but not IsPQCurve", c)
		}
	}
	for _, c := range []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519} {
		if IsPQCurve(c) {
			t.Fatalf("%v wrongly reported as PQ", c)
		}
	}
}
