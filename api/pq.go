package api

import (
	"crypto/tls"
	"fmt"
	"log"
)

// RequirePQ makes every handshake fail unless a post-quantum hybrid key
// exchange is negotiated. It is set from the --require-pq flag.
var RequirePQ bool

// pqCurves are the hybrid/PQ key exchange groups offered in strict mode.
var pqCurves = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
}

// defaultCurves is offered when --require-pq is not set: the PQ hybrids first,
// then the NIST curves the official client also offers (P-256:P-384:P-521).
// Cloudflare accepts each of them alone (verified against the live endpoint).
var defaultCurves = append(append([]tls.CurveID{}, pqCurves...),
	tls.CurveP384,
	tls.CurveP521,
	tls.CurveP256,
)

// IsPQCurve reports whether id is a (hybrid) ML-KEM key exchange group.
func IsPQCurve(id tls.CurveID) bool {
	switch id {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.MLKEM1024:
		return true
	}
	return false
}

// checkKeyExchange logs the negotiated key exchange and, in strict mode,
// rejects non-PQ ones. what is a short label for the log line.
func checkKeyExchange(what string, state tls.ConnectionState) error {
	if IsPQCurve(state.CurveID) {
		log.Printf("%s: TLS key exchange %v (post-quantum hybrid)", what, state.CurveID)
		return nil
	}
	if RequirePQ {
		return fmt.Errorf("%s: negotiated key exchange %v is not post-quantum and --require-pq is set", what, state.CurveID)
	}
	log.Printf("WARNING: %s: TLS key exchange %v is NOT post-quantum", what, state.CurveID)
	return nil
}
