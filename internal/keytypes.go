package internal

import (
	"crypto/elliptic"
	"fmt"
	"log"
	"strings"
)

// KeyType is a client (device) key type usque can generate and enroll.
//
// Name is what the user passes to --key-type. It is NOT what is sent to the API:
// enrollment always uses KeyTypeMasque as key_type, whatever the curve. The server goes by
// the key itself, and a device enrolled with any other label can never be re-enrolled
// again (error 1060 "Invalid public key type").
type KeyType struct {
	Name  string
	Curve elliptic.Curve
	// Official is true if the official Cloudflare clients use this type.
	Official bool
}

// DefaultKeyType is what new devices get unless asked otherwise.
const DefaultKeyType = "secp256r1"

// KeyTypesDocsURL explains the non official key types.
const KeyTypesDocsURL = "https://github.com/Diniboy1123/usque#client-key-types"

// KeyTypes lists every supported client key type. To add one, add a row here, nothing else.
// The edge accepts client certs on P-256 and P-384 only, P-521 and Ed25519 enroll but can't connect.
var KeyTypes = []KeyType{
	{Name: "secp256r1", Curve: elliptic.P256(), Official: true},
	{Name: "secp384r1", Curve: elliptic.P384()},
}

// LookupKeyType finds a key type by its name.
func LookupKeyType(name string) (KeyType, error) {
	for _, kt := range KeyTypes {
		if kt.Name == name {
			return kt, nil
		}
	}
	return KeyType{}, fmt.Errorf("unsupported key type %q (supported: %s)", name, KeyTypeNames())
}

// KeyTypeOf finds the key type matching a curve.
func KeyTypeOf(curve elliptic.Curve) (KeyType, error) {
	for _, kt := range KeyTypes {
		if kt.Curve == curve {
			return kt, nil
		}
	}
	return KeyType{}, fmt.Errorf("unsupported curve %s", curve.Params().Name)
}

// KeyTypeNames returns the supported names, comma separated.
func KeyTypeNames() string {
	names := make([]string, len(KeyTypes))
	for i, kt := range KeyTypes {
		names[i] = kt.Name
	}
	return strings.Join(names, ", ")
}

// WarnIfUnofficial logs a warning when the official clients don't use this key type.
func (kt KeyType) WarnIfUnofficial() {
	if kt.Official {
		return
	}
	log.Printf("WARNING: key type %s is NOT supported by the official Cloudflare clients, only by usque. "+
		"It works because the server currently accepts it, but Cloudflare may reject it at any time. "+
		"More info: %s", kt.Name, KeyTypesDocsURL)
}
