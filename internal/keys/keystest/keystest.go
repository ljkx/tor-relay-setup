// Package keystest makes tor key files for tests.
package keystest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"time"
)

// SigningPair returns a new ed25519_signing_secret_key, the
// ed25519_signing_cert a new master key issued for it, and that master's
// ed25519_master_id_public_key, in tor's file formats.
func SigningPair(expires time.Time) (secret, cert, public []byte) {
	masterPub, master := newKey()
	signingPub, signing := newKey()
	expanded := sha512.Sum512(signing.Seed())
	expanded[0] &= 248
	expanded[31] = expanded[31]&127 | 64

	body := []byte{1, 4}                                                    // version 1, type 4: signing key signed by the master
	body = binary.BigEndian.AppendUint32(body, uint32(expires.Unix()/3600)) //nolint:gosec // hours fit until year 491936
	body = append(append(body, 1), signingPub...)
	body = append(body, 1, 0, 32, 4, 0) // one 32-byte extension: signed-with-ed25519-key
	body = append(body, masterPub...)
	body = append(body, ed25519.Sign(master, body)...)
	return tagged("== ed25519v1-secret: type4 ==", expanded[:]),
		tagged("== ed25519v1-cert: type4 ==", body),
		tagged("== ed25519v1-public: type0 ==", masterPub)
}

func newKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return pub, priv
}

// tagged puts tor's 32-byte NUL-padded header in front of body.
func tagged(header string, body []byte) []byte {
	head := make([]byte, 32)
	copy(head, header)
	return append(head, body...)
}
