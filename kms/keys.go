package kms

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/google/uuid"
)

const (
	DefaultKeySize    = 256 // ETSI key_size, SKIP default (MUST be 256)
	MinKeySize        = 64  // rejects size=32, the classic bytes-vs-bits mix-up
	MaxKeySize        = 8192
	MaxKeysPerRequest = 128
)

// KeyIDPrefix makes ETSI key IDs start with ffffffff- (KEY_ID_PREFIX, default true); false leaves
// those 32 bits random. Either form is accepted: the tag covers them.
var KeyIDPrefix = true

// Format is the key ID format of a protocol.
type Format int

const (
	ETSI Format = iota // UUID (ETSI GS QKD 014 §6.3)
	SKIP               // 128-bit hex (draft-singh-skip-00 §4.2.1)
)

// NewKeyID returns a key ID for a key from -> to. Key IDs are 128 bits that carry the key size,
// so the KME at the other end of a QKD link can re-derive the key from the ID, and a tag binding
// the key to its two endpoints (master -> backup SAE, issuing -> remote SKIP system), so a request
// naming the wrong peer is rejected instead of answered with a different key. Both formats are
// UUIDv4 bit patterns, as ETSI GS QKD 020 key_id requires:
//
//	ETSI: UUID, bytes 0-3 = 0xff (required by some IKEv2 clients; KeyIDPrefix), 4-5 = size in bits, 12-15 = tag
//	SKIP: hex,                                                         0-1 = size in bits, 12-15 = tag
func (k *KME) NewKeyID(f Format, from, to string, sizeBits int) string {
	b := [16]byte(uuid.New())
	if f == ETSI {
		if KeyIDPrefix {
			copy(b[0:4], []byte{0xff, 0xff, 0xff, 0xff})
		}
		binary.BigEndian.PutUint16(b[4:6], uint16(sizeBits))
	} else {
		binary.BigEndian.PutUint16(b[0:2], uint16(sizeBits))
	}
	copy(b[12:], k.tag(b, from, to))
	return encodeID(f, b)
}

// ParseKeyID returns the canonical ID (hex) and key size if id is a valid f ID issued from -> to.
func (k *KME) ParseKeyID(f Format, id, from, to string) (string, int, bool) {
	b, ok := decodeID(f, id)
	if !ok || !hmac.Equal(b[12:], k.tag(b, from, to)) {
		return "", 0, false
	}
	size := sizeOf(f, b)
	return hex.EncodeToString(b[:]), size, CheckKeySize(size) == nil
}

// CanonID returns the canonical ID (hex) of a well-formed f ID, whoever issued it: for ETSI any
// UUID, since keys handed over from another QKD network carry that network's key IDs.
func CanonID(f Format, id string) (string, bool) {
	if f == ETSI {
		return UUIDToCanon(id)
	}
	b, ok := decodeID(f, id)
	return hex.EncodeToString(b[:]), ok
}

// ExternalID formats a canonical ID the way protocol f shows it.
func ExternalID(f Format, canon string) string {
	var b [16]byte
	_, _ = hex.Decode(b[:], []byte(canon))
	return encodeID(f, b)
}

// UUIDToCanon converts an ETSI GS QKD 020 key_id (any UUID) to a canonical ID.
func UUIDToCanon(id string) (string, bool) {
	u, err := uuid.Parse(id)
	return hex.EncodeToString(u[:]), err == nil
}

// CanonToUUID formats a canonical ID as an ETSI GS QKD 020 key_id.
func CanonToUUID(canon string) string { return ExternalID(ETSI, canon) }

func (k *KME) tag(b [16]byte, from, to string) []byte {
	return derive(k.seed, "bind:"+from+"|"+to+"|"+string(b[:12]), 4)
}

func decodeID(f Format, id string) ([16]byte, bool) {
	if f == ETSI {
		u, err := uuid.Parse(id)
		return u, err == nil
	}
	var b [16]byte
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 16 {
		return b, false
	}
	copy(b[:], raw)
	return b, true
}

func encodeID(f Format, b [16]byte) string {
	if f == ETSI {
		return uuid.UUID(b).String()
	}
	return hex.EncodeToString(b[:])
}

func sizeOf(f Format, b [16]byte) int {
	if f == ETSI {
		return int(binary.BigEndian.Uint16(b[4:6]))
	}
	return int(binary.BigEndian.Uint16(b[0:2]))
}

// CheckKeySize validates a key size in bits; the multiple-of-8 message is ETSI 014 §6.2's.
func CheckKeySize(size int) error {
	if size%8 != 0 {
		return fmt.Errorf("size shall be a multiple of 8")
	}
	if size < MinKeySize || size > MaxKeySize {
		return fmt.Errorf("unsupported size: %d (size is in bits: %d..%d)", size, MinKeySize, MaxKeySize)
	}
	return nil
}

// derive is HKDF-SHA256(secret, info) of n bytes.
func derive(secret []byte, info string, n int) []byte {
	key, err := hkdf.Key(sha256.New, secret, nil, info, n)
	if err != nil {
		panic(err) // only on length > 255*32 bytes, excluded by CheckKeySize
	}
	return key
}

func xor(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func MustRandom(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never returns an error
	return b
}
