package kms

// KeyBackend is the source of all key material a KME hands out (the port). The KME only asks
// it for bytes; key IDs, delivery, handover and the protocols stay in the KME. The default is
// Simulated; a backend for QKD devices or a hardware RNG replaces it by setting KME.Keys.
type KeyBackend interface {
	// LinkKey returns n bytes of key id on the QKD link a-b (a == b: keys within node a). Both
	// KMEs of the link get the same bytes for the same id, and nothing is sent between them.
	LinkKey(a, b, id string, n int) []byte
	// Random returns n fresh random bytes: keys that leave their QKD link, SKIP entropy.
	Random(n int) []byte
}

// DefaultSeed is the link secret when KEY_SEED is not set: public, so its keys are predictable
// (a lab default; every test uses it).
var DefaultSeed = []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}

// Simulated is the default KeyBackend: pseudo-random keys, HKDF-SHA256 over a link secret
// derived from Seed, which both KMEs of a QKD link share (KEY_SEED).
type Simulated struct{ Seed []byte }

func (s Simulated) LinkKey(a, b, id string, n int) []byte {
	if a > b {
		a, b = b, a
	}
	return derive(derive(s.Seed, "link:"+a+"|"+b, 32), id, n)
}

func (Simulated) Random(n int) []byte { return MustRandom(n) }
