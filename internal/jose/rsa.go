package jose

import (
	"bytes"
	"crypto"
	"crypto/fips140"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/asn1"
	"encoding/binary"
	"math"
	"math/big"
	"strings"
)

// rsaKey keeps the full JWK/DER exponent on 32-bit platforms. Go's crypto/rsa
// accepts a positive signed 32-bit exponent. For the upper half of the 4-byte
// exponent range, use only a public modular exponentiation and verify the
// RFC 8017 encoding. FIPS-only mode uses the Go cryptographic module exclusively.
type rsaKey struct {
	modulus  *big.Int
	exponent uint64
}

func (key rsaKey) verify(alg Algorithm, digest, signature []byte) bool {
	hash := alg.Hash()
	pss := strings.HasPrefix(string(alg), "PS")
	if key.exponent <= math.MaxInt32 {
		public := rsa.PublicKey{N: key.modulus, E: int(key.exponent)}
		if pss {
			return rsa.VerifyPSS(&public, hash, digest, signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
		return rsa.VerifyPKCS1v15(&public, hash, digest, signature) == nil
	}
	bits := key.modulus.BitLen()
	if fips140.Enforced() || len(signature) != (bits+7)/8 {
		return false
	}
	number := new(big.Int).SetBytes(signature)
	if number.Cmp(key.modulus) >= 0 {
		return false
	}
	number.Exp(number, new(big.Int).SetUint64(key.exponent), key.modulus)
	if pss {
		emBits := bits - 1
		emLength := (emBits + 7) / 8
		if number.BitLen() > emLength*8 {
			return false
		}
		return verifyPSS(hash, digest, number.FillBytes(make([]byte, emLength)), emBits)
	}
	return verifyPKCS1(hash, digest, number.FillBytes(make([]byte, len(signature))))
}

func verifyPKCS1(hash crypto.Hash, digest, encoded []byte) bool {
	// All supported SHA-2 digest OIDs end in 1 (256), 2 (384) or 3 (512).
	identifier := byte(1)
	if hash == crypto.SHA384 {
		identifier = 2
	} else if hash == crypto.SHA512 {
		identifier = 3
	}
	size := byte(hash.Size())
	digestInfo := []byte{0x30, size + 17, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, identifier, 0x05, 0x00, 0x04, size}
	padEnd := len(encoded) - len(digestInfo) - len(digest) - 1
	if padEnd < 10 || encoded[0] != 0 || encoded[1] != 1 || encoded[padEnd] != 0 {
		return false
	}
	for _, b := range encoded[2:padEnd] {
		if b != 0xff {
			return false
		}
	}
	return bytes.Equal(encoded[padEnd+1:padEnd+1+len(digestInfo)], digestInfo) &&
		subtle.ConstantTimeCompare(encoded[len(encoded)-len(digest):], digest) == 1
}

func verifyPSS(hash crypto.Hash, digest, encoded []byte, emBits int) bool {
	size := hash.Size()
	unused := uint(len(encoded)*8 - emBits)
	if len(encoded) < 2*size+2 || encoded[len(encoded)-1] != 0xbc || encoded[0]>>(8-unused) != 0 {
		return false
	}
	db := encoded[:len(encoded)-size-1]
	reference := encoded[len(db) : len(encoded)-1]
	h := hash.New()
	var counter [4]byte
	for block, offset := uint32(0), 0; offset < len(db); block++ {
		binary.BigEndian.PutUint32(counter[:], block)
		h.Reset()
		h.Write(reference)
		h.Write(counter[:])
		for _, b := range h.Sum(nil) {
			if offset == len(db) {
				break
			}
			db[offset] ^= b
			offset++
		}
	}
	db[0] &= 0xff >> unused
	saltStart := len(db) - size
	if db[saltStart-1] != 1 {
		return false
	}
	for _, b := range db[:saltStart-1] {
		if b != 0 {
			return false
		}
	}
	h.Reset()
	h.Write(make([]byte, 8))
	h.Write(digest)
	h.Write(db[saltStart:])
	return subtle.ConstantTimeCompare(reference, h.Sum(nil)) == 1
}

func newRSAKey(n *big.Int, e uint64) (rsaKey, error) {
	if n == nil || n.Sign() <= 0 || n.Bit(0) != 1 || n.BitLen() < 2048 || n.BitLen() > 8192 ||
		e < 3 || e > math.MaxUint32 || e%2 == 0 {
		return rsaKey{}, ErrInvalidKey
	}
	return rsaKey{modulus: n, exponent: e}, nil
}

func parsePKCS1(der []byte) (rsaKey, error) {
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &seq); err != nil || len(rest) != 0 ||
		seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return rsaKey{}, ErrInvalidKey
	}
	var n, e *big.Int
	second, err := asn1.Unmarshal(seq.Bytes, &n)
	if err != nil {
		return rsaKey{}, ErrInvalidKey
	}
	rest, err := asn1.Unmarshal(second, &e)
	if err != nil || len(rest) != 0 || !e.IsUint64() {
		return rsaKey{}, ErrInvalidKey
	}
	return newRSAKey(n, e.Uint64())
}
