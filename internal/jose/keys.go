package jose

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"math"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/bowerbird-si/laravel-go-oidc/internal/strictjson"
)

const MaxKeys = 64
const MaxJWKSBytes = 1 << 20

// Key holds an immutable public key with optional JOSE constraints.
type Key struct {
	public  any
	kid     string
	alg     Algorithm
	pssOnly bool
	remote  bool
}

func (k Key) KeyID() string { return k.kid }

func (k Key) WithKeyID(kid string) Key {
	k.kid = kid
	return k
}

func (k Key) compatible(alg Algorithm) bool {
	if (k.alg != "" && k.alg != alg) || alg.Hash() == 0 {
		return false
	}
	switch public := k.public.(type) {
	case rsaKey:
		return strings.HasPrefix(string(alg), "PS") || (!k.pssOnly && strings.HasPrefix(string(alg), "RS"))
	case *ecdsa.PublicKey:
		return (alg == ES256 && public.Curve == elliptic.P256()) || (alg == ES384 && public.Curve == elliptic.P384())
	case ed25519.PublicKey:
		return alg == EdDSA
	}
	return false
}

func (k Key) verify(alg Algorithm, input, sig []byte) bool {
	if !k.compatible(alg) {
		return false
	}
	if public, ok := k.public.(ed25519.PublicKey); ok {
		return ed25519.Verify(public, input, sig)
	}
	hash := alg.Hash()
	h := hash.New()
	h.Write(input)
	digest := h.Sum(nil)
	switch public := k.public.(type) {
	case rsaKey:
		return public.verify(alg, digest, sig)
	case *ecdsa.PublicKey:
		width := (public.Params().BitSize + 7) / 8
		return len(sig) == 2*width && ecdsa.Verify(public, digest,
			new(big.Int).SetBytes(sig[:width]), new(big.Int).SetBytes(sig[width:]))
	}
	return false
}

var (
	oidRSA = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
)

func parseSPKI(der []byte) (any, bool, error) {
	var sequence, identifier asn1.RawValue
	rest, err := asn1.Unmarshal(der, &sequence)
	if err != nil || len(rest) != 0 || !isDERSequence(sequence) {
		return nil, false, ErrInvalidKey
	}
	bits, err := asn1.Unmarshal(sequence.Bytes, &identifier)
	if err != nil || !isDERSequence(identifier) {
		return nil, false, ErrInvalidKey
	}
	var oid asn1.ObjectIdentifier
	params, err := asn1.Unmarshal(identifier.Bytes, &oid)
	if err != nil {
		return nil, false, ErrInvalidKey
	}
	pss := oid.Equal(oidPSS)
	if pss || oid.Equal(oidRSA) {
		if (pss && len(params) != 0) || (!pss && !bytes.Equal(params, asn1.NullBytes)) {
			return nil, false, ErrInvalidKey
		}
		var public asn1.BitString
		if rest, err := asn1.Unmarshal(bits, &public); err != nil || len(rest) != 0 || public.BitLength != len(public.Bytes)*8 {
			return nil, false, ErrInvalidKey
		}
		key, err := parsePKCS1(public.Bytes)
		return key, pss, err
	}
	public, err := x509.ParsePKIXPublicKey(der)
	return public, false, err
}

func isDERSequence(value asn1.RawValue) bool {
	return value.Class == asn1.ClassUniversal && value.Tag == asn1.TagSequence && value.IsCompound
}

func ParseKey(data []byte) (Key, error) {
	data = bytes.TrimSpace(data)
	if bytes.HasPrefix(data, []byte("{")) {
		obj, err := strictjson.Object(data)
		if err != nil {
			return Key{}, ErrInvalidKey
		}
		return parseJWK(obj, false)
	}
	block, rest := pem.Decode(data)
	if block == nil || !bytes.HasPrefix(data, []byte("-----BEGIN "+block.Type+"-----")) ||
		bytes.Count(data, []byte("-----BEGIN ")) != 1 || len(bytes.TrimSpace(rest)) != 0 || len(block.Headers) != 0 {
		return Key{}, ErrInvalidKey
	}
	var key Key
	var err error
	switch block.Type {
	case "PUBLIC KEY":
		key.public, key.pssOnly, err = parseSPKI(block.Bytes)
	case "RSA PUBLIC KEY":
		key.public, err = parsePKCS1(block.Bytes)
	case "CERTIFICATE":
		var cert *x509.Certificate
		cert, err = x509.ParseCertificate(block.Bytes)
		if err == nil {
			key.public, key.pssOnly, err = parseSPKI(cert.RawSubjectPublicKeyInfo)
		} else {
			key.public, key.pssOnly, err = parseWideExponentCertificate(block.Bytes)
		}
	default:
		return Key{}, ErrInvalidKey
	}
	if err != nil {
		return Key{}, ErrInvalidKey
	}
	switch public := key.public.(type) {
	case rsaKey:
	case *ecdsa.PublicKey:
		if public.Curve != elliptic.P256() && public.Curve != elliptic.P384() {
			return Key{}, ErrInvalidKey
		}
	case ed25519.PublicKey:
	default:
		return Key{}, ErrInvalidKey
	}
	return key, nil
}

// x509.ParseCertificate cannot store a four-byte unsigned exponent in a
// 32-bit int. On that path, read the RFC 5280 certificate envelope and take
// the key from the authenticated-config input, without using the certificate
// for identity, path or signature validation.
func parseWideExponentCertificate(der []byte) (any, bool, error) {
	var cert struct {
		TBS                asn1.RawValue
		SignatureAlgorithm struct {
			OID        asn1.ObjectIdentifier
			Parameters asn1.RawValue `asn1:"optional"`
		}
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(der, &cert)
	if err != nil || len(rest) != 0 || !isDERSequence(cert.TBS) || cert.Signature.BitLength == 0 {
		return nil, false, ErrInvalidKey
	}
	var tbs struct {
		Version   int `asn1:"optional,explicit,tag:0,default:0"`
		Serial    *big.Int
		Signature asn1.RawValue
		Issuer    asn1.RawValue
		Validity  struct {
			NotBefore time.Time
			NotAfter  time.Time
		}
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		IssuerID   asn1.BitString `asn1:"optional,tag:1"`
		SubjectID  asn1.BitString `asn1:"optional,tag:2"`
		Extensions asn1.RawValue  `asn1:"optional,explicit,tag:3"`
	}
	rest, err = asn1.Unmarshal(cert.TBS.FullBytes, &tbs)
	if err != nil || len(rest) != 0 || tbs.Version < 0 || tbs.Version > 2 || !isDERSequence(tbs.Signature) ||
		!isDERSequence(tbs.Issuer) || !isDERSequence(tbs.Subject) {
		return nil, false, ErrInvalidKey
	}
	public, pss, err := parseSPKI(tbs.PublicKey.FullBytes)
	rsa, ok := public.(rsaKey)
	if err != nil || !ok || rsa.exponent <= math.MaxInt32 {
		return nil, false, ErrInvalidKey
	}
	return public, pss, nil
}

func parseJWK(obj map[string]any, apple bool) (Key, error) {
	kty, _ := obj["kty"].(string)
	kid, _ := obj["kid"].(string)
	if obj["kid"] != nil && kid == "" && obj["kid"] != "" {
		return Key{}, ErrInvalidKey
	}
	if apple && (kty != "RSA" || strings.TrimSpace(kid) == "") {
		return Key{}, ErrInvalidKey
	}
	if use, exists := obj["use"]; exists && (use != nil || apple) && use != "sig" {
		return Key{}, ErrInvalidKey
	}
	if ops, exists := obj["key_ops"]; exists && (ops != nil || apple) {
		values, ok := StringList(ops)
		if !ok || !slices.Contains(values, "verify") {
			return Key{}, ErrInvalidKey
		}
	}
	key := Key{kid: kid}
	if value, exists := obj["alg"]; exists && (value != nil || apple) {
		name, _ := value.(string)
		key.alg = Algorithm(name)
		if key.alg.Hash() == 0 || (apple && key.alg != RS256) {
			return Key{}, ErrInvalidKey
		}
	}
	field := func(name string) []byte {
		s, _ := obj[name].(string)
		b, err := Decode(s)
		if err != nil {
			return nil
		}
		return b
	}
	switch kty {
	case "RSA":
		n, e := field("n"), field("e")
		if apple && (len(n) == 0 || n[0] == 0 || len(e) == 0 || e[0] == 0) {
			return Key{}, ErrInvalidKey
		}
		n = bytes.TrimLeft(n, "\x00")
		e = bytes.TrimLeft(e, "\x00")
		if len(n) > 1024 || len(e) > 4 {
			return Key{}, ErrInvalidKey
		}
		modulus, exponent := new(big.Int).SetBytes(n), new(big.Int).SetBytes(e).Uint64()
		rsaPublic, err := newRSAKey(modulus, exponent)
		if err != nil {
			return Key{}, err
		}
		key.public = rsaPublic
	case "EC":
		var curve elliptic.Curve
		switch obj["crv"] {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return Key{}, ErrInvalidKey
		}
		x, y := field("x"), field("y")
		width := (curve.Params().BitSize + 7) / 8
		if len(x) != width || len(y) != width {
			return Key{}, ErrInvalidKey
		}
		point := make([]byte, 1+2*width)
		point[0] = 4 // SEC 1 uncompressed point.
		copy(point[1:], x)
		copy(point[1+width:], y)
		public, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return Key{}, ErrInvalidKey
		}
		key.public = public
	case "OKP":
		x := field("x")
		if obj["crv"] != "Ed25519" || len(x) != ed25519.PublicKeySize {
			return Key{}, ErrInvalidKey
		}
		key.public = ed25519.PublicKey(x)
	default:
		return Key{}, ErrInvalidKey
	}
	if key.alg != "" && !key.compatible(key.alg) {
		return Key{}, ErrInvalidKey
	}
	if apple {
		key.alg = RS256
	}
	return key, nil
}

// ParseKeys parses a JWKS, filtering malformed and ineligible individual keys.
func ParseKeys(data []byte, apple bool) ([]Key, error) {
	if len(data) > MaxJWKSBytes {
		return nil, ErrJwksFailed
	}
	var entries []any
	if apple {
		obj, err := strictjson.Object(data)
		if err != nil {
			return nil, ErrJwksFailed
		}
		entries, _ = obj["keys"].([]any)
	} else {
		// Isolate each entry so an ambiguous or malformed key cannot hide its siblings.
		raw, err := rawKeys(data)
		if err != nil {
			return nil, ErrJwksFailed
		}
		entries = make([]any, len(raw))
		for i, entry := range raw {
			entries[i], _ = strictjson.Object(entry)
		}
	}
	if entries == nil || len(entries) > MaxKeys {
		return nil, ErrJwksFailed
	}
	keys := make([]Key, 0, len(entries))
	for _, entry := range entries {
		obj, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if key, err := parseJWK(obj, apple); err == nil {
			key.remote = true
			keys = append(keys, key)
		}
	}
	if apple && len(keys) == 0 {
		return nil, ErrJwksFailed
	}
	return keys, nil
}

func StringList(value any) ([]string, bool) {
	list, ok := value.([]any)
	if !ok {
		return nil, false
	}
	result := make([]string, len(list))
	for i, value := range list {
		result[i], ok = value.(string)
		if !ok {
			return nil, false
		}
	}
	return result, true
}
