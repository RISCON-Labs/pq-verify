package main

import (
	"encoding/binary"
	"math/big"
	"math/bits"
)

// SHA-2 family (FIPS 180-4). All constants are derived at start-up from their
// definitions (fractional parts of square/cube roots of primes) rather than typed in.

var k256 [64]uint32
var k512 [80]uint64
var iv256, iv224 [8]uint32
var iv512, iv384, iv512_224, iv512_256 [8]uint64

func firstPrimes(n int) []int64 {
	var ps []int64
	for c := int64(2); len(ps) < n; c++ {
		ok := true
		for _, p := range ps {
			if p*p > c {
				break
			}
			if c%p == 0 {
				ok = false
				break
			}
		}
		if ok {
			ps = append(ps, c)
		}
	}
	return ps
}

func icbrt(n *big.Int) *big.Int {
	x := new(big.Int).Lsh(big.NewInt(1), uint(n.BitLen()/3+2))
	three := big.NewInt(3)
	for {
		x2 := new(big.Int).Mul(x, x)
		y := new(big.Int).Div(n, x2)
		y.Add(y, new(big.Int).Lsh(x, 1))
		y.Div(y, three)
		if y.Cmp(x) >= 0 {
			return x
		}
		x = y
	}
}

func low64(b *big.Int) uint64 {
	m := new(big.Int).And(b, new(big.Int).SetUint64(^uint64(0)))
	return m.Uint64()
}

func init() {
	ps := firstPrimes(80)
	for i := 0; i < 80; i++ {
		p := big.NewInt(ps[i])
		k512[i] = low64(icbrt(new(big.Int).Lsh(p, 192)))
		if i < 64 {
			k256[i] = uint32(low64(icbrt(new(big.Int).Lsh(p, 96))))
		}
	}
	for i := 0; i < 8; i++ {
		iv512[i] = low64(new(big.Int).Sqrt(new(big.Int).Lsh(big.NewInt(ps[i]), 128)))
		iv384[i] = low64(new(big.Int).Sqrt(new(big.Int).Lsh(big.NewInt(ps[8+i]), 128)))
		iv256[i] = uint32(iv512[i] >> 32)
		iv224[i] = uint32(iv384[i])
	}
	gen := func(name string) [8]uint64 {
		var iv [8]uint64
		for i := range iv {
			iv[i] = iv512[i] ^ 0xa5a5a5a5a5a5a5a5
		}
		h := &sha512{h: iv, size: 64}
		h.Write([]byte(name))
		d := h.Sum()
		var out [8]uint64
		for i := range out {
			out[i] = binary.BigEndian.Uint64(d[8*i:])
		}
		return out
	}
	iv512_224 = gen("SHA-512/224")
	iv512_256 = gen("SHA-512/256")
}

// ---------------- SHA-256 / SHA-224 ----------------

type sha256 struct {
	h    [8]uint32
	buf  [64]byte
	nb   int
	len  uint64
	size int
}

func newSHA256() *sha256 { return &sha256{h: iv256, size: 32} }
func newSHA224() *sha256 { return &sha256{h: iv224, size: 28} }

func (s *sha256) block(p []byte) {
	var w [64]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(p[4*i:])
	}
	for i := 16; i < 64; i++ {
		s0 := bits.RotateLeft32(w[i-15], -7) ^ bits.RotateLeft32(w[i-15], -18) ^ (w[i-15] >> 3)
		s1 := bits.RotateLeft32(w[i-2], -17) ^ bits.RotateLeft32(w[i-2], -19) ^ (w[i-2] >> 10)
		w[i] = w[i-16] + s0 + w[i-7] + s1
	}
	a, b, c, d, e, f, g, h := s.h[0], s.h[1], s.h[2], s.h[3], s.h[4], s.h[5], s.h[6], s.h[7]
	for i := 0; i < 64; i++ {
		S1 := bits.RotateLeft32(e, -6) ^ bits.RotateLeft32(e, -11) ^ bits.RotateLeft32(e, -25)
		ch := (e & f) ^ (^e & g)
		t1 := h + S1 + ch + k256[i] + w[i]
		S0 := bits.RotateLeft32(a, -2) ^ bits.RotateLeft32(a, -13) ^ bits.RotateLeft32(a, -22)
		maj := (a & b) ^ (a & c) ^ (b & c)
		t2 := S0 + maj
		h, g, f, e, d, c, b, a = g, f, e, d+t1, c, b, a, t1+t2
	}
	s.h[0] += a
	s.h[1] += b
	s.h[2] += c
	s.h[3] += d
	s.h[4] += e
	s.h[5] += f
	s.h[6] += g
	s.h[7] += h
}

func (s *sha256) Write(p []byte) {
	s.len += uint64(len(p))
	if s.nb > 0 {
		c := copy(s.buf[s.nb:], p)
		s.nb += c
		p = p[c:]
		if s.nb == 64 {
			s.block(s.buf[:])
			s.nb = 0
		}
	}
	for len(p) >= 64 {
		s.block(p[:64])
		p = p[64:]
	}
	if len(p) > 0 {
		s.nb = copy(s.buf[:], p)
	}
}

func (s *sha256) clone() *sha256 { c := *s; return &c }

func (s *sha256) Sum() []byte {
	c := *s
	total := c.len
	pad := []byte{0x80}
	c.Write(pad)
	for c.nb != 56 {
		c.Write([]byte{0})
	}
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], total*8)
	c.Write(l[:])
	out := make([]byte, 32)
	for i := 0; i < 8; i++ {
		binary.BigEndian.PutUint32(out[4*i:], c.h[i])
	}
	return out[:s.size]
}

func sha256Sum(parts ...[]byte) []byte {
	s := newSHA256()
	for _, p := range parts {
		s.Write(p)
	}
	return s.Sum()
}

func sha224Sum(parts ...[]byte) []byte {
	s := newSHA224()
	for _, p := range parts {
		s.Write(p)
	}
	return s.Sum()
}

// ---------------- SHA-512 family ----------------

type sha512 struct {
	h    [8]uint64
	buf  [128]byte
	nb   int
	len  uint64
	size int
}

func newSHA512() *sha512     { return &sha512{h: iv512, size: 64} }
func newSHA384() *sha512     { return &sha512{h: iv384, size: 48} }
func newSHA512_224() *sha512 { return &sha512{h: iv512_224, size: 28} }
func newSHA512_256() *sha512 { return &sha512{h: iv512_256, size: 32} }

func (s *sha512) block(p []byte) {
	var w [80]uint64
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint64(p[8*i:])
	}
	for i := 16; i < 80; i++ {
		s0 := bits.RotateLeft64(w[i-15], -1) ^ bits.RotateLeft64(w[i-15], -8) ^ (w[i-15] >> 7)
		s1 := bits.RotateLeft64(w[i-2], -19) ^ bits.RotateLeft64(w[i-2], -61) ^ (w[i-2] >> 6)
		w[i] = w[i-16] + s0 + w[i-7] + s1
	}
	a, b, c, d, e, f, g, h := s.h[0], s.h[1], s.h[2], s.h[3], s.h[4], s.h[5], s.h[6], s.h[7]
	for i := 0; i < 80; i++ {
		S1 := bits.RotateLeft64(e, -14) ^ bits.RotateLeft64(e, -18) ^ bits.RotateLeft64(e, -41)
		ch := (e & f) ^ (^e & g)
		t1 := h + S1 + ch + k512[i] + w[i]
		S0 := bits.RotateLeft64(a, -28) ^ bits.RotateLeft64(a, -34) ^ bits.RotateLeft64(a, -39)
		maj := (a & b) ^ (a & c) ^ (b & c)
		t2 := S0 + maj
		h, g, f, e, d, c, b, a = g, f, e, d+t1, c, b, a, t1+t2
	}
	s.h[0] += a
	s.h[1] += b
	s.h[2] += c
	s.h[3] += d
	s.h[4] += e
	s.h[5] += f
	s.h[6] += g
	s.h[7] += h
}

func (s *sha512) Write(p []byte) {
	s.len += uint64(len(p))
	if s.nb > 0 {
		c := copy(s.buf[s.nb:], p)
		s.nb += c
		p = p[c:]
		if s.nb == 128 {
			s.block(s.buf[:])
			s.nb = 0
		}
	}
	for len(p) >= 128 {
		s.block(p[:128])
		p = p[128:]
	}
	if len(p) > 0 {
		s.nb = copy(s.buf[:], p)
	}
}

func (s *sha512) clone() *sha512 { c := *s; return &c }

func (s *sha512) Sum() []byte {
	c := *s
	total := c.len
	c.Write([]byte{0x80})
	for c.nb != 112 {
		c.Write([]byte{0})
	}
	var l [16]byte
	binary.BigEndian.PutUint64(l[0:], total>>61)
	binary.BigEndian.PutUint64(l[8:], total<<3)
	c.Write(l[:])
	out := make([]byte, 64)
	for i := 0; i < 8; i++ {
		binary.BigEndian.PutUint64(out[8*i:], c.h[i])
	}
	return out[:s.size]
}

func sha512Gen(mk func() *sha512, parts ...[]byte) []byte {
	s := mk()
	for _, p := range parts {
		s.Write(p)
	}
	return s.Sum()
}

func sha512Sum(parts ...[]byte) []byte    { return sha512Gen(newSHA512, parts...) }
func sha384Sum(parts ...[]byte) []byte    { return sha512Gen(newSHA384, parts...) }
func sha512_224Sum(parts ...[]byte) []byte { return sha512Gen(newSHA512_224, parts...) }
func sha512_256Sum(parts ...[]byte) []byte { return sha512Gen(newSHA512_256, parts...) }

// ---------------- HMAC / MGF1 ----------------

type hashFn func(parts ...[]byte) []byte

func hmac(hf hashFn, blockSize int, key []byte, msg ...[]byte) []byte {
	if len(key) > blockSize {
		key = hf(key)
	}
	ipad := make([]byte, blockSize)
	opad := make([]byte, blockSize)
	copy(ipad, key)
	copy(opad, key)
	for i := range ipad {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	parts := append([][]byte{ipad}, msg...)
	inner := hf(parts...)
	return hf(opad, inner)
}

func mgf1(hf hashFn, seed []byte, l int) []byte {
	var t []byte
	for c := uint32(0); len(t) < l; c++ {
		var cb [4]byte
		binary.BigEndian.PutUint32(cb[:], c)
		t = append(t, hf(seed, cb[:])...)
	}
	return t[:l]
}
