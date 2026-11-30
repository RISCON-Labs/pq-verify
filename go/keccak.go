package main

import (
	"encoding/binary"
	"math/bits"
)

// Keccak-f[1600], SHA-3 and SHAKE (FIPS 202), implemented from the specification.

var keccakRC [24]uint64
var keccakRot [24]int
var keccakPi [24]int

func init() {
	// Round constants from the degree-8 LFSR x^8+x^6+x^5+x^4+1.
	r := byte(1)
	for i := 0; i < 24; i++ {
		var c uint64
		for j := 0; j < 7; j++ {
			bit := r & 1
			if r&0x80 != 0 {
				r = (r << 1) ^ 0x71
			} else {
				r <<= 1
			}
			if bit != 0 {
				c |= 1 << uint((1<<uint(j))-1)
			}
		}
		keccakRC[i] = c
	}
	// Rho offsets and pi lane permutation.
	x, y := 1, 0
	for t := 0; t < 24; t++ {
		keccakRot[t] = ((t + 1) * (t + 2) / 2) % 64
		nx, ny := y, (2*x+3*y)%5
		keccakPi[t] = nx + 5*ny
		x, y = nx, ny
	}
}

func keccakF1600(st *[25]uint64) {
	var bc [5]uint64
	for r := 0; r < 24; r++ {
		for i := 0; i < 5; i++ {
			bc[i] = st[i] ^ st[i+5] ^ st[i+10] ^ st[i+15] ^ st[i+20]
		}
		for i := 0; i < 5; i++ {
			t := bc[(i+4)%5] ^ bits.RotateLeft64(bc[(i+1)%5], 1)
			for j := 0; j < 25; j += 5 {
				st[j+i] ^= t
			}
		}
		t := st[1]
		for i := 0; i < 24; i++ {
			j := keccakPi[i]
			b := st[j]
			st[j] = bits.RotateLeft64(t, keccakRot[i])
			t = b
		}
		for j := 0; j < 25; j += 5 {
			for i := 0; i < 5; i++ {
				bc[i] = st[j+i]
			}
			for i := 0; i < 5; i++ {
				st[j+i] ^= (^bc[(i+1)%5]) & bc[(i+2)%5]
			}
		}
		st[0] ^= keccakRC[r]
	}
}

type sponge struct {
	st        [25]uint64
	buf       [168]byte
	n         int
	rate      int
	ds        byte
	squeezing bool
	off       int
}

func newSponge(rate int, ds byte) *sponge { return &sponge{rate: rate, ds: ds} }

func newSHAKE128() *sponge { return newSponge(168, 0x1f) }
func newSHAKE256() *sponge { return newSponge(136, 0x1f) }

func newSHA3(size int) *sponge {
	return newSponge(200-2*size, 0x06)
}

func (s *sponge) absorbBlock() {
	for i := 0; i < s.rate/8; i++ {
		s.st[i] ^= binary.LittleEndian.Uint64(s.buf[8*i:])
	}
	keccakF1600(&s.st)
}

func (s *sponge) Write(p []byte) {
	for len(p) > 0 {
		c := copy(s.buf[s.n:s.rate], p)
		s.n += c
		p = p[c:]
		if s.n == s.rate {
			s.absorbBlock()
			s.n = 0
		}
	}
}

func (s *sponge) serialize() {
	for i := 0; i < s.rate/8; i++ {
		binary.LittleEndian.PutUint64(s.buf[8*i:], s.st[i])
	}
	s.off = 0
}

func (s *sponge) finish() {
	for i := s.n; i < s.rate; i++ {
		s.buf[i] = 0
	}
	s.buf[s.n] ^= s.ds
	s.buf[s.rate-1] ^= 0x80
	s.absorbBlock()
	s.squeezing = true
	s.serialize()
}

func (s *sponge) Read(out []byte) {
	if !s.squeezing {
		s.finish()
	}
	for len(out) > 0 {
		if s.off == s.rate {
			keccakF1600(&s.st)
			s.serialize()
		}
		c := copy(out, s.buf[s.off:s.rate])
		s.off += c
		out = out[c:]
	}
}

func shake128(outLen int, parts ...[]byte) []byte {
	s := newSHAKE128()
	for _, p := range parts {
		s.Write(p)
	}
	out := make([]byte, outLen)
	s.Read(out)
	return out
}

func shake256(outLen int, parts ...[]byte) []byte {
	s := newSHAKE256()
	for _, p := range parts {
		s.Write(p)
	}
	out := make([]byte, outLen)
	s.Read(out)
	return out
}

func sha3Sum(size int, parts ...[]byte) []byte {
	s := newSHA3(size)
	for _, p := range parts {
		s.Write(p)
	}
	out := make([]byte, size)
	s.Read(out)
	return out
}
