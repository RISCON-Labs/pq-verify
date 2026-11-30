package main

// FIPS 203 ML-KEM, implemented from the specification.

const kemQ = 3329

type kpoly [256]int32

type kemParams struct {
	name                  string
	k, eta1, eta2, du, dv int
}

func kemParam(name string) *kemParams {
	switch name {
	case "ML-KEM-512":
		return &kemParams{name, 2, 3, 2, 10, 4}
	case "ML-KEM-768":
		return &kemParams{name, 3, 2, 2, 10, 4}
	case "ML-KEM-1024":
		return &kemParams{name, 4, 2, 2, 11, 5}
	}
	return nil
}

func (p *kemParams) ekLen() int { return 384*p.k + 32 }
func (p *kemParams) dkLen() int { return 768*p.k + 96 }
func (p *kemParams) ctLen() int { return 32 * (p.du*p.k + p.dv) }

var kemZetas [128]int32  // 17^BitRev7(i)
var kemGammas [128]int32 // 17^(2*BitRev7(i)+1)

func brv(x, n int) int {
	r := 0
	for i := 0; i < n; i++ {
		r = (r << 1) | ((x >> uint(i)) & 1)
	}
	return r
}

func powmod(b, e, m int64) int64 {
	r := int64(1)
	b %= m
	for e > 0 {
		if e&1 == 1 {
			r = r * b % m
		}
		b = b * b % m
		e >>= 1
	}
	return r
}

func init() {
	for i := 0; i < 128; i++ {
		kemZetas[i] = int32(powmod(17, int64(brv(i, 7)), kemQ))
		kemGammas[i] = int32(powmod(17, int64(2*brv(i, 7)+1), kemQ))
	}
}

func kmod(x int32) int32 {
	r := x % kemQ
	r += kemQ & (r >> 31)
	return r
}

func kemNTT(f *kpoly) {
	i := 1
	for l := 128; l >= 2; l >>= 1 {
		for start := 0; start < 256; start += 2 * l {
			z := kemZetas[i]
			i++
			for j := start; j < start+l; j++ {
				t := kmod(z * f[j+l])
				f[j+l] = kmod(f[j] - t)
				f[j] = kmod(f[j] + t)
			}
		}
	}
}

func kemInvNTT(f *kpoly) {
	i := 127
	for l := 2; l <= 128; l <<= 1 {
		for start := 0; start < 256; start += 2 * l {
			z := kemZetas[i]
			i--
			for j := start; j < start+l; j++ {
				t := f[j]
				f[j] = kmod(t + f[j+l])
				f[j+l] = kmod(z * kmod(f[j+l]-t))
			}
		}
	}
	for j := 0; j < 256; j++ {
		f[j] = kmod(f[j] * 3303)
	}
}

// acc += a ∘ b in the NTT domain.
func kemMulAcc(acc, a, b *kpoly) {
	for i := 0; i < 128; i++ {
		a0, a1, b0, b1 := a[2*i], a[2*i+1], b[2*i], b[2*i+1]
		c0 := kmod(a0*b0) + kmod(kmod(a1*b1)*kemGammas[i])
		c1 := kmod(a0*b1) + kmod(a1*b0)
		acc[2*i] = kmod(acc[2*i] + c0)
		acc[2*i+1] = kmod(acc[2*i+1] + c1)
	}
}

func byteEncodeK(f *kpoly, d int, out []byte) {
	var acc uint64
	nb, pos := 0, 0
	for i := 0; i < 256; i++ {
		acc |= uint64(f[i]) << uint(nb)
		nb += d
		for nb >= 8 {
			out[pos] = byte(acc)
			pos++
			acc >>= 8
			nb -= 8
		}
	}
}

// byteDecodeK decodes d-bit values; for d == 12 values are reduced mod q.
func byteDecodeK(in []byte, d int, f *kpoly) {
	var acc uint64
	nb, pos := 0, 0
	mask := uint64(1)<<uint(d) - 1
	for i := 0; i < 256; i++ {
		for nb < d {
			acc |= uint64(in[pos]) << uint(nb)
			pos++
			nb += 8
		}
		v := int32(acc & mask)
		acc >>= uint(d)
		nb -= d
		if d == 12 {
			v = kmod(v)
		}
		f[i] = v
	}
}

func compressK(x int32, d uint) int32 {
	return int32(((uint64(x) << (d + 1)) + kemQ) / (2 * kemQ) & (1<<d - 1))
}

func decompressK(y int32, d uint) int32 {
	return int32((uint64(y)*kemQ + (1 << (d - 1))) >> d)
}

func sampleNTT(rho []byte, b1, b2 byte) kpoly {
	s := newSHAKE128()
	s.Write(rho)
	s.Write([]byte{b1, b2})
	var a kpoly
	var c [3]byte
	j := 0
	for j < 256 {
		s.Read(c[:])
		d1 := int32(c[0]) + 256*int32(c[1]&15)
		d2 := int32(c[1]>>4) + 16*int32(c[2])
		if d1 < kemQ {
			a[j] = d1
			j++
		}
		if d2 < kemQ && j < 256 {
			a[j] = d2
			j++
		}
	}
	return a
}

func cbd(eta int, b []byte) kpoly {
	var f kpoly
	bit := func(n int) int32 { return int32(b[n>>3]>>(uint(n)&7)) & 1 }
	for i := 0; i < 256; i++ {
		var x, y int32
		for j := 0; j < eta; j++ {
			x += bit(2*i*eta + j)
			y += bit(2*i*eta + eta + j)
		}
		f[i] = kmod(x - y)
	}
	return f
}

func prfK(eta int, s []byte, n byte) []byte {
	return shake256(64*eta, s, []byte{n})
}

func kpkeKeyGen(p *kemParams, d []byte) (ek, dk []byte) {
	g := sha3Sum(64, d, []byte{byte(p.k)})
	rho, sigma := g[:32], g[32:]
	k := p.k
	var A [4][4]kpoly
	for i := 0; i < k; i++ {
		for j := 0; j < k; j++ {
			A[i][j] = sampleNTT(rho, byte(j), byte(i))
		}
	}
	var s, e [4]kpoly
	n := byte(0)
	for i := 0; i < k; i++ {
		s[i] = cbd(p.eta1, prfK(p.eta1, sigma, n))
		n++
	}
	for i := 0; i < k; i++ {
		e[i] = cbd(p.eta1, prfK(p.eta1, sigma, n))
		n++
	}
	for i := 0; i < k; i++ {
		kemNTT(&s[i])
		kemNTT(&e[i])
	}
	ek = make([]byte, 384*k+32)
	dk = make([]byte, 384*k)
	for i := 0; i < k; i++ {
		var t kpoly
		for j := 0; j < k; j++ {
			kemMulAcc(&t, &A[i][j], &s[j])
		}
		for c := 0; c < 256; c++ {
			t[c] = kmod(t[c] + e[i][c])
		}
		byteEncodeK(&t, 12, ek[384*i:])
		byteEncodeK(&s[i], 12, dk[384*i:])
	}
	copy(ek[384*k:], rho)
	return
}

func kemKeyGenInternal(p *kemParams, d, z []byte) (ek, dk []byte) {
	ekp, dkp := kpkeKeyGen(p, d)
	ek = ekp
	dk = append(dk, dkp...)
	dk = append(dk, ek...)
	dk = append(dk, sha3Sum(32, ek)...)
	dk = append(dk, z...)
	return
}

func kpkeEncrypt(p *kemParams, ek, m, r []byte) []byte {
	k := p.k
	var that [4]kpoly
	for i := 0; i < k; i++ {
		byteDecodeK(ek[384*i:], 12, &that[i])
	}
	rho := ek[384*k:]
	var A [4][4]kpoly
	for i := 0; i < k; i++ {
		for j := 0; j < k; j++ {
			A[i][j] = sampleNTT(rho, byte(j), byte(i))
		}
	}
	var y, e1 [4]kpoly
	n := byte(0)
	for i := 0; i < k; i++ {
		y[i] = cbd(p.eta1, prfK(p.eta1, r, n))
		n++
	}
	for i := 0; i < k; i++ {
		e1[i] = cbd(p.eta2, prfK(p.eta2, r, n))
		n++
	}
	e2 := cbd(p.eta2, prfK(p.eta2, r, n))
	for i := 0; i < k; i++ {
		kemNTT(&y[i])
	}
	c := make([]byte, p.ctLen())
	for i := 0; i < k; i++ {
		var u kpoly
		for j := 0; j < k; j++ {
			kemMulAcc(&u, &A[j][i], &y[j])
		}
		kemInvNTT(&u)
		for x := 0; x < 256; x++ {
			u[x] = compressK(kmod(u[x]+e1[i][x]), uint(p.du))
		}
		byteEncodeK(&u, p.du, c[32*p.du*i:])
	}
	var mu kpoly
	var mp kpoly
	byteDecodeK(m, 1, &mp)
	for x := 0; x < 256; x++ {
		mu[x] = decompressK(mp[x], 1)
	}
	var v kpoly
	for j := 0; j < k; j++ {
		kemMulAcc(&v, &that[j], &y[j])
	}
	kemInvNTT(&v)
	for x := 0; x < 256; x++ {
		v[x] = compressK(kmod(v[x]+e2[x]+mu[x]), uint(p.dv))
	}
	byteEncodeK(&v, p.dv, c[32*p.du*k:])
	return c
}

func kpkeDecrypt(p *kemParams, dk, c []byte) []byte {
	k := p.k
	var w kpoly
	for i := 0; i < k; i++ {
		var u, s kpoly
		byteDecodeK(c[32*p.du*i:], p.du, &u)
		for x := 0; x < 256; x++ {
			u[x] = decompressK(u[x], uint(p.du))
		}
		kemNTT(&u)
		byteDecodeK(dk[384*i:], 12, &s)
		kemMulAcc(&w, &s, &u)
	}
	kemInvNTT(&w)
	var v kpoly
	byteDecodeK(c[32*p.du*k:], p.dv, &v)
	var mp kpoly
	for x := 0; x < 256; x++ {
		v[x] = decompressK(v[x], uint(p.dv))
		mp[x] = compressK(kmod(v[x]-w[x]), 1)
	}
	m := make([]byte, 32)
	byteEncodeK(&mp, 1, m)
	return m
}

func kemEncapsInternal(p *kemParams, ek, m []byte) (c, K []byte) {
	g := sha3Sum(64, m, sha3Sum(32, ek))
	K = g[:32]
	c = kpkeEncrypt(p, ek, m, g[32:])
	return
}

// ctEqMask returns 0xFF if a == b (equal length) and 0x00 otherwise, without branching on data.
func ctEqMask(a, b []byte) byte {
	if len(a) != len(b) {
		return 0
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	// d == 0 -> 0xFF, else 0x00
	x := uint32(d)
	return byte(((x - 1) >> 8) & 0xFF)
}

func kemDecapsInternal(p *kemParams, dk, c []byte) []byte {
	k := p.k
	dkPKE := dk[:384*k]
	ekPKE := dk[384*k : 768*k+32]
	h := dk[768*k+32 : 768*k+64]
	z := dk[768*k+64 : 768*k+96]
	mp := kpkeDecrypt(p, dkPKE, c)
	g := sha3Sum(64, mp, h)
	Kp, rp := g[:32], g[32:]
	Kbar := shake256(32, z, c)
	cp := kpkeEncrypt(p, ekPKE, mp, rp)
	mask := ctEqMask(c, cp)
	out := make([]byte, 32)
	for i := range out {
		out[i] = (Kp[i] & mask) | (Kbar[i] &^ mask)
	}
	return out
}

func kemEkCheck(p *kemParams, ek []byte) bool {
	if len(ek) != p.ekLen() {
		return false
	}
	var f kpoly
	for i := 0; i < p.k; i++ {
		var acc uint64
		nb, pos := 0, 0
		_ = f
		part := ek[384*i : 384*(i+1)]
		for c := 0; c < 256; c++ {
			for nb < 12 {
				acc |= uint64(part[pos]) << uint(nb)
				pos++
				nb += 8
			}
			v := acc & 0xFFF
			acc >>= 12
			nb -= 12
			if v >= kemQ {
				return false
			}
		}
	}
	return true
}

func kemDkCheck(p *kemParams, dk []byte) bool {
	if len(dk) != p.dkLen() {
		return false
	}
	k := p.k
	h := sha3Sum(32, dk[384*k:768*k+32])
	return ctEqMask(h, dk[768*k+32:768*k+64]) == 0xFF
}
