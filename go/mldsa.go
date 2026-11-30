package main

// FIPS 204 ML-DSA, implemented from the specification.

const dsaQ = 8380417
const dsaD = 13

type dpoly [256]int32

type dsaParams struct {
	name                                                  string
	k, l, eta, tau, gamma1, gamma2, omega, lambda, beta   int
}

func dsaParam(name string) *dsaParams {
	switch name {
	case "ML-DSA-44":
		return &dsaParams{name, 4, 4, 2, 39, 1 << 17, (dsaQ - 1) / 88, 80, 128, 78}
	case "ML-DSA-65":
		return &dsaParams{name, 6, 5, 4, 49, 1 << 19, (dsaQ - 1) / 32, 55, 192, 196}
	case "ML-DSA-87":
		return &dsaParams{name, 8, 7, 2, 60, 1 << 19, (dsaQ - 1) / 32, 75, 256, 120}
	}
	return nil
}

func bitlen(x int) int {
	n := 0
	for x > 0 {
		n++
		x >>= 1
	}
	return n
}

func (p *dsaParams) etaBits() int  { return bitlen(2 * p.eta) }
func (p *dsaParams) zBits() int    { return 1 + bitlen(p.gamma1-1) }
func (p *dsaParams) pkLen() int    { return 32 + 320*p.k }
func (p *dsaParams) skLen() int {
	return 128 + 32*((p.k+p.l)*p.etaBits()+dsaD*p.k)
}
func (p *dsaParams) sigLen() int {
	return p.lambda/4 + 32*p.l*p.zBits() + p.omega + p.k
}
func (p *dsaParams) w1Bits() int {
	if p.gamma2 == (dsaQ-1)/88 {
		return 6
	}
	return 4
}

var dsaZetas [256]int32

func init() {
	for i := 0; i < 256; i++ {
		dsaZetas[i] = int32(powmod(1753, int64(brv(i, 8)), dsaQ))
	}
}

func dmulmod(a, b int32) int32 { return int32(int64(a) * int64(b) % dsaQ) }

func dadd(a, b int32) int32 {
	r := a + b
	if r >= dsaQ {
		r -= dsaQ
	}
	return r
}

func dsub(a, b int32) int32 {
	r := a - b
	if r < 0 {
		r += dsaQ
	}
	return r
}

func dcenter(x int32) int32 {
	if x > (dsaQ-1)/2 {
		return x - dsaQ
	}
	return x
}

func dmodq(x int32) int32 {
	r := x % dsaQ
	if r < 0 {
		r += dsaQ
	}
	return r
}

func dsaNTT(w *dpoly) {
	m := 0
	for l := 128; l > 0; l >>= 1 {
		for start := 0; start < 256; start += 2 * l {
			m++
			z := dsaZetas[m]
			for j := start; j < start+l; j++ {
				t := dmulmod(z, w[j+l])
				w[j+l] = dsub(w[j], t)
				w[j] = dadd(w[j], t)
			}
		}
	}
}

func dsaInvNTT(w *dpoly) {
	m := 256
	for l := 1; l < 256; l <<= 1 {
		for start := 0; start < 256; start += 2 * l {
			m--
			z := dsaQ - dsaZetas[m]
			for j := start; j < start+l; j++ {
				t := w[j]
				w[j] = dadd(t, w[j+l])
				w[j+l] = dmulmod(z, dsub(t, w[j+l]))
			}
		}
	}
	for j := 0; j < 256; j++ {
		w[j] = dmulmod(w[j], 8347681)
	}
}

func dsaMulAcc(acc, a, b *dpoly) {
	for i := 0; i < 256; i++ {
		acc[i] = dadd(acc[i], dmulmod(a[i], b[i]))
	}
}

// ---- rounding ----

func power2Round(r int32) (r1, r0 int32) {
	r0 = r & (1<<dsaD - 1)
	if r0 > 1<<(dsaD-1) {
		r0 -= 1 << dsaD
	}
	r1 = (r - r0) >> dsaD
	return
}

func decompose(r int32, g2 int32) (r1, r0 int32) {
	r0 = r % (2 * g2)
	if r0 > g2 {
		r0 -= 2 * g2
	}
	if r-r0 == dsaQ-1 {
		r1 = 0
		r0--
	} else {
		r1 = (r - r0) / (2 * g2)
	}
	return
}

func useHint(h bool, r int32, g2 int32) int32 {
	m := (dsaQ - 1) / (2 * g2)
	r1, r0 := decompose(r, g2)
	if h {
		if r0 > 0 {
			return (r1 + 1) % m
		}
		return (r1 - 1 + m) % m
	}
	return r1
}

// ---- bit packing ----

func packBitsD(vals *dpoly, nb int, out []byte) {
	var acc uint64
	n, pos := 0, 0
	for i := 0; i < 256; i++ {
		acc |= uint64(uint32(vals[i])) << uint(n)
		n += nb
		for n >= 8 {
			out[pos] = byte(acc)
			pos++
			acc >>= 8
			n -= 8
		}
	}
}

func unpackBitsD(in []byte, nb int) dpoly {
	var f dpoly
	var acc uint64
	n, pos := 0, 0
	mask := uint64(1)<<uint(nb) - 1
	for i := 0; i < 256; i++ {
		for n < nb {
			acc |= uint64(in[pos]) << uint(n)
			pos++
			n += 8
		}
		f[i] = int32(acc & mask)
		acc >>= uint(nb)
		n -= nb
	}
	return f
}

// BitPack(w, a, b): coefficients (centered ints) in [-a, b].
func bitPack(w *dpoly, b int, nb int, out []byte) {
	var t dpoly
	for i := range w {
		t[i] = int32(b) - w[i]
	}
	packBitsD(&t, nb, out)
}

func bitUnpack(in []byte, b int, nb int) dpoly {
	f := unpackBitsD(in, nb)
	for i := range f {
		f[i] = int32(b) - f[i]
	}
	return f
}

// ---- sampling ----

func expandA(p *dsaParams, rho []byte) [8][7]dpoly {
	var A [8][7]dpoly
	var c [3]byte
	for r := 0; r < p.k; r++ {
		for s := 0; s < p.l; s++ {
			x := newSHAKE128()
			x.Write(rho)
			x.Write([]byte{byte(s), byte(r)})
			j := 0
			for j < 256 {
				x.Read(c[:])
				z := int32(c[0]) + int32(c[1])<<8 + int32(c[2]&0x7f)<<16
				if z < dsaQ {
					A[r][s][j] = z
					j++
				}
			}
		}
	}
	return A
}

func rejBounded(p *dsaParams, seed []byte) dpoly {
	x := newSHAKE256()
	x.Write(seed)
	var f dpoly
	j := 0
	var b [1]byte
	coeff := func(h int) (int32, bool) {
		if p.eta == 2 {
			if h < 15 {
				return int32(2 - h%5), true
			}
		} else if h < 9 {
			return int32(4 - h), true
		}
		return 0, false
	}
	for j < 256 {
		x.Read(b[:])
		if v, ok := coeff(int(b[0] & 15)); ok {
			f[j] = v
			j++
		}
		if j < 256 {
			if v, ok := coeff(int(b[0] >> 4)); ok {
				f[j] = v
				j++
			}
		}
	}
	return f
}

// expandS returns centered coefficients.
func expandS(p *dsaParams, rhoP []byte) (s1, s2 [8]dpoly) {
	for r := 0; r < p.l; r++ {
		s1[r] = rejBounded(p, append(append([]byte{}, rhoP...), byte(r), byte(r>>8)))
	}
	for r := 0; r < p.k; r++ {
		s2[r] = rejBounded(p, append(append([]byte{}, rhoP...), byte(r+p.l), byte((r+p.l)>>8)))
	}
	return
}

func expandMask(p *dsaParams, rhoPP []byte, mu int) [7]dpoly {
	var y [7]dpoly
	c := p.zBits()
	for r := 0; r < p.l; r++ {
		n := mu + r
		v := shake256(32*c, rhoPP, []byte{byte(n), byte(n >> 8)})
		y[r] = bitUnpack(v, p.gamma1, c)
	}
	return y
}

func sampleInBall(p *dsaParams, rho []byte) dpoly {
	x := newSHAKE256()
	x.Write(rho)
	var sb [8]byte
	x.Read(sb[:])
	var c dpoly
	var jb [1]byte
	for i := 256 - p.tau; i < 256; i++ {
		for {
			x.Read(jb[:])
			if int(jb[0]) <= i {
				break
			}
		}
		j := int(jb[0])
		c[i] = c[j]
		bit := i + p.tau - 256
		if (sb[bit>>3]>>(uint(bit)&7))&1 == 1 {
			c[j] = -1
		} else {
			c[j] = 1
		}
	}
	return c
}

// ---- encodings ----

func hintBitPack(p *dsaParams, h *[8][256]bool) []byte {
	y := make([]byte, p.omega+p.k)
	idx := 0
	for i := 0; i < p.k; i++ {
		for j := 0; j < 256; j++ {
			if h[i][j] {
				y[idx] = byte(j)
				idx++
			}
		}
		y[p.omega+i] = byte(idx)
	}
	return y
}

func hintBitUnpack(p *dsaParams, y []byte) (h [8][256]bool, ok bool) {
	idx := 0
	for i := 0; i < p.k; i++ {
		end := int(y[p.omega+i])
		if end < idx || end > p.omega {
			return h, false
		}
		first := idx
		for idx < end {
			if idx > first && y[idx-1] >= y[idx] {
				return h, false
			}
			h[i][y[idx]] = true
			idx++
		}
	}
	for i := idx; i < p.omega; i++ {
		if y[i] != 0 {
			return h, false
		}
	}
	return h, true
}

func w1Encode(p *dsaParams, w1 *[8]dpoly) []byte {
	nb := p.w1Bits()
	out := make([]byte, 32*nb*p.k)
	for i := 0; i < p.k; i++ {
		packBitsD(&w1[i], nb, out[32*nb*i:])
	}
	return out
}

func pkEncode(p *dsaParams, rho []byte, t1 *[8]dpoly) []byte {
	pk := make([]byte, p.pkLen())
	copy(pk, rho)
	for i := 0; i < p.k; i++ {
		packBitsD(&t1[i], 10, pk[32+320*i:])
	}
	return pk
}

func dsaKeyGen(p *dsaParams, xi []byte) (pk, sk []byte) {
	seed := shake256(128, xi, []byte{byte(p.k), byte(p.l)})
	rho, rhoP, K := seed[:32], seed[32:96], seed[96:128]
	A := expandA(p, rho)
	s1, s2 := expandS(p, rhoP)
	var s1h [7]dpoly
	for i := 0; i < p.l; i++ {
		s1h[i] = toModQ(&s1[i])
		dsaNTT(&s1h[i])
	}
	var t1, t0 [8]dpoly
	for i := 0; i < p.k; i++ {
		var t dpoly
		for j := 0; j < p.l; j++ {
			dsaMulAcc(&t, &A[i][j], &s1h[j])
		}
		dsaInvNTT(&t)
		for c := 0; c < 256; c++ {
			t[c] = dadd(t[c], dmodq(s2[i][c]))
			t1[i][c], t0[i][c] = power2Round(t[c])
		}
	}
	pk = pkEncode(p, rho, &t1)
	tr := shake256(64, pk)
	sk = make([]byte, p.skLen())
	copy(sk, rho)
	copy(sk[32:], K)
	copy(sk[64:], tr)
	off := 128
	eb := p.etaBits()
	for i := 0; i < p.l; i++ {
		bitPack(&s1[i], p.eta, eb, sk[off:])
		off += 32 * eb
	}
	for i := 0; i < p.k; i++ {
		bitPack(&s2[i], p.eta, eb, sk[off:])
		off += 32 * eb
	}
	for i := 0; i < p.k; i++ {
		bitPack(&t0[i], 1<<(dsaD-1), dsaD, sk[off:])
		off += 32 * dsaD
	}
	return
}

func toModQ(a *dpoly) dpoly {
	var r dpoly
	for i := range a {
		r[i] = dmodq(a[i])
	}
	return r
}

func infNormCentered(a *dpoly) int32 {
	var m int32
	for _, v := range a {
		if v < 0 {
			v = -v
		}
		if v > m {
			m = v
		}
	}
	return m
}

func dsaSign(p *dsaParams, sk, msg []byte, isMu bool, rnd []byte) ([]byte, bool) {
	if len(sk) != p.skLen() || len(rnd) != 32 {
		return nil, false
	}
	rho, K, tr := sk[:32], sk[32:64], sk[64:128]
	off := 128
	eb := p.etaBits()
	var s1, s2, t0 [8]dpoly
	for i := 0; i < p.l; i++ {
		s1[i] = bitUnpack(sk[off:], p.eta, eb)
		off += 32 * eb
	}
	for i := 0; i < p.k; i++ {
		s2[i] = bitUnpack(sk[off:], p.eta, eb)
		off += 32 * eb
	}
	for i := 0; i < p.k; i++ {
		t0[i] = bitUnpack(sk[off:], 1<<(dsaD-1), dsaD)
		off += 32 * dsaD
	}
	var s1h, s2h, t0h [8]dpoly
	for i := 0; i < p.l; i++ {
		s1h[i] = toModQ(&s1[i])
		dsaNTT(&s1h[i])
	}
	for i := 0; i < p.k; i++ {
		s2h[i] = toModQ(&s2[i])
		dsaNTT(&s2h[i])
		t0h[i] = toModQ(&t0[i])
		dsaNTT(&t0h[i])
	}
	A := expandA(p, rho)
	var mu []byte
	if isMu {
		mu = msg
	} else {
		mu = shake256(64, tr, msg)
	}
	rhoPP := shake256(64, K, rnd, mu)
	g1, g2 := int32(p.gamma1), int32(p.gamma2)
	beta := int32(p.beta)
	for kappa := 0; kappa < 1000000; kappa += p.l {
		y := expandMask(p, rhoPP, kappa)
		var yh [7]dpoly
		for i := 0; i < p.l; i++ {
			yh[i] = toModQ(&y[i])
			dsaNTT(&yh[i])
		}
		var w, w1 [8]dpoly
		for i := 0; i < p.k; i++ {
			var t dpoly
			for j := 0; j < p.l; j++ {
				dsaMulAcc(&t, &A[i][j], &yh[j])
			}
			dsaInvNTT(&t)
			w[i] = t
			for c := 0; c < 256; c++ {
				w1[i][c], _ = decompose(t[c], g2)
			}
		}
		ct := shake256(p.lambda/4, mu, w1Encode(p, &w1))
		c := sampleInBall(p, ct)
		ch := toModQ(&c)
		dsaNTT(&ch)
		reject := false
		var z [7]dpoly
		for i := 0; i < p.l && !reject; i++ {
			cs := dpoly{}
			dsaMulAcc(&cs, &ch, &s1h[i])
			dsaInvNTT(&cs)
			for x := 0; x < 256; x++ {
				z[i][x] = y[i][x] + dcenter(cs[x])
			}
			if infNormCentered(&z[i]) >= g1-beta {
				reject = true
			}
		}
		if reject {
			continue
		}
		var r [8]dpoly // w - cs2 (mod q)
		for i := 0; i < p.k && !reject; i++ {
			cs := dpoly{}
			dsaMulAcc(&cs, &ch, &s2h[i])
			dsaInvNTT(&cs)
			for x := 0; x < 256; x++ {
				r[i][x] = dsub(w[i][x], cs[x])
				_, r0 := decompose(r[i][x], g2)
				if r0 >= g2-beta || -r0 >= g2-beta {
					reject = true
				}
			}
		}
		if reject {
			continue
		}
		var h [8][256]bool
		ones := 0
		var ct0n int32
		for i := 0; i < p.k; i++ {
			ct0 := dpoly{}
			dsaMulAcc(&ct0, &ch, &t0h[i])
			dsaInvNTT(&ct0)
			for x := 0; x < 256; x++ {
				v := dcenter(ct0[x])
				if v < 0 {
					v = -v
				}
				if v > ct0n {
					ct0n = v
				}
				hi1, _ := decompose(dadd(r[i][x], ct0[x]), g2)
				lo1, _ := decompose(r[i][x], g2)
				if hi1 != lo1 {
					h[i][x] = true
					ones++
				}
			}
		}
		if ct0n >= g2 || ones > p.omega {
			continue
		}
		sig := make([]byte, p.sigLen())
		copy(sig, ct)
		off := p.lambda / 4
		for i := 0; i < p.l; i++ {
			bitPack(&z[i], p.gamma1, p.zBits(), sig[off:])
			off += 32 * p.zBits()
		}
		copy(sig[off:], hintBitPack(p, &h))
		return sig, true
	}
	return nil, false
}

func dsaVerify(p *dsaParams, pk, msg []byte, isMu bool, sig []byte) bool {
	if len(pk) != p.pkLen() || len(sig) != p.sigLen() {
		return false
	}
	if isMu && len(msg) != 64 {
		return false
	}
	rho := pk[:32]
	var t1 [8]dpoly
	for i := 0; i < p.k; i++ {
		t1[i] = unpackBitsD(pk[32+320*i:], 10)
	}
	ct := sig[:p.lambda/4]
	off := p.lambda / 4
	var z [7]dpoly
	g1 := int32(p.gamma1)
	for i := 0; i < p.l; i++ {
		z[i] = bitUnpack(sig[off:], p.gamma1, p.zBits())
		off += 32 * p.zBits()
	}
	h, ok := hintBitUnpack(p, sig[off:])
	if !ok {
		return false
	}
	for i := 0; i < p.l; i++ {
		if infNormCentered(&z[i]) >= g1-int32(p.beta) {
			return false
		}
	}
	A := expandA(p, rho)
	var mu []byte
	if isMu {
		mu = msg
	} else {
		mu = shake256(64, shake256(64, pk), msg)
	}
	c := sampleInBall(p, ct)
	ch := toModQ(&c)
	dsaNTT(&ch)
	var zh [7]dpoly
	for i := 0; i < p.l; i++ {
		zh[i] = toModQ(&z[i])
		dsaNTT(&zh[i])
	}
	g2 := int32(p.gamma2)
	var w1 [8]dpoly
	for i := 0; i < p.k; i++ {
		var t dpoly
		for j := 0; j < p.l; j++ {
			dsaMulAcc(&t, &A[i][j], &zh[j])
		}
		var t1s dpoly
		for x := 0; x < 256; x++ {
			t1s[x] = t1[i][x] << dsaD
		}
		dsaNTT(&t1s)
		var ct1 dpoly
		dsaMulAcc(&ct1, &ch, &t1s)
		for x := 0; x < 256; x++ {
			t[x] = dsub(t[x], ct1[x])
		}
		dsaInvNTT(&t)
		for x := 0; x < 256; x++ {
			w1[i][x] = useHint(h[i][x], t[x], g2)
		}
	}
	ct2 := shake256(p.lambda/4, mu, w1Encode(p, &w1))
	return ctEqMask(ct, ct2) == 0xFF
}
