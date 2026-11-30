package main

import "encoding/binary"

// FIPS 205 SLH-DSA, implemented from the specification (all 12 parameter sets).

type slhParams struct {
	name                       string
	n, h, d, hp, a, k, m, wlen int
	shake                      bool
	sigLen                     int
}

var slhTable = map[string]*slhParams{}

func init() {
	type row struct{ n, h, d, hp, a, k, m int }
	sets := []struct {
		suffix string
		r      row
	}{
		{"128s", row{16, 63, 7, 9, 12, 14, 30}}, {"128f", row{16, 66, 22, 3, 6, 33, 34}},
		{"192s", row{24, 63, 7, 9, 14, 17, 39}}, {"192f", row{24, 66, 22, 3, 8, 33, 42}},
		{"256s", row{32, 64, 8, 8, 14, 22, 47}}, {"256f", row{32, 68, 17, 4, 9, 35, 49}},
	}
	for _, fam := range []string{"SHA2", "SHAKE"} {
		for _, s := range sets {
			name := "SLH-DSA-" + fam + "-" + s.suffix
			p := &slhParams{name: name, n: s.r.n, h: s.r.h, d: s.r.d, hp: s.r.hp, a: s.r.a, k: s.r.k, m: s.r.m, shake: fam == "SHAKE"}
			p.wlen = 2*p.n + 3
			p.sigLen = (1 + p.k*(1+p.a) + p.h + p.d*p.wlen) * p.n
			slhTable[name] = p
		}
	}
}

const (
	adrsWOTSHash = 0
	adrsWOTSPK   = 1
	adrsTree     = 2
	adrsFORSTree = 3
	adrsFORSRoot = 4
	adrsWOTSPRF  = 5
	adrsFORSPRF  = 6
)

type adrs [32]byte

func (a *adrs) setLayer(v uint32)    { binary.BigEndian.PutUint32(a[0:], v) }
func (a *adrs) setTree(v uint64)     { for i := 4; i < 8; i++ { a[i] = 0 }; binary.BigEndian.PutUint64(a[8:], v) }
func (a *adrs) setType(t uint32) {
	binary.BigEndian.PutUint32(a[16:], t)
	for i := 20; i < 32; i++ {
		a[i] = 0
	}
}
func (a *adrs) setKeyPair(v uint32)  { binary.BigEndian.PutUint32(a[20:], v) }
func (a *adrs) keyPair() uint32      { return binary.BigEndian.Uint32(a[20:]) }
func (a *adrs) setChain(v uint32)    { binary.BigEndian.PutUint32(a[24:], v) }
func (a *adrs) setHash(v uint32)     { binary.BigEndian.PutUint32(a[28:], v) }
func (a *adrs) setTreeHeight(v uint32) { binary.BigEndian.PutUint32(a[24:], v) }
func (a *adrs) setTreeIndex(v uint32)  { binary.BigEndian.PutUint32(a[28:], v) }
func (a *adrs) treeIndex() uint32    { return binary.BigEndian.Uint32(a[28:]) }

func (a *adrs) compressed() []byte {
	c := make([]byte, 22)
	c[0] = a[3]
	copy(c[1:9], a[8:16])
	c[9] = a[19]
	copy(c[10:22], a[20:32])
	return c
}

type slhCtx struct {
	p      *slhParams
	pkSeed []byte
	skSeed []byte
	s256   *sha256
	s512   *sha512
}

func newSlhCtx(p *slhParams, pkSeed, skSeed []byte) *slhCtx {
	c := &slhCtx{p: p, pkSeed: pkSeed, skSeed: skSeed}
	if !p.shake {
		pad := make([]byte, 64-p.n)
		c.s256 = newSHA256()
		c.s256.Write(pkSeed)
		c.s256.Write(pad)
		if p.n > 16 {
			c.s512 = newSHA512()
			c.s512.Write(pkSeed)
			c.s512.Write(make([]byte, 128-p.n))
		}
	}
	return c
}

func (c *slhCtx) hashShake(a *adrs, parts ...[]byte) []byte {
	s := newSHAKE256()
	s.Write(c.pkSeed)
	s.Write(a[:])
	for _, p := range parts {
		s.Write(p)
	}
	out := make([]byte, c.p.n)
	s.Read(out)
	return out
}

func (c *slhCtx) F(a *adrs, m1 []byte) []byte {
	if c.p.shake {
		return c.hashShake(a, m1)
	}
	s := c.s256.clone()
	s.Write(a.compressed())
	s.Write(m1)
	return s.Sum()[:c.p.n]
}

// H and T_l (message is the concatenation of parts).
func (c *slhCtx) H(a *adrs, parts ...[]byte) []byte {
	if c.p.shake {
		return c.hashShake(a, parts...)
	}
	if c.p.n == 16 {
		s := c.s256.clone()
		s.Write(a.compressed())
		for _, p := range parts {
			s.Write(p)
		}
		return s.Sum()[:c.p.n]
	}
	s := c.s512.clone()
	s.Write(a.compressed())
	for _, p := range parts {
		s.Write(p)
	}
	return s.Sum()[:c.p.n]
}

func (c *slhCtx) PRF(a *adrs) []byte {
	if c.p.shake {
		return c.hashShake(a, c.skSeed)
	}
	s := c.s256.clone()
	s.Write(a.compressed())
	s.Write(c.skSeed)
	return s.Sum()[:c.p.n]
}

func slhPRFMsg(p *slhParams, skPrf, optRand, M []byte) []byte {
	if p.shake {
		return shake256(p.n, skPrf, optRand, M)
	}
	if p.n == 16 {
		return hmac(sha256Sum, 64, skPrf, optRand, M)[:p.n]
	}
	return hmac(sha512Sum, 128, skPrf, optRand, M)[:p.n]
}

func slhHMsg(p *slhParams, R, pkSeed, pkRoot, M []byte) []byte {
	if p.shake {
		return shake256(p.m, R, pkSeed, pkRoot, M)
	}
	hf := hashFn(sha256Sum)
	if p.n != 16 {
		hf = sha512Sum
	}
	inner := hf(R, pkSeed, pkRoot, M)
	seed := append(append(append([]byte{}, R...), pkSeed...), inner...)
	return mgf1(hf, seed, p.m)
}

func base2b(x []byte, b, outLen int) []int {
	out := make([]int, outLen)
	in := 0
	nb := 0
	var total uint64
	for i := 0; i < outLen; i++ {
		for nb < b {
			total = (total << 8) + uint64(x[in])
			in++
			nb += 8
		}
		nb -= b
		out[i] = int((total >> uint(nb)) & (1<<uint(b) - 1))
		total &= 1<<uint(nb) - 1
	}
	return out
}

// ---- WOTS+ ----

func (c *slhCtx) chain(x []byte, i, s int, a *adrs) []byte {
	tmp := x
	for j := i; j < i+s; j++ {
		a.setHash(uint32(j))
		tmp = c.F(a, tmp)
	}
	return tmp
}

func (c *slhCtx) wotsPkGen(a *adrs) []byte {
	skA := *a
	skA.setType(adrsWOTSPRF)
	skA.setKeyPair(a.keyPair())
	tmp := make([][]byte, c.p.wlen)
	for i := 0; i < c.p.wlen; i++ {
		skA.setChain(uint32(i))
		sk := c.PRF(&skA)
		a.setChain(uint32(i))
		tmp[i] = c.chain(sk, 0, 15, a)
	}
	pkA := *a
	pkA.setType(adrsWOTSPK)
	pkA.setKeyPair(a.keyPair())
	return c.H(&pkA, tmp...)
}

func (c *slhCtx) wotsMsg(M []byte) []int {
	p := c.p
	len1 := 2 * p.n
	msg := base2b(M, 4, len1)
	csum := 0
	for _, v := range msg {
		csum += 15 - v
	}
	csum <<= 4
	cb := []byte{byte(csum >> 8), byte(csum)}
	return append(msg, base2b(cb, 4, 3)...)
}

func (c *slhCtx) wotsSign(M []byte, a *adrs) []byte {
	msg := c.wotsMsg(M)
	skA := *a
	skA.setType(adrsWOTSPRF)
	skA.setKeyPair(a.keyPair())
	var sig []byte
	for i := 0; i < c.p.wlen; i++ {
		skA.setChain(uint32(i))
		sk := c.PRF(&skA)
		a.setChain(uint32(i))
		sig = append(sig, c.chain(sk, 0, msg[i], a)...)
	}
	return sig
}

func (c *slhCtx) wotsPkFromSig(sig, M []byte, a *adrs) []byte {
	n := c.p.n
	msg := c.wotsMsg(M)
	tmp := make([][]byte, c.p.wlen)
	for i := 0; i < c.p.wlen; i++ {
		a.setChain(uint32(i))
		tmp[i] = c.chain(sig[i*n:(i+1)*n], msg[i], 15-msg[i], a)
	}
	pkA := *a
	pkA.setType(adrsWOTSPK)
	pkA.setKeyPair(a.keyPair())
	return c.H(&pkA, tmp...)
}

// ---- XMSS ----

func (c *slhCtx) xmssNode(i, z uint32, a *adrs) []byte {
	if z == 0 {
		a.setType(adrsWOTSHash)
		a.setKeyPair(i)
		return c.wotsPkGen(a)
	}
	l := c.xmssNode(2*i, z-1, a)
	r := c.xmssNode(2*i+1, z-1, a)
	a.setType(adrsTree)
	a.setTreeHeight(z)
	a.setTreeIndex(i)
	return c.H(a, l, r)
}

func (c *slhCtx) xmssSign(M []byte, idx uint32, a *adrs) []byte {
	var auth []byte
	for j := 0; j < c.p.hp; j++ {
		k := (idx >> uint(j)) ^ 1
		auth = append(auth, c.xmssNode(k, uint32(j), a)...)
	}
	a.setType(adrsWOTSHash)
	a.setKeyPair(idx)
	sig := c.wotsSign(M, a)
	return append(sig, auth...)
}

func (c *slhCtx) xmssPkFromSig(idx uint32, sigX, M []byte, a *adrs) []byte {
	n := c.p.n
	a.setType(adrsWOTSHash)
	a.setKeyPair(idx)
	sig := sigX[:c.p.wlen*n]
	auth := sigX[c.p.wlen*n:]
	node := c.wotsPkFromSig(sig, M, a)
	a.setType(adrsTree)
	a.setTreeIndex(idx)
	for k := 0; k < c.p.hp; k++ {
		a.setTreeHeight(uint32(k + 1))
		ak := auth[k*n : (k+1)*n]
		if (idx>>uint(k))&1 == 0 {
			a.setTreeIndex(a.treeIndex() / 2)
			node = c.H(a, node, ak)
		} else {
			a.setTreeIndex((a.treeIndex() - 1) / 2)
			node = c.H(a, ak, node)
		}
	}
	return node
}

// ---- hypertree ----

func (c *slhCtx) htSign(M []byte, idxTree uint64, idxLeaf uint32) []byte {
	p := c.p
	var a adrs
	a.setTree(idxTree)
	sigTmp := c.xmssSign(M, idxLeaf, &a)
	sig := append([]byte{}, sigTmp...)
	root := c.xmssPkFromSig(idxLeaf, sigTmp, M, &a)
	for j := 1; j < p.d; j++ {
		idxLeaf = uint32(idxTree & (1<<uint(p.hp) - 1))
		idxTree >>= uint(p.hp)
		a.setLayer(uint32(j))
		a.setTree(idxTree)
		sigTmp = c.xmssSign(root, idxLeaf, &a)
		sig = append(sig, sigTmp...)
		if j < p.d-1 {
			root = c.xmssPkFromSig(idxLeaf, sigTmp, root, &a)
		}
	}
	return sig
}

func (c *slhCtx) htVerify(M, sig []byte, idxTree uint64, idxLeaf uint32, pkRoot []byte) bool {
	p := c.p
	var a adrs
	a.setTree(idxTree)
	step := (p.hp + p.wlen) * p.n
	node := c.xmssPkFromSig(idxLeaf, sig[:step], M, &a)
	for j := 1; j < p.d; j++ {
		idxLeaf = uint32(idxTree & (1<<uint(p.hp) - 1))
		idxTree >>= uint(p.hp)
		a.setLayer(uint32(j))
		a.setTree(idxTree)
		node = c.xmssPkFromSig(idxLeaf, sig[j*step:(j+1)*step], node, &a)
	}
	return ctEqMask(node, pkRoot) == 0xFF
}

// ---- FORS ----

func (c *slhCtx) forsSkGen(a *adrs, idx uint32) []byte {
	skA := *a
	skA.setType(adrsFORSPRF)
	skA.setKeyPair(a.keyPair())
	skA.setTreeHeight(0)
	skA.setTreeIndex(idx)
	return c.PRF(&skA)
}

func (c *slhCtx) forsNode(i, z uint32, a *adrs) []byte {
	if z == 0 {
		sk := c.forsSkGen(a, i)
		a.setTreeHeight(0)
		a.setTreeIndex(i)
		return c.F(a, sk)
	}
	l := c.forsNode(2*i, z-1, a)
	r := c.forsNode(2*i+1, z-1, a)
	a.setTreeHeight(z)
	a.setTreeIndex(i)
	return c.H(a, l, r)
}

func (c *slhCtx) forsSign(md []byte, a *adrs) []byte {
	p := c.p
	idx := base2b(md, p.a, p.k)
	var sig []byte
	for i := 0; i < p.k; i++ {
		sig = append(sig, c.forsSkGen(a, uint32(i<<uint(p.a)+idx[i]))...)
		for j := 0; j < p.a; j++ {
			s := uint32(idx[i]>>uint(j)) ^ 1
			sig = append(sig, c.forsNode(uint32(i<<uint(p.a-j))+s, uint32(j), a)...)
		}
	}
	return sig
}

func (c *slhCtx) forsPkFromSig(sig, md []byte, a *adrs) []byte {
	p := c.p
	n := p.n
	idx := base2b(md, p.a, p.k)
	roots := make([][]byte, p.k)
	pos := 0
	for i := 0; i < p.k; i++ {
		sk := sig[pos : pos+n]
		pos += n
		a.setTreeHeight(0)
		a.setTreeIndex(uint32(i<<uint(p.a) + idx[i]))
		node := c.F(a, sk)
		for j := 0; j < p.a; j++ {
			auth := sig[pos : pos+n]
			pos += n
			a.setTreeHeight(uint32(j + 1))
			if (idx[i]>>uint(j))&1 == 0 {
				a.setTreeIndex(a.treeIndex() / 2)
				node = c.H(a, node, auth)
			} else {
				a.setTreeIndex((a.treeIndex() - 1) / 2)
				node = c.H(a, auth, node)
			}
		}
		roots[i] = node
	}
	pkA := *a
	pkA.setType(adrsFORSRoot)
	pkA.setKeyPair(a.keyPair())
	return c.H(&pkA, roots...)
}

// ---- top level ----

func slhKeyGen(p *slhParams, skSeed, skPrf, pkSeed []byte) (pk, sk []byte) {
	c := newSlhCtx(p, pkSeed, skSeed)
	var a adrs
	a.setLayer(uint32(p.d - 1))
	root := c.xmssNode(0, uint32(p.hp), &a)
	pk = append(append([]byte{}, pkSeed...), root...)
	sk = append(append(append([]byte{}, skSeed...), skPrf...), pk...)
	return
}

func (p *slhParams) splitDigest(digest []byte) (md []byte, idxTree uint64, idxLeaf uint32) {
	mdLen := (p.k*p.a + 7) / 8
	treeBits := p.h - p.h/p.d
	treeLen := (treeBits + 7) / 8
	leafBits := p.h / p.d
	leafLen := (leafBits + 7) / 8
	md = digest[:mdLen]
	for _, b := range digest[mdLen : mdLen+treeLen] {
		idxTree = idxTree<<8 | uint64(b)
	}
	if treeBits < 64 {
		idxTree &= 1<<uint(treeBits) - 1
	}
	var l uint64
	for _, b := range digest[mdLen+treeLen : mdLen+treeLen+leafLen] {
		l = l<<8 | uint64(b)
	}
	idxLeaf = uint32(l & (1<<uint(leafBits) - 1))
	return
}

func slhSignInternal(p *slhParams, sk, M, optRand []byte) ([]byte, bool) {
	n := p.n
	if len(sk) != 4*n {
		return nil, false
	}
	skSeed, skPrf, pkSeed, pkRoot := sk[:n], sk[n:2*n], sk[2*n:3*n], sk[3*n:]
	if optRand == nil {
		optRand = pkSeed
	}
	if len(optRand) != n {
		return nil, false
	}
	c := newSlhCtx(p, pkSeed, skSeed)
	R := slhPRFMsg(p, skPrf, optRand, M)
	sig := append([]byte{}, R...)
	digest := slhHMsg(p, R, pkSeed, pkRoot, M)
	md, idxTree, idxLeaf := p.splitDigest(digest)
	var a adrs
	a.setTree(idxTree)
	a.setType(adrsFORSTree)
	a.setKeyPair(idxLeaf)
	sigFors := c.forsSign(md, &a)
	sig = append(sig, sigFors...)
	pkFors := c.forsPkFromSig(sigFors, md, &a)
	sig = append(sig, c.htSign(pkFors, idxTree, idxLeaf)...)
	return sig, true
}

func slhVerifyInternal(p *slhParams, pk, M, sig []byte) bool {
	n := p.n
	if len(pk) != 2*n || len(sig) != p.sigLen {
		return false
	}
	pkSeed, pkRoot := pk[:n], pk[n:]
	c := newSlhCtx(p, pkSeed, nil)
	R := sig[:n]
	forsLen := p.k * (1 + p.a) * n
	sigFors := sig[n : n+forsLen]
	sigHT := sig[n+forsLen:]
	digest := slhHMsg(p, R, pkSeed, pkRoot, M)
	md, idxTree, idxLeaf := p.splitDigest(digest)
	var a adrs
	a.setTree(idxTree)
	a.setType(adrsFORSTree)
	a.setKeyPair(idxLeaf)
	pkFors := c.forsPkFromSig(sigFors, md, &a)
	return c.htVerify(pkFors, sigHT, idxTree, idxLeaf, pkRoot)
}
