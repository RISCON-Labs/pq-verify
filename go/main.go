package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"time"
)

func unhex(s string) ([]byte, bool) {
	if s == "-" {
		return []byte{}, true
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, false
	}
	return b, true
}

func hx(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}

// prehash returns the DER OID of the hash and PH(msg).
func prehash(alg string, msg []byte) (oid, digest []byte, ok bool) {
	var id byte
	switch alg {
	case "SHA2-256":
		id, digest = 0x01, sha256Sum(msg)
	case "SHA2-384":
		id, digest = 0x02, sha384Sum(msg)
	case "SHA2-512":
		id, digest = 0x03, sha512Sum(msg)
	case "SHA2-224":
		id, digest = 0x04, sha224Sum(msg)
	case "SHA2-512/224":
		id, digest = 0x05, sha512_224Sum(msg)
	case "SHA2-512/256":
		id, digest = 0x06, sha512_256Sum(msg)
	case "SHA3-224":
		id, digest = 0x07, sha3Sum(28, msg)
	case "SHA3-256":
		id, digest = 0x08, sha3Sum(32, msg)
	case "SHA3-384":
		id, digest = 0x09, sha3Sum(48, msg)
	case "SHA3-512":
		id, digest = 0x0a, sha3Sum(64, msg)
	case "SHAKE-128":
		id, digest = 0x0b, shake128(32, msg)
	case "SHAKE-256":
		id, digest = 0x0c, shake256(64, msg)
	default:
		return nil, nil, false
	}
	return []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, id}, digest, true
}

// buildMprime constructs M' for the pure / prehash / internal modes.
func buildMprime(mode, hashAlg string, ctx, msg []byte) ([]byte, bool) {
	switch mode {
	case "internal":
		return msg, true
	case "pure":
		if len(ctx) > 255 {
			return nil, false
		}
		m := append([]byte{0x00, byte(len(ctx))}, ctx...)
		return append(m, msg...), true
	case "prehash":
		if len(ctx) > 255 {
			return nil, false
		}
		oid, dg, ok := prehash(hashAlg, msg)
		if !ok {
			return nil, false
		}
		m := append([]byte{0x01, byte(len(ctx))}, ctx...)
		m = append(m, oid...)
		return append(m, dg...), true
	}
	return nil, false
}

func handleLine(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return "ERR"
	}
	args := f[1:]
	need := func(n int) bool { return len(args) == n }
	switch f[0] {
	case "KEM_KEYGEN":
		if !need(3) {
			return "ERR"
		}
		p := kemParam(args[0])
		d, ok1 := unhex(args[1])
		z, ok2 := unhex(args[2])
		if p == nil || !ok1 || !ok2 || len(d) != 32 || len(z) != 32 {
			return "ERR"
		}
		ek, dk := kemKeyGenInternal(p, d, z)
		return "OK " + hx(ek) + " " + hx(dk)
	case "KEM_EK_CHECK", "KEM_DK_CHECK":
		if !need(2) {
			return "FAIL"
		}
		p := kemParam(args[0])
		k, ok := unhex(args[1])
		if p == nil || !ok {
			return "FAIL"
		}
		var r bool
		if f[0] == "KEM_EK_CHECK" {
			r = kemEkCheck(p, k)
		} else {
			r = kemDkCheck(p, k)
		}
		if r {
			return "PASS"
		}
		return "FAIL"
	case "KEM_ENCAP":
		if !need(3) {
			return "ERR"
		}
		p := kemParam(args[0])
		ek, ok1 := unhex(args[1])
		m, ok2 := unhex(args[2])
		if p == nil || !ok1 || !ok2 || len(m) != 32 || !kemEkCheck(p, ek) {
			return "ERR"
		}
		c, k := kemEncapsInternal(p, ek, m)
		return "OK " + hx(c) + " " + hx(k)
	case "KEM_DECAP":
		if !need(3) {
			return "ERR"
		}
		p := kemParam(args[0])
		dk, ok1 := unhex(args[1])
		c, ok2 := unhex(args[2])
		if p == nil || !ok1 || !ok2 || !kemDkCheck(p, dk) || len(c) != p.ctLen() {
			return "ERR"
		}
		return "OK " + hx(kemDecapsInternal(p, dk, c))
	case "DSA_KEYGEN":
		if !need(2) {
			return "ERR"
		}
		p := dsaParam(args[0])
		xi, ok := unhex(args[1])
		if p == nil || !ok || len(xi) != 32 {
			return "ERR"
		}
		pk, sk := dsaKeyGen(p, xi)
		return "OK " + hx(pk) + " " + hx(sk)
	case "DSA_SIGN":
		if !need(7) {
			return "ERR"
		}
		p := dsaParam(args[0])
		sk, ok1 := unhex(args[3])
		msg, ok2 := unhex(args[4])
		ctx, ok3 := unhex(args[5])
		rnd, ok4 := unhex(args[6])
		if p == nil || !ok1 || !ok2 || !ok3 || !ok4 {
			return "ERR"
		}
		if args[6] == "-" {
			rnd = make([]byte, 32)
		}
		isMu := args[1] == "internal_mu"
		var in []byte
		if isMu {
			if len(msg) != 64 {
				return "ERR"
			}
			in = msg
		} else {
			mode := args[1]
			var okm bool
			in, okm = buildMprime(mode, args[2], ctx, msg)
			if !okm {
				return "ERR"
			}
		}
		sig, ok := dsaSign(p, sk, in, isMu, rnd)
		if !ok {
			return "ERR"
		}
		return "OK " + hx(sig)
	case "DSA_VERIFY":
		if !need(7) {
			return "FAIL"
		}
		p := dsaParam(args[0])
		pk, ok1 := unhex(args[3])
		msg, ok2 := unhex(args[4])
		ctx, ok3 := unhex(args[5])
		sig, ok4 := unhex(args[6])
		if p == nil || !ok1 || !ok2 || !ok3 || !ok4 {
			return "FAIL"
		}
		isMu := args[1] == "internal_mu"
		in := msg
		if !isMu {
			var okm bool
			in, okm = buildMprime(args[1], args[2], ctx, msg)
			if !okm {
				return "FAIL"
			}
		}
		if dsaVerify(p, pk, in, isMu, sig) {
			return "PASS"
		}
		return "FAIL"
	case "SLH_KEYGEN":
		if !need(4) {
			return "ERR"
		}
		p := slhTable[args[0]]
		a, ok1 := unhex(args[1])
		b, ok2 := unhex(args[2])
		c, ok3 := unhex(args[3])
		if p == nil || !ok1 || !ok2 || !ok3 || len(a) != p.n || len(b) != p.n || len(c) != p.n {
			return "ERR"
		}
		pk, sk := slhKeyGen(p, a, b, c)
		return "OK " + hx(pk) + " " + hx(sk)
	case "SLH_SIGN":
		if !need(7) {
			return "ERR"
		}
		p := slhTable[args[0]]
		sk, ok1 := unhex(args[3])
		msg, ok2 := unhex(args[4])
		ctx, ok3 := unhex(args[5])
		rnd, ok4 := unhex(args[6])
		if p == nil || !ok1 || !ok2 || !ok3 || !ok4 {
			return "ERR"
		}
		var opt []byte
		if args[6] != "-" {
			opt = rnd
		}
		in, okm := buildMprime(args[1], args[2], ctx, msg)
		if !okm {
			return "ERR"
		}
		sig, ok := slhSignInternal(p, sk, in, opt)
		if !ok {
			return "ERR"
		}
		return "OK " + hx(sig)
	case "SLH_VERIFY":
		if !need(7) {
			return "FAIL"
		}
		p := slhTable[args[0]]
		pk, ok1 := unhex(args[3])
		msg, ok2 := unhex(args[4])
		ctx, ok3 := unhex(args[5])
		sig, ok4 := unhex(args[6])
		if p == nil || !ok1 || !ok2 || !ok3 || !ok4 {
			return "FAIL"
		}
		in, okm := buildMprime(args[1], args[2], ctx, msg)
		if !okm {
			return "FAIL"
		}
		if slhVerifyInternal(p, pk, in, sig) {
			return "PASS"
		}
		return "FAIL"
	}
	return "ERR"
}

func runBatch() {
	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 1<<20), 256<<20)
	w := bufio.NewWriterSize(os.Stdout, 1<<20)
	defer w.Flush()
	for sc.Scan() {
		w.WriteString(handleLine(sc.Text()))
		w.WriteByte('\n')
		w.Flush()
	}
}

// timingAudit runs 20,000 alternating valid / tampered ML-KEM-768 decapsulations.
func timingAudit() {
	const samples = 20000
	p := kemParam("ML-KEM-768")
	d := make([]byte, 32)
	z := make([]byte, 32)
	m := make([]byte, 32)
	for i := range d {
		d[i], z[i], m[i] = byte(i), byte(0x80+i), byte(0x40^i)
	}
	ek, dk := kemKeyGenInternal(p, d, z)
	c, _ := kemEncapsInternal(p, ek, m)
	bad := append([]byte{}, c...)
	bad[len(bad)/2] ^= 0x01
	for i := 0; i < 200; i++ { // warm-up
		kemDecapsInternal(p, dk, c)
		kemDecapsInternal(p, dk, bad)
	}
	var sum, sumsq [2]float64
	var cnt [2]int
	var sink byte
	for i := 0; i < samples; i++ {
		cls := i & 1
		in := c
		if cls == 1 {
			in = bad
		}
		t0 := time.Now()
		k := kemDecapsInternal(p, dk, in)
		el := float64(time.Since(t0).Nanoseconds())
		sink ^= k[0]
		sum[cls] += el
		sumsq[cls] += el * el
		cnt[cls]++
	}
	var mean, vr [2]float64
	for i := 0; i < 2; i++ {
		n := float64(cnt[i])
		mean[i] = sum[i] / n
		vr[i] = (sumsq[i] - n*mean[i]*mean[i]) / (n - 1)
	}
	t := (mean[0] - mean[1]) / math.Sqrt(vr[0]/float64(cnt[0])+vr[1]/float64(cnt[1]))
	out := map[string]any{
		"algorithm":       "ML-KEM-768 Decaps_internal",
		"t_stat":          t,
		"samples":         samples,
		"mean_valid_ns":   mean[0],
		"mean_invalid_ns": mean[1],
		"var_valid_ns2":   vr[0],
		"var_invalid_ns2": vr[1],
		"sink":            sink,
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: pq_verify_go batch | timing-audit")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "batch":
		runBatch()
	case "timing-audit":
		timingAudit()
	default:
		fmt.Fprintln(os.Stderr, "unknown subcommand")
		os.Exit(2)
	}
}
