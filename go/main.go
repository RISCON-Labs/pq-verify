package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"runtime"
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

// timingAuditParam runs 20,000 alternating valid / tampered ML-KEM decapsulations.
func timingAuditParam(algName string) error {
	const samples = 20000
	const pairs = samples / 2
	p := kemParam(algName)
	if p == nil {
		return fmt.Errorf("unknown ML-KEM parameter set: %s", algName)
	}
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
	runtime.GC()
	rawV := make([]float64, pairs)
	rawB := make([]float64, pairs)
	var sink byte
	prng := uint32(0x9E3779B9)
	for i := 0; i < pairs; i++ {
		prng ^= prng << 13
		prng ^= prng >> 17
		prng ^= prng << 5
		if (prng & 1) == 1 {
			t0 := time.Now()
			k := kemDecapsInternal(p, dk, c)
			rawV[i] = float64(time.Since(t0).Nanoseconds())
			sink ^= k[0]

			t1 := time.Now()
			k2 := kemDecapsInternal(p, dk, bad)
			rawB[i] = float64(time.Since(t1).Nanoseconds())
			sink ^= k2[0]
		} else {
			t1 := time.Now()
			k2 := kemDecapsInternal(p, dk, bad)
			rawB[i] = float64(time.Since(t1).Nanoseconds())
			sink ^= k2[0]

			t0 := time.Now()
			k := kemDecapsInternal(p, dk, c)
			rawV[i] = float64(time.Since(t0).Nanoseconds())
			sink ^= k[0]
		}
	}
	sumAll := 0.0
	for i := 0; i < pairs; i++ {
		sumAll += rawV[i] + rawB[i]
	}
	cropThresh := (sumAll / float64(samples)) * 2.5

	var sumRaw, sumSqRaw [2]float64
	var sumCrop, sumSqCrop [2]float64
	var cntCrop int
	for i := 0; i < pairs; i++ {
		sumRaw[0] += rawV[i]
		sumSqRaw[0] += rawV[i] * rawV[i]
		sumRaw[1] += rawB[i]
		sumSqRaw[1] += rawB[i] * rawB[i]
		if rawV[i] <= cropThresh && rawB[i] <= cropThresh {
			sumCrop[0] += rawV[i]
			sumSqCrop[0] += rawV[i] * rawV[i]
			sumCrop[1] += rawB[i]
			sumSqCrop[1] += rawB[i] * rawB[i]
			cntCrop++
		}
	}
	welch := func(s0, q0, s1, q1 float64, n int) (mean0, mean1, v0, v1, t float64) {
		nf := float64(n)
		mean0 = s0 / nf
		mean1 = s1 / nf
		v0 = (q0 - nf*mean0*mean0) / (nf - 1)
		v1 = (q1 - nf*mean1*mean1) / (nf - 1)
		denom := math.Sqrt(v0/nf + v1/nf)
		if denom > 0 {
			t = (mean0 - mean1) / denom
		}
		return
	}
	m0r, m1r, v0r, v1r, tRaw := welch(sumRaw[0], sumSqRaw[0], sumRaw[1], sumSqRaw[1], pairs)
	m0c, m1c, _, _, tCrop := welch(sumCrop[0], sumSqCrop[0], sumCrop[1], sumSqCrop[1], cntCrop)
	out := map[string]any{
		"impl":            "go",
		"algorithm":       algName + " Decaps_internal",
		"t_stat":          tRaw,
		"welch_t_cropped": tCrop,
		"abs_t_lt_4_5":    math.Abs(tCrop) < 4.5,
		"samples":         samples,
		"retained_pairs":  cntCrop,
		"mean_valid_ns":   m0c,
		"mean_invalid_ns": m1c,
		"mean_valid_raw":  m0r,
		"mean_invalid_raw": m1r,
		"var_valid_ns2":   v0r,
		"var_invalid_ns2": v1r,
		"sink":            sink,
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return nil
}

func timingAudit(target string) {
	if target == "" {
		target = "ML-KEM-768"
	}
	if target == "all" {
		for _, alg := range []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"} {
			if err := timingAuditParam(alg); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
		}
		return
	}
	if err := timingAuditParam(target); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: pq_verify_go batch | timing-audit [ML-KEM-512|ML-KEM-768|ML-KEM-1024|all]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "batch":
		runBatch()
	case "timing-audit":
		target := "ML-KEM-768"
		if len(os.Args) >= 3 {
			target = os.Args[2]
		}
		timingAudit(target)
	default:
		fmt.Fprintln(os.Stderr, "unknown subcommand")
		os.Exit(2)
	}
}
