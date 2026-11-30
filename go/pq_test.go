package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const vectorDir = "../vectors"

func TestPrimitives(t *testing.T) {
	chk := func(name string, got []byte, want string) {
		if hex.EncodeToString(got) != want {
			t.Errorf("%s: got %x want %s", name, got, want)
		}
	}
	chk("sha256", sha256Sum([]byte("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
	chk("sha224", sha224Sum([]byte("abc")), "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7")
	chk("sha384", sha384Sum([]byte("abc")), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")
	chk("sha512", sha512Sum([]byte("abc")), "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
	chk("sha512/256", sha512_256Sum([]byte("abc")), "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")
	chk("sha3-256", sha3Sum(32, nil), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
	chk("shake128", shake128(16, nil), "7f9c2ba4e88f827d616045507605853e")
	chk("shake256", shake256(16, nil), "46b9dd2b0ba88d13233b3feb743eeb24")
	// HMAC-SHA-256 RFC 4231 test case 2
	chk("hmac256", hmac(sha256Sum, 64, []byte("Jefe"), []byte("what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
	chk("sha512/224", sha512_224Sum([]byte("abc")), "4634270f707b6a54daae7530460842e20e37ed265ceee9a43e8924aa")
}

type tcase struct {
	TcId                 int
	TestPassed           *bool
	Seed, Z, D, Ek, Dk   string
	C, K, M, Pk, Sk      string
	Message, Mu, Context string
	HashAlg, Signature   string
	Rnd, SkSeed, SkPrf   string
	PkSeed               string
	AdditionalRandomness string
	Reason               string
}

type tgroup struct {
	TgId               int
	ParameterSet       string
	Function           string
	SignatureInterface string
	PreHash            string
	ExternalMu         *bool
	Deterministic      *bool
	Tests              []tcase
}

type vfile struct {
	Algorithm  string
	Mode       string
	TestGroups []tgroup
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return strings.ToLower(s)
}

type job struct {
	file, desc string
	line       string
	// expectation
	want  []string // for OK responses: fields after "OK"
	pass  *bool    // for PASS/FAIL
	label string
}

func buildJobs(t *testing.T, name string) []job {
	raw, err := os.ReadFile(filepath.Join(vectorDir, name))
	if err != nil {
		t.Fatal(err)
	}
	var vf vfile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	var jobs []job
	for _, g := range vf.TestGroups {
		for _, tc := range g.Tests {
			j := job{file: name, label: fmt.Sprintf("%s tg%d tc%d %s", g.ParameterSet, g.TgId, tc.TcId, g.Function)}
			mode := "pure"
			if g.SignatureInterface == "internal" {
				mode = "internal"
				if g.ExternalMu != nil && *g.ExternalMu {
					mode = "internal_mu"
				}
			} else if g.PreHash == "preHash" {
				mode = "prehash"
			}
			hashAlg := tc.HashAlg
			if hashAlg == "" {
				hashAlg = "none"
			}
			msg := tc.Message
			if mode == "internal_mu" {
				msg = tc.Mu
			}
			switch {
			case vf.Algorithm == "ML-KEM" && vf.Mode == "keyGen":
				j.line = fmt.Sprintf("KEM_KEYGEN %s %s %s", g.ParameterSet, dash(tc.D), dash(tc.Z))
				j.want = []string{dash(tc.Ek), dash(tc.Dk)}
			case vf.Algorithm == "ML-KEM":
				switch g.Function {
				case "encapsulation":
					j.line = fmt.Sprintf("KEM_ENCAP %s %s %s", g.ParameterSet, dash(tc.Ek), dash(tc.M))
					j.want = []string{dash(tc.C), dash(tc.K)}
				case "decapsulation":
					j.line = fmt.Sprintf("KEM_DECAP %s %s %s", g.ParameterSet, dash(tc.Dk), dash(tc.C))
					j.want = []string{dash(tc.K)}
				case "encapsulationKeyCheck":
					j.line = fmt.Sprintf("KEM_EK_CHECK %s %s", g.ParameterSet, dash(tc.Ek))
					j.pass = tc.TestPassed
				case "decapsulationKeyCheck":
					j.line = fmt.Sprintf("KEM_DK_CHECK %s %s", g.ParameterSet, dash(tc.Dk))
					j.pass = tc.TestPassed
				default:
					t.Fatalf("unknown function %s", g.Function)
				}
			case vf.Algorithm == "ML-DSA" && vf.Mode == "keyGen":
				j.line = fmt.Sprintf("DSA_KEYGEN %s %s", g.ParameterSet, dash(tc.Seed))
				j.want = []string{dash(tc.Pk), dash(tc.Sk)}
			case vf.Algorithm == "ML-DSA" && vf.Mode == "sigGen":
				rnd := "-"
				if g.Deterministic != nil && !*g.Deterministic {
					rnd = dash(tc.Rnd)
				}
				j.line = fmt.Sprintf("DSA_SIGN %s %s %s %s %s %s %s", g.ParameterSet, mode, hashAlg, dash(tc.Sk), dash(msg), dash(tc.Context), rnd)
				j.want = []string{dash(tc.Signature)}
			case vf.Algorithm == "ML-DSA" && vf.Mode == "sigVer":
				j.line = fmt.Sprintf("DSA_VERIFY %s %s %s %s %s %s %s", g.ParameterSet, mode, hashAlg, dash(tc.Pk), dash(msg), dash(tc.Context), dash(tc.Signature))
				j.pass = tc.TestPassed
			case vf.Algorithm == "SLH-DSA" && vf.Mode == "keyGen":
				j.line = fmt.Sprintf("SLH_KEYGEN %s %s %s %s", g.ParameterSet, dash(tc.SkSeed), dash(tc.SkPrf), dash(tc.PkSeed))
				j.want = []string{dash(tc.Pk), dash(tc.Sk)}
			case vf.Algorithm == "SLH-DSA" && vf.Mode == "sigGen":
				rnd := "-"
				if g.Deterministic != nil && !*g.Deterministic {
					rnd = dash(tc.AdditionalRandomness)
				}
				j.line = fmt.Sprintf("SLH_SIGN %s %s %s %s %s %s %s", g.ParameterSet, mode, hashAlg, dash(tc.Sk), dash(msg), dash(tc.Context), rnd)
				j.want = []string{dash(tc.Signature)}
			case vf.Algorithm == "SLH-DSA" && vf.Mode == "sigVer":
				j.line = fmt.Sprintf("SLH_VERIFY %s %s %s %s %s %s %s", g.ParameterSet, mode, hashAlg, dash(tc.Pk), dash(msg), dash(tc.Context), dash(tc.Signature))
				j.pass = tc.TestPassed
			default:
				t.Fatalf("unhandled %s %s", vf.Algorithm, vf.Mode)
			}
			jobs = append(jobs, j)
		}
	}
	return jobs
}

func check(j job, resp string) string {
	if j.pass != nil {
		exp := "FAIL"
		if *j.pass {
			exp = "PASS"
		}
		if resp != exp {
			return fmt.Sprintf("want %s got %s", exp, resp)
		}
		return ""
	}
	exp := "OK " + strings.Join(j.want, " ")
	if resp != exp {
		a, b := resp, exp
		if len(a) > 80 {
			a = a[:80] + "..."
		}
		if len(b) > 80 {
			b = b[:80] + "..."
		}
		return fmt.Sprintf("mismatch: got %q want %q", a, b)
	}
	return ""
}

func TestACVP(t *testing.T) {
	files := []string{
		"ML-KEM-keyGen-FIPS203.json", "ML-KEM-encapDecap-FIPS203.json",
		"ML-DSA-keyGen-FIPS204.json", "ML-DSA-sigGen-FIPS204.json", "ML-DSA-sigVer-FIPS204.json",
		"SLH-DSA-keyGen-FIPS205.json", "SLH-DSA-sigGen-FIPS205.json", "SLH-DSA-sigVer-FIPS205.json",
	}
	var total, passed int64
	var summary strings.Builder
	for _, f := range files {
		f := f
		jobs := buildJobs(t, f)
		var fp, ff int64
		var mu sync.Mutex
		var fails []string
		var wg sync.WaitGroup
		ch := make(chan job)
		for w := 0; w < runtime.NumCPU(); w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range ch {
					if msg := check(j, handleLine(j.line)); msg == "" {
						atomic.AddInt64(&fp, 1)
					} else {
						atomic.AddInt64(&ff, 1)
						mu.Lock()
						fails = append(fails, j.label+": "+msg)
						mu.Unlock()
					}
				}
			}()
		}
		for _, j := range jobs {
			ch <- j
		}
		close(ch)
		wg.Wait()
		for _, m := range fails {
			t.Errorf("%s: %s", f, m)
		}
		total += int64(len(jobs))
		passed += fp
		line := fmt.Sprintf("%-32s %4d / %4d PASS", f, fp, len(jobs))
		t.Log(line)
		summary.WriteString(line + "\n")
	}
	line := fmt.Sprintf("TOTAL %d / %d PASS (%d failures)", passed, total, total-passed)
	t.Log(line)
	summary.WriteString(line + "\n")
	if total != 2103 || passed != 2103 {
		t.Fatalf("expected 2103/2103, got %d/%d", passed, total)
	}
	os.WriteFile(filepath.Join(os.TempDir(), "pq_verify_go_summary.txt"), []byte(summary.String()), 0o644)
}

// TestBinaryBatch drives the compiled binary through the real stdin/stdout batch protocol.
func TestBinaryBatch(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "pq_verify_go")
	goBin := "/opt/homebrew/bin/go"
	if _, err := os.Stat(goBin); err != nil {
		goBin = "go"
	}
	if out, err := exec.Command(goBin, "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	var in bytes.Buffer
	var jobs []job
	for _, f := range []string{"ML-KEM-keyGen-FIPS203.json", "ML-KEM-encapDecap-FIPS203.json", "ML-DSA-sigVer-FIPS204.json", "SLH-DSA-keyGen-FIPS205.json"} {
		js := buildJobs(t, f)
		if len(js) > 40 {
			js = js[:40]
		}
		jobs = append(jobs, js...)
	}
	for _, j := range jobs {
		in.WriteString(j.line + "\n")
	}
	cmd := exec.Command(bin, "batch")
	cmd.Stdin = &in
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != len(jobs) {
		t.Fatalf("got %d lines for %d inputs", len(lines), len(jobs))
	}
	for i, j := range jobs {
		if m := check(j, lines[i]); m != "" {
			t.Errorf("%s: %s", j.label, m)
		}
	}
}
