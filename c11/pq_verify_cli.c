/*
 * pq_verify_cli.c — Standalone CLI & High-Throughput Batch Engine for pq-verify (C11)
 * Zero external cryptographic dependencies.
 */
#define _POSIX_C_SOURCE 200809L
#include "hash.h"
#include "ml_kem.h"
#include "ml_dsa.h"
#include "slh_dsa.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Decodes hex string or "-" (empty) into newly allocated buffer (or static dummy when len==0). Returns 1 on success. */
static int decode_hex_arg(const char *s, uint8_t **out_buf, size_t *out_len) {
    if (strcmp(s, "-") == 0 || s[0] == '\0') {
        *out_buf = NULL;
        *out_len = 0;
        return 1;
    }
    size_t slen = strlen(s);
    if ((slen & 1u) != 0u) return 0;
    size_t blen = slen >> 1;
    uint8_t *b = (uint8_t *)malloc(blen);
    if (!b) return 0;
    for (size_t i = 0; i < blen; i++) {
        int hi = hex_nibble(s[2 * i]);
        int lo = hex_nibble(s[2 * i + 1]);
        if (hi < 0 || lo < 0) { free(b); return 0; }
        b[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_buf = b;
    *out_len = blen;
    return 1;
}

static void fprint_hex(FILE *fp, const uint8_t *buf, size_t len) {
    if (len == 0) {
        fputc('-', fp);
        return;
    }
    static const char H[] = "0123456789abcdef";
    char chunk[8192];
    size_t pos = 0;
    for (size_t i = 0; i < len; i++) {
        chunk[pos++] = H[(buf[i] >> 4) & 0x0Fu];
        chunk[pos++] = H[buf[i] & 0x0Fu];
        if (pos == sizeof(chunk)) {
            fwrite(chunk, 1, pos, fp);
            pos = 0;
        }
    }
    if (pos > 0) fwrite(chunk, 1, pos, fp);
}

static int tokenize(char *line, char *toks[], int max_toks) {
    int n = 0;
    char *p = line;
    while (*p && n < max_toks) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        toks[n++] = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
        if (*p) *p++ = '\0';
    }
    return n;
}

static int run_batch(void) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;

    uint8_t out1[65536];
    uint8_t out2[65536];

    while ((nread = getline(&line, &cap, stdin)) != -1) {
        if (nread <= 0) continue;
        char *toks[12];
        int nt = tokenize(line, toks, 12);
        if (nt == 0) continue;

        const char *op = toks[0];

        if (strcmp(op, "KEM_KEYGEN") == 0 && nt == 4) {
            const ml_kem_params_t *p = ml_kem_get_params(toks[1]);
            uint8_t *d = NULL, *z = NULL; size_t dl = 0, zl = 0;
            if (p && decode_hex_arg(toks[2], &d, &dl) && decode_hex_arg(toks[3], &z, &zl) && dl == 32 && zl == 32) {
                ml_kem_keygen_internal(p, d, z, out1, out2);
                fputs("OK ", stdout); fprint_hex(stdout, out1, p->ek_bytes);
                fputc(' ', stdout); fprint_hex(stdout, out2, p->dk_bytes); fputc('\n', stdout);
            } else {
                fputs("ERR\n", stdout);
            }
            free(d); free(z);
        } else if (strcmp(op, "KEM_EK_CHECK") == 0 && nt == 3) {
            const ml_kem_params_t *p = ml_kem_get_params(toks[1]);
            uint8_t *ek = NULL; size_t ekl = 0;
            if (p && decode_hex_arg(toks[2], &ek, &ekl) && ml_kem_ek_check(p, ek, ekl)) {
                fputs("PASS\n", stdout);
            } else {
                fputs("FAIL\n", stdout);
            }
            free(ek);
        } else if (strcmp(op, "KEM_DK_CHECK") == 0 && nt == 3) {
            const ml_kem_params_t *p = ml_kem_get_params(toks[1]);
            uint8_t *dk = NULL; size_t dkl = 0;
            if (p && decode_hex_arg(toks[2], &dk, &dkl) && ml_kem_dk_check(p, dk, dkl)) {
                fputs("PASS\n", stdout);
            } else {
                fputs("FAIL\n", stdout);
            }
            free(dk);
        } else if (strcmp(op, "KEM_ENCAP") == 0 && nt == 4) {
            const ml_kem_params_t *p = ml_kem_get_params(toks[1]);
            uint8_t *ek = NULL, *m = NULL; size_t ekl = 0, ml = 0;
            if (p && decode_hex_arg(toks[2], &ek, &ekl) && decode_hex_arg(toks[3], &m, &ml) && ml == 32 &&
                ml_kem_encaps_internal(p, ek, ekl, m, out1, out2)) {
                fputs("OK ", stdout); fprint_hex(stdout, out1, p->ct_bytes);
                fputc(' ', stdout); fprint_hex(stdout, out2, 32); fputc('\n', stdout);
            } else {
                fputs("ERR\n", stdout);
            }
            free(ek); free(m);
        } else if (strcmp(op, "KEM_DECAP") == 0 && nt == 4) {
            const ml_kem_params_t *p = ml_kem_get_params(toks[1]);
            uint8_t *dk = NULL, *ct = NULL; size_t dkl = 0, ctl = 0;
            if (p && decode_hex_arg(toks[2], &dk, &dkl) && decode_hex_arg(toks[3], &ct, &ctl) &&
                ml_kem_decaps_internal(p, dk, dkl, ct, ctl, out1)) {
                fputs("OK ", stdout); fprint_hex(stdout, out1, 32); fputc('\n', stdout);
            } else {
                fputs("ERR\n", stdout);
            }
            free(dk); free(ct);
        } else if (strcmp(op, "DSA_KEYGEN") == 0 && nt == 3) {
            const ml_dsa_params_t *p = ml_dsa_get_params(toks[1]);
            uint8_t *xi = NULL; size_t xil = 0;
            if (p && decode_hex_arg(toks[2], &xi, &xil) && xil == 32 && ml_dsa_keygen_internal(p, xi, out1, out2)) {
                fputs("OK ", stdout); fprint_hex(stdout, out1, p->pk_bytes);
                fputc(' ', stdout); fprint_hex(stdout, out2, p->sk_bytes); fputc('\n', stdout);
            } else {
                fputs("ERR\n", stdout);
            }
            free(xi);
        } else if (strcmp(op, "DSA_SIGN") == 0 && nt == 8) {
            const ml_dsa_params_t *p = ml_dsa_get_params(toks[1]);
            uint8_t *sk = NULL, *msg = NULL, *ctx = NULL, *rnd = NULL;
            size_t skl = 0, msgl = 0, ctxl = 0, rndl = 0;
            uint8_t zero_rnd[32] = {0};
            int ok_args = p && decode_hex_arg(toks[4], &sk, &skl) &&
                          decode_hex_arg(toks[5], &msg, &msgl) &&
                          decode_hex_arg(toks[6], &ctx, &ctxl) &&
                          decode_hex_arg(toks[7], &rnd, &rndl) &&
                          (rndl == 0 || rndl == 32);
            if (ok_args && ml_dsa_sign_ext(p, toks[2], toks[3], sk, skl, msg ? msg : zero_rnd, msgl,
                                           ctx ? ctx : zero_rnd, ctxl, rndl == 32 ? rnd : zero_rnd, out1)) {
                fputs("OK ", stdout); fprint_hex(stdout, out1, p->sig_bytes); fputc('\n', stdout);
            } else {
                fputs("ERR\n", stdout);
            }
            free(sk); free(msg); free(ctx); free(rnd);
        } else if (strcmp(op, "DSA_VERIFY") == 0 && nt == 8) {
            const ml_dsa_params_t *p = ml_dsa_get_params(toks[1]);
            uint8_t *pk = NULL, *msg = NULL, *ctx = NULL, *sig = NULL;
            size_t pkl = 0, msgl = 0, ctxl = 0, sigl = 0;
            uint8_t dummy = 0;
            int ok_args = p && decode_hex_arg(toks[4], &pk, &pkl) &&
                          decode_hex_arg(toks[5], &msg, &msgl) &&
                          decode_hex_arg(toks[6], &ctx, &ctxl) &&
                          decode_hex_arg(toks[7], &sig, &sigl);
            if (ok_args && ml_dsa_verify_ext(p, toks[2], toks[3], pk, pkl, msg ? msg : &dummy, msgl,
                                             ctx ? ctx : &dummy, ctxl, sig, sigl)) {
                fputs("PASS\n", stdout);
            } else {
                fputs("FAIL\n", stdout);
            }
            free(pk); free(msg); free(ctx); free(sig);
        } else if (strcmp(op, "SLH_KEYGEN") == 0 && nt == 5) {
            const slh_dsa_params_t *p = slh_dsa_get_params(toks[1]);
            uint8_t *sks = NULL, *skp = NULL, *pks = NULL;
            size_t l1 = 0, l2 = 0, l3 = 0;
            if (p && decode_hex_arg(toks[2], &sks, &l1) && decode_hex_arg(toks[3], &skp, &l2) &&
                decode_hex_arg(toks[4], &pks, &l3) && l1 == (size_t)p->n && l2 == (size_t)p->n && l3 == (size_t)p->n &&
                slh_dsa_keygen_internal(p, sks, skp, pks, out1, out2)) {
                fputs("OK ", stdout); fprint_hex(stdout, out1, p->pk_bytes);
                fputc(' ', stdout); fprint_hex(stdout, out2, p->sk_bytes); fputc('\n', stdout);
            } else {
                fputs("ERR\n", stdout);
            }
            free(sks); free(skp); free(pks);
        } else if (strcmp(op, "SLH_SIGN") == 0 && nt == 8) {
            const slh_dsa_params_t *p = slh_dsa_get_params(toks[1]);
            uint8_t *sk = NULL, *msg = NULL, *ctx = NULL, *rnd = NULL;
            size_t skl = 0, msgl = 0, ctxl = 0, rndl = 0;
            uint8_t dummy = 0;
            int ok_args = p && decode_hex_arg(toks[4], &sk, &skl) &&
                          decode_hex_arg(toks[5], &msg, &msgl) &&
                          decode_hex_arg(toks[6], &ctx, &ctxl) &&
                          decode_hex_arg(toks[7], &rnd, &rndl) &&
                          (rndl == 0 || rndl == (size_t)p->n);
            if (ok_args && slh_dsa_sign_ext(p, toks[2], toks[3], sk, skl, msg ? msg : &dummy, msgl,
                                            ctx ? ctx : &dummy, ctxl, rndl > 0 ? rnd : NULL, out1)) {
                fputs("OK ", stdout); fprint_hex(stdout, out1, p->sig_bytes); fputc('\n', stdout);
            } else {
                fputs("ERR\n", stdout);
            }
            free(sk); free(msg); free(ctx); free(rnd);
        } else if (strcmp(op, "SLH_VERIFY") == 0 && nt == 8) {
            const slh_dsa_params_t *p = slh_dsa_get_params(toks[1]);
            uint8_t *pk = NULL, *msg = NULL, *ctx = NULL, *sig = NULL;
            size_t pkl = 0, msgl = 0, ctxl = 0, sigl = 0;
            uint8_t dummy = 0;
            int ok_args = p && decode_hex_arg(toks[4], &pk, &pkl) &&
                          decode_hex_arg(toks[5], &msg, &msgl) &&
                          decode_hex_arg(toks[6], &ctx, &ctxl) &&
                          decode_hex_arg(toks[7], &sig, &sigl);
            if (ok_args && slh_dsa_verify_ext(p, toks[2], toks[3], pk, pkl, msg ? msg : &dummy, msgl,
                                              ctx ? ctx : &dummy, ctxl, sig, sigl)) {
                fputs("PASS\n", stdout);
            } else {
                fputs("FAIL\n", stdout);
            }
            free(pk); free(msg); free(ctx); free(sig);
        } else {
            fputs("ERR\n", stdout);
        }
        fflush(stdout);
    }
    free(line);
    return 0;
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

typedef struct {
    double n;
    double mean;
    double m2;
} welford_t;

static void welford_push(welford_t *w, double x) {
    w->n += 1.0;
    double delta = x - w->mean;
    w->mean += delta / w->n;
    double delta2 = x - w->mean;
    w->m2 += delta * delta2;
}

/* DudeCT-style interleaved Welch's t-test on secret-key ML-KEM decapsulation (valid vs tampered ciphertext) */
static int run_timing_audit_param(const ml_kem_params_t *p) {
    if (!p) return 1;
    uint8_t d[32], z[32], m[32];
    for (int i = 0; i < 32; i++) { d[i] = (uint8_t)(i + 1); z[i] = (uint8_t)(i + 65); m[i] = (uint8_t)(i + 129); }
    uint8_t ek[1568], dk[3168], ct_valid[1568], ct_bad[1568], k_out[32];
    ml_kem_keygen_internal(p, d, z, ek, dk);
    ml_kem_encaps_internal(p, ek, p->ek_bytes, m, ct_valid, k_out);
    memcpy(ct_bad, ct_valid, p->ct_bytes);
    ct_bad[0] ^= 0x01u; /* Triggers implicit rejection path */

    /* Warmup */
    for (int i = 0; i < 1000; i++) {
        ml_kem_decaps_internal(p, dk, p->dk_bytes, (i & 1) ? ct_bad : ct_valid, p->ct_bytes, k_out);
    }

    const int pairs = 25000;
    uint64_t *raw_v = (uint64_t *)malloc(sizeof(uint64_t) * (size_t)pairs);
    uint64_t *raw_b = (uint64_t *)malloc(sizeof(uint64_t) * (size_t)pairs);
    if (!raw_v || !raw_b) {
        free(raw_v); free(raw_b);
        return 1;
    }
    uint32_t prng = 0x9E3779B9u;

    for (int i = 0; i < pairs; i++) {
        prng ^= prng << 13; prng ^= prng >> 17; prng ^= prng << 5;
        if (prng & 1u) {
            uint64_t t0 = now_ns();
            ml_kem_decaps_internal(p, dk, p->dk_bytes, ct_valid, p->ct_bytes, k_out);
            uint64_t t1 = now_ns();
            raw_v[i] = t1 - t0;

            uint64_t t2 = now_ns();
            ml_kem_decaps_internal(p, dk, p->dk_bytes, ct_bad, p->ct_bytes, k_out);
            uint64_t t3 = now_ns();
            raw_b[i] = t3 - t2;
        } else {
            uint64_t t2 = now_ns();
            ml_kem_decaps_internal(p, dk, p->dk_bytes, ct_bad, p->ct_bytes, k_out);
            uint64_t t3 = now_ns();
            raw_b[i] = t3 - t2;

            uint64_t t0 = now_ns();
            ml_kem_decaps_internal(p, dk, p->dk_bytes, ct_valid, p->ct_bytes, k_out);
            uint64_t t1 = now_ns();
            raw_v[i] = t1 - t0;
        }
    }

    /* Standard DudeCT cropped quantile (crop top OS scheduler context-switch outliers symmetrically) */
    double sum_all = 0;
    for (int i = 0; i < pairs; i++) {
        sum_all += (double)raw_v[i] + (double)raw_b[i];
    }
    double crop_thresh = (sum_all / (2.0 * pairs)) * 2.5;

    welford_t wv = {0, 0, 0}, wb = {0, 0, 0}, wv_raw = {0, 0, 0}, wb_raw = {0, 0, 0};
    for (int i = 0; i < pairs; i++) {
        welford_push(&wv_raw, (double)raw_v[i]);
        welford_push(&wb_raw, (double)raw_b[i]);
        if ((double)raw_v[i] <= crop_thresh && (double)raw_b[i] <= crop_thresh) {
            welford_push(&wv, (double)raw_v[i]);
            welford_push(&wb, (double)raw_b[i]);
        }
    }
    free(raw_v); free(raw_b);

    double var_v = wv.m2 / (wv.n - 1.0);
    double var_b = wb.m2 / (wb.n - 1.0);
    double denom = sqrt((var_v / wv.n) + (var_b / wb.n));
    double t_cropped = denom > 0.0 ? (wv.mean - wb.mean) / denom : 0.0;

    double var_vr = wv_raw.m2 / (wv_raw.n - 1.0);
    double var_br = wb_raw.m2 / (wb_raw.n - 1.0);
    double denom_r = sqrt((var_vr / wv_raw.n) + (var_br / wb_raw.n));
    double t_uncropped = denom_r > 0.0 ? (wv_raw.mean - wb_raw.mean) / denom_r : 0.0;

    printf("{\"impl\":\"c11\",\"primitive\":\"%s.Decaps\",\"pairs\":%d,\"retained_pairs\":%.0f,"
           "\"mean_valid_ns\":%.2f,\"mean_tampered_ns\":%.2f,\"diff_ns\":%.2f,"
           "\"welch_t_cropped\":%.4f,\"welch_t_uncropped\":%.4f,\"abs_t_lt_4_5\":%s}\n",
           p->name, pairs, wv.n, wv.mean, wb.mean, wv.mean - wb.mean,
           t_cropped, t_uncropped, (fabs(t_cropped) < 4.5) ? "true" : "false");
    fflush(stdout);
    return 0;
}

static int run_timing_audit(const char *target) {
    if (!target || strcmp(target, "") == 0) {
        return run_timing_audit_param(ml_kem_get_params("ML-KEM-768"));
    }
    if (strcmp(target, "all") == 0) {
        static const char *const ALL[3] = { "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024" };
        for (int i = 0; i < 3; i++) {
            if (run_timing_audit_param(ml_kem_get_params(ALL[i])) != 0) return 1;
        }
        return 0;
    }
    const ml_kem_params_t *p = ml_kem_get_params(target);
    if (!p) {
        fprintf(stderr, "Unknown ML-KEM parameter set: %s (expected ML-KEM-512|ML-KEM-768|ML-KEM-1024|all)\n", target);
        return 1;
    }
    return run_timing_audit_param(p);
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "batch") == 0) {
        return run_batch();
    }
    if (argc >= 2 && strcmp(argv[1], "timing-audit") == 0) {
        return run_timing_audit(argc >= 3 ? argv[2] : "ML-KEM-768");
    }
    fprintf(stderr, "Usage: %s <batch|timing-audit [ML-KEM-512|ML-KEM-768|ML-KEM-1024|all]>\n", argv[0]);
    return 1;
}
