/*
 * sota_compare.c — External SOTA Head-to-Head Comparison (liboqs 0.16.0 + OpenSSL 4.1.0)
 * Compares interoperability, valid acceptance, 1-bit forgery rejection, and verification latency
 * across liboqs 0.16.0, OpenSSL 4.1.0, pq_verify_c11, and pq_verify_go.
 */
#define _POSIX_C_SOURCE 200809L
#include <oqs/oqs.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void print_hex(const uint8_t *b, size_t len) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        putchar(H[(b[i] >> 4) & 0x0Fu]);
        putchar(H[b[i] & 0x0Fu]);
    }
}

int main(void) {
    OQS_init();
    const char *kems[3] = { OQS_KEM_alg_ml_kem_512, OQS_KEM_alg_ml_kem_768, OQS_KEM_alg_ml_kem_1024 };
    const char *sigs[9] = {
        OQS_SIG_alg_ml_dsa_44, OQS_SIG_alg_ml_dsa_65, OQS_SIG_alg_ml_dsa_87,
        OQS_SIG_alg_slh_dsa_pure_sha2_128f, OQS_SIG_alg_slh_dsa_pure_shake_128f,
        OQS_SIG_alg_slh_dsa_pure_sha2_192f, OQS_SIG_alg_slh_dsa_pure_shake_192f,
        OQS_SIG_alg_slh_dsa_pure_sha2_256f, OQS_SIG_alg_slh_dsa_pure_shake_256f
    };
    const char *sig_canon[9] = {
        "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
        "SLH-DSA-SHA2-128f", "SLH-DSA-SHAKE-128f",
        "SLH-DSA-SHA2-192f", "SLH-DSA-SHAKE-192f",
        "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-256f"
    };

    printf("{\"liboqs_version\":\"%s\",\"kems\":[", OQS_version());
    for (int i = 0; i < 3; i++) {
        OQS_KEM *kem = OQS_KEM_new(kems[i]);
        uint8_t *pk = malloc(kem->length_public_key);
        uint8_t *sk = malloc(kem->length_secret_key);
        uint8_t *ct = malloc(kem->length_ciphertext);
        uint8_t *ss1 = malloc(kem->length_shared_secret);
        uint8_t *ss2 = malloc(kem->length_shared_secret);
        OQS_KEM_keypair(kem, pk, sk);
        OQS_KEM_encaps(kem, ct, ss1, pk);

        int iters = 1000;
        uint64_t t0 = now_ns();
        for (int r = 0; r < iters; r++) {
            OQS_KEM_decaps(kem, ss2, ct, sk);
        }
        double us = (double)(now_ns() - t0) / (1000.0 * iters);
        int match = (memcmp(ss1, ss2, kem->length_shared_secret) == 0);

        if (i > 0) putchar(',');
        printf("{\"alg\":\"%s\",\"liboqs_decap_ok\":%s,\"liboqs_decap_us\":%.2f,\"ek\":\"",
               kems[i], match ? "true" : "false", us);
        print_hex(pk, kem->length_public_key);
        printf("\",\"dk\":\"");
        print_hex(sk, kem->length_secret_key);
        printf("\",\"ct\":\"");
        print_hex(ct, kem->length_ciphertext);
        printf("\",\"ss\":\"");
        print_hex(ss1, kem->length_shared_secret);
        printf("\"}");
        free(pk); free(sk); free(ct); free(ss1); free(ss2);
        OQS_KEM_free(kem);
    }

    printf("],\"sigs\":[");
    static const uint8_t msg[32] = {
        'R','I','S','C','O','N','-','P','Q','C','-','L','I','B','O','Q',
        'S','-','I','N','T','E','R','O','P','-','C','H','E','C','K','!'
    };
    for (int i = 0; i < 9; i++) {
        OQS_SIG *sig = OQS_SIG_new(sigs[i]);
        uint8_t *pk = malloc(sig->length_public_key);
        uint8_t *sk = malloc(sig->length_secret_key);
        uint8_t *sm = malloc(sig->length_signature);
        size_t sm_len = 0;
        OQS_SIG_keypair(sig, pk, sk);
        OQS_SIG_sign(sig, sm, &sm_len, msg, 32, sk);

        int iters = (i < 3) ? 1000 : 100;
        uint64_t t0 = now_ns();
        int ok = 0;
        for (int r = 0; r < iters; r++) {
            ok = (OQS_SIG_verify(sig, msg, 32, sm, sm_len, pk) == OQS_SUCCESS);
        }
        double us = (double)(now_ns() - t0) / (1000.0 * iters);

        uint8_t bad_sm_byte = sm[0] ^ 0x01u;
        sm[0] = bad_sm_byte;
        int reject_bad = (OQS_SIG_verify(sig, msg, 32, sm, sm_len, pk) != OQS_SUCCESS);
        sm[0] ^= 0x01u;

        if (i > 0) putchar(',');
        printf("{\"alg\":\"%s\",\"oqs_name\":\"%s\",\"liboqs_verify_ok\":%s,\"liboqs_reject_tamper\":%s,\"liboqs_verify_us\":%.2f,\"pk\":\"",
               sig_canon[i], sigs[i], ok ? "true" : "false", reject_bad ? "true" : "false", us);
        print_hex(pk, sig->length_public_key);
        printf("\",\"msg\":\"");
        print_hex(msg, 32);
        printf("\",\"sig\":\"");
        print_hex(sm, sm_len);
        printf("\"}");
        free(pk); free(sk); free(sm);
        OQS_SIG_free(sig);
    }
    printf("]}\n");
    OQS_destroy();
    return 0;
}
