/*
 * bench_combiners.c — Benchmark des combineurs KEM hybrides
 * Mesure le temps du combineur seul (sans les opérations KEM)
 *
 * Compilation :
 *   gcc -O2 -o bench_combiners bench_combiners.c -lssl -lcrypto
 *
 * Usage :
 *   ./bench_combiners
 *
 * Dépendances : OpenSSL >= 3.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/err.h>

/* ─── Paramètres ─────────────────────────────────────────── */
#define ITERATIONS   100000        /* nombre d'itérations par benchmark  */
#define SS_LEN       32            /* longueur des secrets partagés (256 bits) */
#define KEY_LEN      32            /* longueur de la clé dérivée          */
#define SALT_LEN     32
#define INFO_LEN     64            /* taille du contexte (proto + ctx)    */

/* ─── Utilitaires ────────────────────────────────────────── */
static double elapsed_ms(struct timespec *start, struct timespec *end) {
    return (end->tv_sec - start->tv_sec) * 1000.0
         + (end->tv_nsec - start->tv_nsec) / 1e6;
}

static void fill_random(unsigned char *buf, size_t len) {
    if (RAND_bytes(buf, len) != 1) {
        fprintf(stderr, "RAND_bytes failed\n");
        exit(1);
    }
}

static void print_result(const char *name, double total_ms, int iters) {
    printf("  %-20s : %8.3f ms total | %6.3f µs/op | %7.0f ops/s\n",
           name,
           total_ms,
           total_ms * 1000.0 / iters,
           iters / (total_ms / 1000.0));
}

/* ─── XOR combiner (baseline) ────────────────────────────── */
static void bench_xor(const unsigned char *ss_cl,
                      const unsigned char *ss_pq,
                      int iters) {
    struct timespec t0, t1;
    unsigned char out[SS_LEN];

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < iters; i++) {
        for (int j = 0; j < SS_LEN; j++)
            out[j] = ss_cl[j] ^ ss_pq[j];
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    (void)out;
    print_result("XOR (phi=0)", elapsed_ms(&t0, &t1), iters);
}

/* ─── Concat+Hash combiner ───────────────────────────────── */
static void bench_concat_hash(const unsigned char *ss_cl,
                               const unsigned char *ss_pq,
                               int iters) {
    struct timespec t0, t1;
    unsigned char input[SS_LEN * 2];
    unsigned char out[32];
    unsigned int outlen = 32;

    memcpy(input,           ss_cl, SS_LEN);
    memcpy(input + SS_LEN,  ss_pq, SS_LEN);

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < iters; i++) {
        EVP_Digest(input, SS_LEN * 2, out, &outlen, EVP_sha256(), NULL);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    print_result("Concat+SHA256 (phi=0)", elapsed_ms(&t0, &t1), iters);
}

/* ─── HKDF combiner (phi=1) ──────────────────────────────── */
static void bench_hkdf(const unsigned char *ss_cl,
                        const unsigned char *ss_pq,
                        const unsigned char *salt,
                        const unsigned char *info,
                        int iters) {
    struct timespec t0, t1;
    unsigned char ikm[SS_LEN * 2];
    unsigned char out[KEY_LEN];
    size_t outlen = KEY_LEN;

    /* IKM = ss_cl || ss_pq */
    memcpy(ikm,           ss_cl, SS_LEN);
    memcpy(ikm + SS_LEN,  ss_pq, SS_LEN);

    EVP_KDF       *kdf  = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX   *kctx = EVP_KDF_CTX_new(kdf);

    OSSL_PARAM params[5];
    params[0] = OSSL_PARAM_construct_utf8_string("digest", "SHA256", 0);
    params[1] = OSSL_PARAM_construct_octet_string("salt",
                    (void*)salt, SALT_LEN);
    params[2] = OSSL_PARAM_construct_octet_string("key",
                    (void*)ikm, SS_LEN * 2);
    params[3] = OSSL_PARAM_construct_octet_string("info",
                    (void*)info, INFO_LEN);
    params[4] = OSSL_PARAM_construct_end();

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < iters; i++) {
        EVP_KDF_CTX_reset(kctx);
        EVP_KDF_derive(kctx, out, outlen, params);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);

    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    print_result("HKDF-SHA256 (phi=1)", elapsed_ms(&t0, &t1), iters);
}

/* ─── X-Wing combiner (phi=2) ────────────────────────────── */
/* X-Wing = HKDF avec contexte fixe incluant le chiffré ML-KEM */
/* On simule le contexte sans le KEM lui-même                  */
static void bench_xwing(const unsigned char *ss_cl,
                         const unsigned char *ss_pq,
                         const unsigned char *salt,
                         int iters) {
    struct timespec t0, t1;

    /* ctx X-Wing : ss_x25519 || ss_mlkem || ct_mlkem || pk_x25519 */
    unsigned char ikm[SS_LEN * 2];
    unsigned char ctx[SS_LEN * 4];          /* simulation du contexte complet */
    unsigned char out[KEY_LEN];
    size_t outlen = KEY_LEN;

    memcpy(ikm,          ss_cl, SS_LEN);
    memcpy(ikm + SS_LEN, ss_pq, SS_LEN);
    /* contexte X-Wing fixe (simulé) */
    memset(ctx, 0xAB, sizeof(ctx));
    memcpy(ctx, ss_pq, SS_LEN);             /* ct_mlkem dans le contexte */

    EVP_KDF       *kdf  = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX   *kctx = EVP_KDF_CTX_new(kdf);

    OSSL_PARAM params[5];
    params[0] = OSSL_PARAM_construct_utf8_string("digest", "SHA256", 0);
    params[1] = OSSL_PARAM_construct_octet_string("salt",
                    (void*)salt, SALT_LEN);
    params[2] = OSSL_PARAM_construct_octet_string("key",
                    (void*)ikm, SS_LEN * 2);
    params[3] = OSSL_PARAM_construct_octet_string("info",
                    (void*)ctx, sizeof(ctx));
    params[4] = OSSL_PARAM_construct_end();

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < iters; i++) {
        EVP_KDF_CTX_reset(kctx);
        EVP_KDF_derive(kctx, out, outlen, params);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);

    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    print_result("X-Wing/HKDF (phi=2)", elapsed_ms(&t0, &t1), iters);
}

/* ─── XtM combiner (phi=3) ───────────────────────────────── */
/* XOR-then-MAC : K = ss_cl XOR ss_pq, tau = HMAC(K_mac, c1||c2||pk1||pk2) */
static void bench_xtm(const unsigned char *ss_cl,
                       const unsigned char *ss_pq,
                       const unsigned char *seed,
                       int iters) {
    struct timespec t0, t1;
    unsigned char K[SS_LEN];
    unsigned char K_mac[KEY_LEN];
    unsigned char mac_input[SS_LEN * 4];    /* c1 || c2 || pk1 || pk2 */
    unsigned char tau[32];
    unsigned char K_session[KEY_LEN];
    unsigned int tau_len = 32;
    size_t kdf_outlen = KEY_LEN;

    /* Simuler mac_input */
    memset(mac_input, 0xCD, sizeof(mac_input));

    EVP_KDF       *kdf  = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX   *kctx = EVP_KDF_CTX_new(kdf);
    unsigned char info_mac[] = "mac-key";
    OSSL_PARAM params[5];
    params[0] = OSSL_PARAM_construct_utf8_string("digest", "SHA256", 0);
    params[1] = OSSL_PARAM_construct_octet_string("salt",
                    (void*)seed, SS_LEN);
    params[2] = OSSL_PARAM_construct_octet_string("key",
                    (void*)seed, SS_LEN);
    params[3] = OSSL_PARAM_construct_octet_string("info",
                    (void*)info_mac, sizeof(info_mac)-1);
    params[4] = OSSL_PARAM_construct_end();

    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (int i = 0; i < iters; i++) {
        /* Étape 1 : dériver K_mac */
        EVP_KDF_CTX_reset(kctx);
        EVP_KDF_derive(kctx, K_mac, kdf_outlen, params);

        /* Étape 2 : K = ss_cl XOR ss_pq */
        for (int j = 0; j < SS_LEN; j++)
            K[j] = ss_cl[j] ^ ss_pq[j];

        /* Étape 3 : tau = HMAC-SHA256(K_mac, mac_input) */
        HMAC(EVP_sha256(), K_mac, KEY_LEN,
             mac_input, sizeof(mac_input), tau, &tau_len);

        /* Étape 4 : K_session = KDF(K, ctx) — simulation */
        params[1] = OSSL_PARAM_construct_octet_string("salt",
                        (void*)K, SS_LEN);
        params[2] = OSSL_PARAM_construct_octet_string("key",
                        (void*)K, SS_LEN);
        EVP_KDF_CTX_reset(kctx);
        EVP_KDF_derive(kctx, K_session, kdf_outlen, params);
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);

    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    print_result("XtM (phi=3)", elapsed_ms(&t0, &t1), iters);
}

/* ─── Main ───────────────────────────────────────────────── */
int main(void) {
    unsigned char ss_cl[SS_LEN], ss_pq[SS_LEN];
    unsigned char salt[SALT_LEN], info[INFO_LEN], seed[SS_LEN];

    fill_random(ss_cl, SS_LEN);
    fill_random(ss_pq, SS_LEN);
    fill_random(salt,  SALT_LEN);
    fill_random(info,  INFO_LEN);
    fill_random(seed,  SS_LEN);

    printf("\n");
    printf("Combiner overhead benchmark (combiner only, KEM excluded)\n");
    printf("OpenSSL %s | %d iterations | key=%d bytes\n\n",
           OpenSSL_version(OPENSSL_VERSION),
           ITERATIONS, KEY_LEN);
    printf("  %-20s   %8s       %10s    %10s\n",
           "Combiner", "Total", "µs/op", "ops/s");
    printf("  %s\n", "--------------------------------------------------------------");

    bench_xor        (ss_cl, ss_pq,               ITERATIONS);
    bench_concat_hash(ss_cl, ss_pq,               ITERATIONS);
    bench_hkdf       (ss_cl, ss_pq, salt, info,   ITERATIONS);
    bench_xwing      (ss_cl, ss_pq, salt,         ITERATIONS);
    bench_xtm        (ss_cl, ss_pq, seed,         ITERATIONS);

    printf("\n");
    printf("Note: ML-KEM-768 encapsulation takes ~50-200 µs depending on platform.\n");
    printf("Combiner overhead is negligible in all cases.\n\n");

    return 0;
}
