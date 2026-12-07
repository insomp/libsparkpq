#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stddef.h>

/* Fixed-size adapters. The Python caller checks each argument's exact byte length. */
static EVP_PKEY *import_kem(const unsigned char *data, int private_seed) {
    const char *name = private_seed ? OSSL_PKEY_PARAM_ML_KEM_SEED : OSSL_PKEY_PARAM_PUB_KEY;
    const size_t len = private_seed ? 64 : 1184;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(name, (void *)data, len),
        OSSL_PARAM_construct_end()
    };
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL);
    EVP_PKEY *key = NULL;
    if (ctx && EVP_PKEY_fromdata_init(ctx) == 1)
        EVP_PKEY_fromdata(ctx, &key, private_seed ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

int kem_public(const unsigned char *seed, unsigned char *pub) {
    EVP_PKEY *p = import_kem(seed, 1);
    size_t n = 1184;
    int ok = p && EVP_PKEY_get_octet_string_param(p, OSSL_PKEY_PARAM_PUB_KEY, pub, n, &n) == 1 && n == 1184;
    EVP_PKEY_free(p);
    return ok;
}

int kem_encap(const unsigned char *pub, const unsigned char *test_coins, unsigned char *ct, unsigned char *ss) {
    EVP_PKEY *p = import_kem(pub, 0);
    EVP_PKEY_CTX *ctx = p ? EVP_PKEY_CTX_new_from_pkey(NULL, p, NULL) : NULL;
    size_t cn = 1088, sn = 32;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, (void *)test_coins, 32),
        OSSL_PARAM_construct_end()
    };
    int ok = ctx && EVP_PKEY_encapsulate_init(ctx, test_coins ? params : NULL) == 1
        && EVP_PKEY_encapsulate(ctx, ct, &cn, ss, &sn) == 1 && cn == 1088 && sn == 32;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(p);
    return ok;
}

int kem_decap(const unsigned char *seed, const unsigned char *ct, unsigned char *ss) {
    EVP_PKEY *p = import_kem(seed, 1);
    EVP_PKEY_CTX *ctx = p ? EVP_PKEY_CTX_new_from_pkey(NULL, p, NULL) : NULL;
    size_t sn = 32;
    int ok = ctx && EVP_PKEY_decapsulate_init(ctx, NULL) == 1
        && EVP_PKEY_decapsulate(ctx, ss, &sn, ct, 1088) == 1 && sn == 32;
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(p);
    return ok;
}

int kmac48(const unsigned char *key, const unsigned char *msg, size_t size, unsigned char *out) {
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "KMAC-256", NULL);
    EVP_MAC_CTX *ctx = mac ? EVP_MAC_CTX_new(mac) : NULL;
    char label[] = "SparkPQ/reference/spent/v1";
    size_t len = 48, written = 0;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_CUSTOM, label, sizeof(label)-1),
        OSSL_PARAM_construct_size_t(OSSL_MAC_PARAM_SIZE, &len),
        OSSL_PARAM_construct_end()
    };
    int ok = ctx && EVP_MAC_init(ctx, key, 32, params) == 1 && EVP_MAC_update(ctx, msg, size) == 1
        && EVP_MAC_final(ctx, out, &written, len) == 1 && written == len;
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return ok;
}
