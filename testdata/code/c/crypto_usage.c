#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>

void all(SSL_CTX *ctx) {
    EVP_PKEY *rsa = EVP_RSA_gen(2048);
    EVP_PKEY *ec = EVP_EC_gen("P-256");
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    const EVP_MD *md = EVP_sha1();
    const EVP_CIPHER *c = EVP_des_ede3_cbc();
    const EVP_CIPHER *a = EVP_aes_256_gcm();
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
    EVP_PKEY_CTX *k = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
}
