#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/err.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <unistd.h>

#define NONCE_LEN 12
#define TAG_LEN 16
#define HEADER_LEN 8 /* "PQC1" + 4-byte KEM length */

static void fail(const char *message)
{
    fprintf(stderr, "%s\n", message);
    ERR_print_errors_fp(stderr);
    exit(1);
}

static unsigned char *read_all_stdin(size_t *out_len)
{
    size_t cap = 4096, len = 0;
    unsigned char *buf = OPENSSL_malloc(cap);
    if (!buf) fail("Allocation failed");

    for (;;) {
        if (len + 1024 + 1 > cap) {
            size_t new_cap = cap * 2;
            unsigned char *next = OPENSSL_realloc(buf, new_cap);
            if (!next) {
                OPENSSL_free(buf);
                fail("Allocation failed");
            }
            buf = next;
            cap = new_cap;
        }
        size_t n = fread(buf + len, 1, cap - len - 1, stdin);
        len += n;
        if (n == 0) break;
    }

    if (ferror(stdin)) {
        OPENSSL_free(buf);
        fail("Could not read ciphertext from stdin");
    }

    buf[len] = '\0';
    *out_len = len;
    return buf;
}

static unsigned char *strip_whitespace(const unsigned char *in, size_t in_len, size_t *out_len)
{
    unsigned char *out = OPENSSL_malloc(in_len + 1);
    if (!out) fail("Allocation failed");

    size_t j = 0;
    for (size_t i = 0; i < in_len; i++) {
        if (!isspace((unsigned char)in[i])) {
            out[j++] = in[i];
        }
    }
    out[j] = '\0';
    *out_len = j;
    return out;
}

static uint32_t read_u32_be(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static void print_safe(const unsigned char *s, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned char c = s[i];

        if (c == 0xC2 && i + 1 < len && s[i + 1] >= 0x80 && s[i + 1] <= 0x9F) {
            /* UTF-8 encoded C1 control character (U+0080..U+009F). */
            printf("\\u%04X", (unsigned)s[++i]);
        } else if ((c < 0x20 && c != '\n' && c != '\t') || c == 0x7F || (c >= 0x80 && c <= 0x9F)) {
            /* ASCII control chars, DEL, and raw 8-bit C1 control bytes. */
            printf("\\x%02X", (unsigned)c);
        } else {
            putchar(c);
        }
    }
}

int main(int argc, char **argv)
{
    if (argc != 2 && argc != 3) {
        fprintf(stderr, "Usage: %s PRIVATE.pem [CIPHERTEXT]\n", argv[0]);
        fprintf(stderr, "       If CIPHERTEXT is omitted, reads it from stdin.\n");
        return 2;
    }

    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        perror(argv[1]);
        return 1;
    }

    EVP_PKEY *priv = PEM_read_PrivateKey(f, NULL, NULL, NULL);
    fclose(f);
    if (!priv) fail("Could not read private key");

    size_t input_len = 0;
    unsigned char *input = NULL;
    if (argc == 3) {
        input_len = strlen(argv[2]);
        input = OPENSSL_malloc(input_len + 1);
        if (!input) fail("Allocation failed");
        memcpy(input, argv[2], input_len + 1);
    } else {
        input = read_all_stdin(&input_len);
    }

    size_t b64_len = 0;
    unsigned char *b64 = strip_whitespace(input, input_len, &b64_len);
    OPENSSL_free(input);

    if (b64_len == 0) fail("No ciphertext provided");

    /* Base64 decode. EVP_DecodeBlock writes up to 3*len/4 bytes. */
    size_t raw_cap = 3 * ((b64_len + 3) / 4);
    unsigned char *raw = OPENSSL_malloc(raw_cap + 1);
    if (!raw) fail("Allocation failed");

    if (b64_len % 4 != 0) fail("Invalid base64 ciphertext length");

    int raw_len_i = EVP_DecodeBlock(raw, b64, (int)b64_len);
    if (raw_len_i < 0) fail("Invalid base64 ciphertext");

    size_t raw_len = (size_t)raw_len_i;
    /* EVP_DecodeBlock includes padding bytes in its output count; subtract them. */
    if (b64_len > 0 && b64[b64_len - 1] == '=') raw_len--;
    if (b64_len > 1 && b64[b64_len - 2] == '=') raw_len--;
    OPENSSL_free(b64);

    if (raw_len < HEADER_LEN + NONCE_LEN + TAG_LEN)
        fail("Ciphertext is too short");

    if (memcmp(raw, "PQC1", 4) != 0)
        fail("Not a PQC1 chomp ciphertext");

    uint32_t kem_len = read_u32_be(raw + 4);
    size_t p = HEADER_LEN;

    if ((size_t)kem_len > raw_len - p) fail("Malformed ciphertext (KEM length)");
    p += kem_len;

    if (NONCE_LEN > raw_len - p) fail("Malformed ciphertext (nonce)");
    const unsigned char *nonce = raw + p;
    p += NONCE_LEN;

    if (TAG_LEN > raw_len - p) fail("Malformed ciphertext (tag)");
    size_t ciphertext_len = raw_len - p - TAG_LEN;
    const unsigned char *ciphertext = raw + p;
    const unsigned char *tag = raw + p + ciphertext_len;

    /* Decapsulate ML-KEM shared secret. */
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_pkey(NULL, priv, NULL);
    if (!kctx || EVP_PKEY_decapsulate_init(kctx, NULL) <= 0)
        fail("ML-KEM initialization failed");

    size_t secret_len = 0;
    if (EVP_PKEY_decapsulate(kctx, NULL, &secret_len, raw + HEADER_LEN, kem_len) <= 0)
        fail("Could not determine ML-KEM shared-secret size");

    unsigned char *secret = OPENSSL_malloc(secret_len);
    if (!secret) fail("Allocation failed");

    if (EVP_PKEY_decapsulate(kctx, secret, &secret_len, raw + HEADER_LEN, kem_len) <= 0)
        fail("ML-KEM decapsulation failed (wrong key or corrupted ciphertext)");

    if (secret_len != 32) fail("Unexpected shared-secret size");

    /* Decrypt and authenticate with AES-256-GCM. */
    unsigned char *plaintext = OPENSSL_malloc(ciphertext_len + 1);
    EVP_CIPHER_CTX *cctx = EVP_CIPHER_CTX_new();
    if (!plaintext || !cctx) fail("Allocation failed");

    int n = 0, plaintext_len = 0;
    if (EVP_DecryptInit_ex(cctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_IVLEN, NONCE_LEN, NULL) != 1 ||
        EVP_DecryptInit_ex(cctx, NULL, NULL, secret, nonce) != 1 ||
        EVP_DecryptUpdate(cctx, plaintext, &n, ciphertext, (int)ciphertext_len) != 1)
        fail("AES-GCM decryption failed");

    plaintext_len = n;

    /* Set expected tag before finalizing. */
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, (void *)tag) != 1)
        fail("AES-GCM tag setup failed");

    /* Finalize verifies the authentication tag. */
    if (EVP_DecryptFinal_ex(cctx, plaintext + plaintext_len, &n) != 1)
        fail("Authentication failed: wrong key or corrupted/tampered ciphertext");

    plaintext_len += n;
    plaintext[plaintext_len] = '\0';

    if (isatty(STDOUT_FILENO)) {
        print_safe(plaintext, (size_t)plaintext_len);
        putchar('\n');
    } else {
        fwrite(plaintext, 1, (size_t)plaintext_len, stdout);
        putchar('\n');
    }

    EVP_CIPHER_CTX_free(cctx);
    OPENSSL_free(plaintext);
    OPENSSL_free(secret);
    EVP_PKEY_CTX_free(kctx);
    OPENSSL_free(raw);
    EVP_PKEY_free(priv);
    return 0;
}
